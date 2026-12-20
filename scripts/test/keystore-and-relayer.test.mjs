import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  Account,
  Address,
  Contract,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  xdr,
} from "@stellar/stellar-sdk";
import {
  KEYSTORE_FORMAT,
  KEYSTORE_ROLES,
  decryptKeystore,
  encryptKeystore,
  readPublicKeystoreMeta,
} from "../lib/keystore.mjs";
import { createRelayerHandler, validateRelayTransaction } from "../../examples/gas-relayer/worker.mjs";
import { bytesToHex, sha256Bytes } from "../../packages/sdk/src/index.js";

const TEST_VAULT_ID = "CBCEB6UUPGNKZ45XH7MGD5THC45ZFVR4IZE5OYBYK73PZXZ5WRCQEXTS";
const OTHER_CONTRACT_ID = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
const FAST_KDF = { N: 1024, r: 8, p: 1, dkLen: 32 };

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "mux204-ops-test-"));
}

test("keystore: scrypt AES-256-GCM round-trip, wrong passphrase, ciphertext tamper, and AAD swap rejection", () => {
  const secretPayload = { secretKey: "S_EXAMPLE_NOT_REAL_SECRET_0001", note: "test-only" };
  const ks = encryptKeystore({
    role: KEYSTORE_ROLES.OPERATOR,
    network: "testnet",
    vaultContractId: TEST_VAULT_ID,
    publicMeta: { opPq44IdHex: "abcd" },
    secretPayload,
    passphrase: "correct-horse-battery",
    kdfParams: FAST_KDF,
  });

  assert.equal(ks.format, KEYSTORE_FORMAT);
  assert.equal(ks.kdf.name, "scrypt");
  assert.equal(ks.cipher.name, "aes-256-gcm");
  assert.equal(JSON.stringify(ks).includes("S_EXAMPLE_NOT_REAL_SECRET_0001"), false);

  const dec = decryptKeystore(ks, "correct-horse-battery");
  assert.deepEqual(dec, secretPayload);

  assert.throws(
    () => decryptKeystore(ks, "wrong-passphrase-123"),
    /Failed to decrypt keystore/,
  );

  // Tamper ciphertext byte
  const tamperedCt = structuredClone(ks);
  const ctBuf = Buffer.from(tamperedCt.cipher.ciphertext, "base64");
  ctBuf[0] ^= 0xff;
  tamperedCt.cipher.ciphertext = ctBuf.toString("base64");
  assert.throws(
    () => decryptKeystore(tamperedCt, "correct-horse-battery"),
    /Failed to decrypt keystore/,
  );

  // Swap AAD-bound metadata (role)
  const swappedRole = structuredClone(ks);
  swappedRole.role = KEYSTORE_ROLES.SOVEREIGN;
  assert.throws(
    () => decryptKeystore(swappedRole, "correct-horse-battery"),
    /Failed to decrypt keystore/,
  );

  // Swap AAD-bound metadata (vaultContractId)
  const swappedVault = structuredClone(ks);
  swappedVault.vaultContractId = OTHER_CONTRACT_ID;
  assert.throws(
    () => decryptKeystore(swappedVault, "correct-horse-battery"),
    /Failed to decrypt keystore/,
  );
});

test("vault-ops keygen-cold: creates encrypted mode-600 ML-DSA-87 keystore and prints only hash", async () => {
  const dir = makeTempDir();
  const outPath = path.join(dir, "cold87.enc.json");
  try {
    const stdout = execFileSync(
      "node",
      ["scripts/vault-ops.mjs", "keygen-cold", "--network", "mainnet", "--out", outPath],
      {
        encoding: "utf8",
        env: { ...process.env, MUX204_COLD_PASSPHRASE: "cold-test-passphrase-99" },
      },
    );
    const parsedOut = JSON.parse(stdout);
    assert.equal(parsedOut.command, "keygen-cold");
    assert.equal(parsedOut.role, KEYSTORE_ROLES.COLD);
    assert.match(parsedOut.cold87HashHex, /^[0-9a-f]{64}$/);
    assert.equal(stdout.includes("cold87SecretKeyHex"), false);

    const stat = fs.statSync(outPath);
    assert.equal(stat.mode & 0o777, 0o600);

    const meta = readPublicKeystoreMeta(outPath);
    assert.equal(meta.isEncrypted, true);
    assert.equal(meta.public.cold87HashHex, parsedOut.cold87HashHex);

    const secret = decryptKeystore(meta.raw, "cold-test-passphrase-99");
    const pkBytes = Uint8Array.from(Buffer.from(secret.cold87PublicKeyHex, "hex"));
    assert.equal(pkBytes.length, 2592);
    assert.equal(bytesToHex(await sha256Bytes(pkBytes)), parsedOut.cold87HashHex);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("vault-ops seal: splits legacy vault JSON, shreds source, enforces role separation, and seals payer", () => {
  const dir = makeTempDir();
  const plainVaultPath = path.join(dir, "plain-vault.json");
  const outDir = path.join(dir, "sealed");
  const plainPayerPath = path.join(dir, "plain-payer.json");
  const sealedPayerPath = path.join(dir, "payer.enc.json");
  const dummyEd = Keypair.random();
  const dummyPayer = Keypair.random();

  try {
    fs.writeFileSync(
      plainVaultPath,
      JSON.stringify({
        network: "testnet",
        vaultContractId: TEST_VAULT_ID,
        sampleW1042: "WBCEB6UUPGNKZ45XH7MGD5THC45ZFVR4IZE5OYBYK73PZXZ5WRCQEAAAAAAAAAAECKWYY",
        edSovPublicKey: dummyEd.publicKey(),
        edSovSecretKey: dummyEd.secret(),
        pq65PublicKeyHex: "11".repeat(32),
        pq65SecretKeyHex: "22".repeat(32),
        pq65HashHex: "33".repeat(32),
        pq44PublicKeyHex: "44".repeat(32),
        pq44SecretKeyHex: "55".repeat(32),
        opPq44IdHex: "66".repeat(32),
        cold87PublicKeyHex: "77".repeat(32),
        cold87SecretKeyHex: "88".repeat(32),
        cold87HashHex: "99".repeat(32),
      }),
      { mode: 0o600 },
    );

    const sealOut = execFileSync(
      "node",
      ["scripts/vault-ops.mjs", "seal", "--in", plainVaultPath, "--out-dir", outDir, "--shred-source"],
      {
        encoding: "utf8",
        env: {
          ...process.env,
          MUX204_OPERATOR_PASSPHRASE: "op-passphrase-1234",
          MUX204_SOVEREIGN_PASSPHRASE: "sov-passphrase-1234",
          MUX204_COLD_PASSPHRASE: "cold-passphrase-1234",
        },
      },
    );
    const sealJson = JSON.parse(sealOut);
    assert.equal(sealJson.shreddedSource, true);
    assert.equal(fs.existsSync(plainVaultPath), false);

    const pubPath = path.join(outDir, "vault-public.json");
    const opPath = path.join(outDir, "operator-ml-dsa-44.enc.json");
    const sovPath = path.join(outDir, "sovereign-hybrid.enc.json");
    const coldPath = path.join(outDir, "cold-recovery-ml-dsa-87.enc.json");

    const pubRaw = fs.readFileSync(pubPath, "utf8");
    assert.equal(pubRaw.includes(dummyEd.secret()), false);
    assert.equal(pubRaw.includes("22".repeat(32)), false);
    assert.equal(pubRaw.includes("55".repeat(32)), false);
    assert.equal(pubRaw.includes("88".repeat(32)), false);

    assert.equal(fs.statSync(opPath).mode & 0o777, 0o600);
    assert.equal(fs.statSync(sovPath).mode & 0o777, 0o600);
    assert.equal(fs.statSync(coldPath).mode & 0o777, 0o600);

    // Zero-passphrase offline w-address works on both public manifest and encrypted keystore
    for (const file of [pubPath, opPath]) {
      const wOut = execFileSync(
        "node",
        ["scripts/vault-ops.mjs", "w-address", "--keyfile", file, "--mux", "1042"],
        { encoding: "utf8" },
      );
      assert.equal(
        JSON.parse(wOut).wAddress,
        "WBCEB6UUPGNKZ45XH7MGD5THC45ZFVR4IZE5OYBYK73PZXZ5WRCQEAAAAAAAAAAECKWYY",
      );
    }

    // Operator keystore MUST be rejected for sovereign actions
    for (const blockedArgs of [
      ["reconcile", "--keyfile", opPath, "--dry-run"],
      ["transfer-sub", "--keyfile", opPath, "--from-mux", "1042", "--to-mux", "2001", "--asset", "XLM", "--amount", "100", "--dry-run"],
      ["lockdown", "--keyfile", opPath, "--confirm-irreversible-lockdown", "--dry-run"],
    ]) {
      assert.throws(() => {
        execFileSync("node", ["scripts/vault-ops.mjs", ...blockedArgs], {
          encoding: "utf8",
          stdio: "pipe",
          env: { ...process.env, MUX204_OPERATOR_PASSPHRASE: "op-passphrase-1234" },
        });
      });
    }

    // Payer seal + shred
    fs.writeFileSync(
      plainPayerPath,
      JSON.stringify({ network: "testnet", publicKey: dummyPayer.publicKey(), secretKey: dummyPayer.secret() }),
      { mode: 0o600 },
    );
    const payerOut = execFileSync(
      "node",
      ["scripts/vault-ops.mjs", "seal", "--payer", "--in", plainPayerPath, "--out", sealedPayerPath, "--shred-source"],
      {
        encoding: "utf8",
        env: { ...process.env, MUX204_PAYER_PASSPHRASE: "payer-passphrase-1234" },
      },
    );
    assert.equal(JSON.parse(payerOut).shreddedSource, true);
    assert.equal(fs.existsSync(plainPayerPath), false);
    assert.equal(fs.statSync(sealedPayerPath).mode & 0o777, 0o600);
    assert.equal(fs.readFileSync(sealedPayerPath, "utf8").includes(dummyPayer.secret()), false);
    const decPayer = decryptKeystore(JSON.parse(fs.readFileSync(sealedPayerPath, "utf8")), "payer-passphrase-1234");
    assert.equal(decPayer.secretKey, dummyPayer.secret());
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function buildVaultInvokeTx(relayerPub, { contractId = TEST_VAULT_ID, fee = "50000", auth = [], extraOp = false } = {}) {
  const acc = new Account(relayerPub, "100");
  const func = xdr.HostFunction.hostFunctionTypeInvokeContract(
    new xdr.InvokeContractArgs({
      contractAddress: Address.fromString(contractId).toScAddress(),
      functionName: "pq_only_mode",
      args: [],
    }),
  );
  const invokeOp = Operation.invokeHostFunction({ func, auth });
  const builder = new TransactionBuilder(acc, {
    fee,
    networkPassphrase: Networks.TESTNET,
  }).addOperation(invokeOp);
  if (extraOp) {
    builder.addOperation(new Contract(contractId).call("signer_epoch"));
  }
  return builder.setTimeout(60).build();
}

test("gas-relayer worker: enforces Bearer auth, allowlist, fee cap, single-op, unsigned, and rejects SOURCE_ACCOUNT auth", async () => {
  const relayerKp = Keypair.random();
  const relayerPub = relayerKp.publicKey();
  const env = {
    FEE_PAYER_SECRET: relayerKp.secret(),
    RELAYER_AUTH_TOKEN: "secret-bearer-token",
    STELLAR_NETWORK: "testnet",
    STELLAR_RPC_URL: "https://mock-rpc.invalid",
    ALLOWED_VAULT_IDS: TEST_VAULT_ID,
    MAX_TOTAL_FEE_STROOPS: "200000",
  };

  let rpcCalls = 0;
  const mockFetch = async () => {
    rpcCalls += 1;
    return new Response(
      JSON.stringify({ jsonrpc: "2.0", id: 1, result: { status: "PENDING" } }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  };
  const handler = createRelayerHandler(mockFetch);

  // GET /health exposes only public metadata
  const healthRes = await handler(new Request("https://relayer.test/health"), env);
  assert.equal(healthRes.status, 200);
  const healthJson = await healthRes.json();
  assert.equal(healthJson.relayerPublicKey, relayerPub);
  assert.equal(JSON.stringify(healthJson).includes(relayerKp.secret()), false);

  const postRelay = (txXdr, auth = "Bearer secret-bearer-token") =>
    handler(
      new Request("https://relayer.test/relay", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          ...(auth ? { authorization: auth } : {}),
        },
        body: JSON.stringify({ txXdr }),
      }),
      env,
    );

  // 1. Missing/wrong Bearer token -> 401
  const validTx = buildVaultInvokeTx(relayerPub);
  assert.equal((await postRelay(validTx.toXDR("base64"), "")).status, 401);
  assert.equal((await postRelay(validTx.toXDR("base64"), "Bearer wrong")).status, 401);

  // 2. FeeBump transaction -> 400
  const signedInner = buildVaultInvokeTx(relayerPub);
  signedInner.sign(relayerKp);
  const feeBump = TransactionBuilder.buildFeeBumpTransaction(
    relayerKp,
    "100000",
    signedInner,
    Networks.TESTNET,
  );
  assert.equal((await postRelay(feeBump.toXDR("base64"))).status, 400);

  // 3. Multi-op transaction -> 400
  const multiOp = buildVaultInvokeTx(relayerPub, { extraOp: true });
  assert.equal((await postRelay(multiOp.toXDR("base64"))).status, 400);

  // 4. Unallowlisted contract -> 403
  const badContract = buildVaultInvokeTx(relayerPub, { contractId: OTHER_CONTRACT_ID });
  assert.equal((await postRelay(badContract.toXDR("base64"))).status, 403);

  // 5. Pre-signed outer envelope -> 400
  assert.equal((await postRelay(signedInner.toXDR("base64"))).status, 400);

  // 6. Fee above cap -> 400
  const highFee = buildVaultInvokeTx(relayerPub, { fee: "200001" });
  assert.equal((await postRelay(highFee.toXDR("base64"))).status, 400);

  // 7. SOURCE_ACCOUNT Soroban authorization attack -> 403
  const sourceAuthEntry = new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsSourceAccount(),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        new xdr.InvokeContractArgs({
          contractAddress: Address.fromString(TEST_VAULT_ID).toScAddress(),
          functionName: "withdraw_from_sub",
          args: [],
        }),
      ),
      subInvocations: [],
    }),
  });
  const sourceAuthTx = buildVaultInvokeTx(relayerPub, { auth: [sourceAuthEntry] });
  const sourceAuthRes = await postRelay(sourceAuthTx.toXDR("base64"));
  assert.equal(sourceAuthRes.status, 403);
  assert.match((await sourceAuthRes.json()).error, /sorobanCredentialsSourceAccount/);
  assert.equal(rpcCalls, 0);

  // 8. Valid ADDRESS_V2 invoke tx succeeds -> 200 PENDING
  const addrAuthEntry = new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
      new xdr.SorobanAddressCredentials({
        address: Address.fromString(TEST_VAULT_ID).toScAddress(),
        nonce: xdr.Int64.fromString("1"),
        signatureExpirationLedger: 999999,
        signature: xdr.ScVal.scvVoid(),
      }),
    ),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        new xdr.InvokeContractArgs({
          contractAddress: Address.fromString(TEST_VAULT_ID).toScAddress(),
          functionName: "pq_only_mode",
          args: [],
        }),
      ),
      subInvocations: [],
    }),
  });
  const okTx = buildVaultInvokeTx(relayerPub, { auth: [addrAuthEntry] });
  const okRes = await postRelay(okTx.toXDR("base64"));
  assert.equal(okRes.status, 200);
  const okJson = await okRes.json();
  assert.equal(okJson.status, "PENDING");
  assert.equal(okJson.txHash, bytesToHex(okTx.hash()));
  assert.equal(rpcCalls, 1);

  // Also test pure validateRelayTransaction wrong sourceAccount -> 403
  const otherAcc = Keypair.random();
  const wrongSrcTx = buildVaultInvokeTx(otherAcc.publicKey());
  assert.throws(
    () =>
      validateRelayTransaction(wrongSrcTx.toXDR("base64"), {
        relayerPublicKey: relayerPub,
        networkPassphrase: Networks.TESTNET,
        allowedVaultIds: new Set([TEST_VAULT_ID]),
        maxFeeStroops: 200_000,
      }),
    /sourceAccount/,
  );
});

test("gas-relayer worker: fails over across comma-separated STELLAR_RPC_URL on HTTP 503", async () => {
  const relayerKp = Keypair.random();
  const relayerPub = relayerKp.publicKey();
  const env = {
    FEE_PAYER_SECRET: relayerKp.secret(),
    RELAYER_AUTH_TOKEN: "failover-token",
    STELLAR_NETWORK: "testnet",
    STELLAR_RPC_URL: "https://rpc-primary.invalid, https://rpc-backup.invalid",
    ALLOWED_VAULT_IDS: TEST_VAULT_ID,
    MAX_TOTAL_FEE_STROOPS: "200000",
  };

  const calledUrls = [];
  const mockFetch = async (url) => {
    calledUrls.push(url);
    if (url === "https://rpc-primary.invalid") {
      return new Response("Service Unavailable", { status: 503 });
    }
    return new Response(
      JSON.stringify({ jsonrpc: "2.0", id: 1, result: { status: "PENDING" } }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  };
  const handler = createRelayerHandler(mockFetch);
  const okTx = buildVaultInvokeTx(relayerPub);
  const res = await handler(
    new Request("https://relayer.test/relay", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer failover-token",
      },
      body: JSON.stringify({ txXdr: okTx.toXDR("base64") }),
    }),
    env,
  );
  assert.equal(res.status, 200);
  const json = await res.json();
  assert.equal(json.status, "PENDING");
  assert.equal(json.txHash, bytesToHex(okTx.hash()));
  assert.deepEqual(calledUrls, ["https://rpc-primary.invalid", "https://rpc-backup.invalid"]);
});
