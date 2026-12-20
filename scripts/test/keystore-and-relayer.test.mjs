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

  // Swap AAD-bound public metadata
  const swappedPublic = structuredClone(ks);
  swappedPublic.public = { opPq44IdHex: "ffff" };
  assert.throws(
    () => decryptKeystore(swappedPublic, "correct-horse-battery"),
    /Failed to decrypt keystore/,
  );

  // Reject out-of-bounds / non-power-of-2 scrypt parameters cleanly
  const badScryptNonPow2 = structuredClone(ks);
  badScryptNonPow2.kdf.N = 3000;
  assert.throws(
    () => decryptKeystore(badScryptNonPow2, "correct-horse-battery"),
    /Invalid scrypt parameters/,
  );
  const badScryptHuge = structuredClone(ks);
  badScryptHuge.kdf.N = 2_097_152;
  assert.throws(
    () => decryptKeystore(badScryptHuge, "correct-horse-battery"),
    /Invalid scrypt parameters/,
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

    // Incomplete vault JSON missing pq65SecretKeyHex MUST abort without shredding source
    const incompleteVaultPath = path.join(dir, "incomplete-vault.json");
    fs.writeFileSync(
      incompleteVaultPath,
      JSON.stringify({
        network: "testnet",
        vaultContractId: TEST_VAULT_ID,
        pq44SecretKeyHex: "55".repeat(32),
        opPq44IdHex: "66".repeat(32),
        pq65HashHex: "33".repeat(32),
      }),
      { mode: 0o600 },
    );
    assert.throws(() => {
      execFileSync(
        "node",
        [
          "scripts/vault-ops.mjs",
          "seal",
          "--in",
          incompleteVaultPath,
          "--out-dir",
          path.join(dir, "sealed-incomplete"),
          "--shred-source",
        ],
        {
          encoding: "utf8",
          stdio: "pipe",
          env: {
            ...process.env,
            MUX204_OPERATOR_PASSPHRASE: "op-passphrase-1234",
            MUX204_SOVEREIGN_PASSPHRASE: "sov-passphrase-1234",
          },
        },
      );
    });
    assert.equal(fs.existsSync(incompleteVaultPath), true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

function makeVaultAddrAuthEntry(contractId = TEST_VAULT_ID) {
  return new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
      new xdr.SorobanAddressCredentials({
        address: Address.fromString(contractId).toScAddress(),
        nonce: xdr.Int64.fromString("1"),
        signatureExpirationLedger: 999999,
        signature: xdr.ScVal.scvVoid(),
      }),
    ),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        new xdr.InvokeContractArgs({
          contractAddress: Address.fromString(contractId).toScAddress(),
          functionName: "pq_only_mode",
          args: [],
        }),
      ),
      subInvocations: [],
    }),
  });
}

function buildVaultInvokeTx(
  relayerPub,
  { contractId = TEST_VAULT_ID, fee = "50000", auth = [], extraOp = false, infiniteTimeout = false } = {},
) {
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
  return builder.setTimeout(infiniteTimeout ? 0 : 60).build();
}

test("gas-relayer worker: enforces fail-closed Bearer auth, finite bounds, allowlist, fee cap, single-op, unsigned, and strict ADDRESS auth", async () => {
  const relayerKp = Keypair.random();
  const relayerPub = relayerKp.publicKey();
  const validToken = "secret-bearer-token-0123456789abcdef";
  const env = {
    FEE_PAYER_SECRET: relayerKp.secret(),
    RELAYER_AUTH_TOKEN: validToken,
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

  const postRelay = (txXdr, auth = `Bearer ${validToken}`, envOverride = env) =>
    handler(
      new Request("https://relayer.test/relay", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          ...(auth ? { authorization: auth } : {}),
        },
        body: JSON.stringify({ txXdr }),
      }),
      envOverride,
    );

  // 0. Missing or short RELAYER_AUTH_TOKEN fails closed with 500
  const addrAuthEntry = makeVaultAddrAuthEntry(TEST_VAULT_ID);
  const validTx = buildVaultInvokeTx(relayerPub, { auth: [addrAuthEntry] });
  assert.equal((await postRelay(validTx.toXDR("base64"), `Bearer ${validToken}`, { ...env, RELAYER_AUTH_TOKEN: "" })).status, 500);
  assert.equal((await postRelay(validTx.toXDR("base64"), "Bearer short", { ...env, RELAYER_AUTH_TOKEN: "short" })).status, 500);

  // 1. Missing/wrong Bearer token -> 401
  assert.equal((await postRelay(validTx.toXDR("base64"), "")).status, 401);
  assert.equal((await postRelay(validTx.toXDR("base64"), "Bearer wrong")).status, 401);

  // 2. FeeBump transaction -> 400
  const signedInner = buildVaultInvokeTx(relayerPub, { auth: [addrAuthEntry] });
  signedInner.sign(relayerKp);
  const feeBump = TransactionBuilder.buildFeeBumpTransaction(
    relayerKp,
    "100000",
    signedInner,
    Networks.TESTNET,
  );
  assert.equal((await postRelay(feeBump.toXDR("base64"))).status, 400);

  // 3. Multi-op transaction -> 400
  const multiOp = buildVaultInvokeTx(relayerPub, { extraOp: true, auth: [addrAuthEntry] });
  assert.equal((await postRelay(multiOp.toXDR("base64"))).status, 400);

  // 4. Unallowlisted contract -> 403
  const badContract = buildVaultInvokeTx(relayerPub, { contractId: OTHER_CONTRACT_ID, auth: [addrAuthEntry] });
  assert.equal((await postRelay(badContract.toXDR("base64"))).status, 403);

  // 5. Pre-signed outer envelope -> 400
  assert.equal((await postRelay(signedInner.toXDR("base64"))).status, 400);

  // 6. Fee above cap -> 400
  const highFee = buildVaultInvokeTx(relayerPub, { fee: "200001", auth: [addrAuthEntry] });
  assert.equal((await postRelay(highFee.toXDR("base64"))).status, 400);

  // 6b. Infinite timeout (maxTime = 0) -> 400
  const infiniteTx = buildVaultInvokeTx(relayerPub, { auth: [addrAuthEntry], infiniteTimeout: true });
  assert.equal((await postRelay(infiniteTx.toXDR("base64"))).status, 400);

  // 6c. Empty op.auth -> 403
  const emptyAuthTx = buildVaultInvokeTx(relayerPub, { auth: [] });
  assert.equal((await postRelay(emptyAuthTx.toXDR("base64"))).status, 403);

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

  // 7b. Non-allowlisted credential address -> 403
  const foreignAuthTx = buildVaultInvokeTx(relayerPub, { auth: [makeVaultAddrAuthEntry(OTHER_CONTRACT_ID)] });
  assert.equal((await postRelay(foreignAuthTx.toXDR("base64"))).status, 403);
  assert.equal(rpcCalls, 0);

  // 8. Valid ADDRESS invoke tx succeeds -> 200 PENDING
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

  // 9. Protocol 30 sorobanCredentialsAddressV2 targeting allowlisted vault -> 200 PENDING
  const makeVaultAddrV2AuthEntry = (contractId) =>
    new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsAddressV2(
        new xdr.SorobanAddressCredentials({
          address: Address.fromString(contractId).toScAddress(),
          nonce: xdr.Int64.fromString("2"),
          signatureExpirationLedger: 999999,
          signature: xdr.ScVal.scvVoid(),
        }),
      ),
      rootInvocation: new xdr.SorobanAuthorizedInvocation({
        function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
          new xdr.InvokeContractArgs({
            contractAddress: Address.fromString(contractId).toScAddress(),
            functionName: "pq_only_mode",
            args: [],
          }),
        ),
        subInvocations: [],
      }),
    });
  const okV2Tx = buildVaultInvokeTx(relayerPub, { auth: [makeVaultAddrV2AuthEntry(TEST_VAULT_ID)] });
  const okV2Res = await postRelay(okV2Tx.toXDR("base64"));
  assert.equal(okV2Res.status, 200);
  const okV2Json = await okV2Res.json();
  assert.equal(okV2Json.status, "PENDING");
  assert.equal(okV2Json.txHash, bytesToHex(okV2Tx.hash()));
  assert.equal(rpcCalls, 2);

  // 10. Foreign ADDRESS_V2 target -> 403
  const foreignV2Tx = buildVaultInvokeTx(relayerPub, {
    auth: [makeVaultAddrV2AuthEntry(OTHER_CONTRACT_ID)],
  });
  assert.equal((await postRelay(foreignV2Tx.toXDR("base64"))).status, 403);
  assert.equal(rpcCalls, 2);

  // 11. sorobanCredentialsAddressWithDelegates -> 403
  const delegatesEntry = new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsAddressWithDelegates(
      new xdr.SorobanAddressCredentialsWithDelegates({
        addressCredentials: new xdr.SorobanAddressCredentials({
          address: Address.fromString(TEST_VAULT_ID).toScAddress(),
          nonce: xdr.Int64.fromString("3"),
          signatureExpirationLedger: 999999,
          signature: xdr.ScVal.scvVoid(),
        }),
        delegates: [],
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
  const delegatesTx = buildVaultInvokeTx(relayerPub, { auth: [delegatesEntry] });
  const delegatesRes = await postRelay(delegatesTx.toXDR("base64"));
  assert.equal(delegatesRes.status, 403);
  assert.match((await delegatesRes.json()).error, /sorobanCredentialsAddressWithDelegates/);
  assert.equal(rpcCalls, 2);
});

test("gas-relayer worker: fails over across comma-separated STELLAR_RPC_URL on HTTP 503 and TRY_AGAIN_LATER", async () => {
  const relayerKp = Keypair.random();
  const relayerPub = relayerKp.publicKey();
  const token = "failover-token-0123456789abcdef012345";
  const env = {
    FEE_PAYER_SECRET: relayerKp.secret(),
    RELAYER_AUTH_TOKEN: token,
    STELLAR_NETWORK: "testnet",
    STELLAR_RPC_URL: "https://rpc-primary.invalid, https://rpc-retry.invalid, https://rpc-backup.invalid",
    ALLOWED_VAULT_IDS: TEST_VAULT_ID,
    MAX_TOTAL_FEE_STROOPS: "200000",
  };

  const calledUrls = [];
  const mockFetch = async (url) => {
    calledUrls.push(url);
    if (url === "https://rpc-primary.invalid") {
      return new Response("Service Unavailable", { status: 503 });
    }
    if (url === "https://rpc-retry.invalid") {
      return new Response(
        JSON.stringify({ jsonrpc: "2.0", id: 1, result: { status: "TRY_AGAIN_LATER" } }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    return new Response(
      JSON.stringify({ jsonrpc: "2.0", id: 1, result: { status: "PENDING" } }),
      { status: 200, headers: { "content-type": "application/json" } },
    );
  };
  const handler = createRelayerHandler(mockFetch);
  const okTx = buildVaultInvokeTx(relayerPub, { auth: [makeVaultAddrAuthEntry(TEST_VAULT_ID)] });
  const res = await handler(
    new Request("https://relayer.test/relay", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify({ txXdr: okTx.toXDR("base64") }),
    }),
    env,
  );
  assert.equal(res.status, 200);
  const json = await res.json();
  assert.equal(json.status, "PENDING");
  assert.equal(json.txHash, bytesToHex(okTx.hash()));
  assert.deepEqual(calledUrls, [
    "https://rpc-primary.invalid",
    "https://rpc-retry.invalid",
    "https://rpc-backup.invalid",
  ]);
});

test("gas-relayer worker: enforces 415 Content-Type, 413 body cap, 429 rate limit, https-only RPC, body.cancel(), and sanitized errors", async () => {
  const relayerKp = Keypair.random();
  const relayerPub = relayerKp.publicKey();
  const token = "edge-hardening-token-0123456789abcdef";
  const secretRpcPathToken = "SUPER_SECRET_RPC_API_KEY_999";
  const env = {
    FEE_PAYER_SECRET: relayerKp.secret(),
    RELAYER_AUTH_TOKEN: token,
    STELLAR_NETWORK: "testnet",
    STELLAR_RPC_URL: `http://insecure.invalid, https://rpc-503.invalid/${secretRpcPathToken}, https://rpc-boom.invalid/${secretRpcPathToken}`,
    ALLOWED_VAULT_IDS: TEST_VAULT_ID,
    MAX_TOTAL_FEE_STROOPS: "200000",
  };

  let cancelledBodies = 0;
  const calledUrls = [];
  const mockFetch = async (url) => {
    calledUrls.push(url);
    if (url.includes("rpc-503.invalid")) {
      return new Response("down", {
        status: 503,
        headers: { "content-type": "text/plain" },
      });
    }
    throw new Error(`connect failed to ${url}`);
  };
  const origCancel = ReadableStream.prototype.cancel;
  ReadableStream.prototype.cancel = function (...args) {
    cancelledBodies += 1;
    return origCancel.apply(this, args);
  };

  try {
    const handler = createRelayerHandler(mockFetch);
    const okTx = buildVaultInvokeTx(relayerPub, { auth: [makeVaultAddrAuthEntry(TEST_VAULT_ID)] });

    // 1. 415 non-JSON Content-Type
    const res415 = await handler(
      new Request("https://relayer.test/relay", {
        method: "POST",
        headers: { "content-type": "text/plain", authorization: `Bearer ${token}` },
        body: "hello",
      }),
      env,
    );
    assert.equal(res415.status, 415);
    assert.equal(res415.headers.get("x-content-type-options"), "nosniff");
    assert.equal(res415.headers.get("x-frame-options"), "DENY");

    // 2. 413 oversized request body
    const res413 = await handler(
      new Request("https://relayer.test/relay", {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
        body: JSON.stringify({ txXdr: "A".repeat(270_000) }),
      }),
      env,
    );
    assert.equal(res413.status, 413);

    // 3. 429 optional native rate limiter
    const res429 = await handler(
      new Request("https://relayer.test/relay", {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
        body: JSON.stringify({ txXdr: okTx.toXDR("base64") }),
      }),
      { ...env, RELAY_RATE_LIMITER: { limit: async () => ({ success: false }) } },
    );
    assert.equal(res429.status, 429);

    // 4. http://-only RPC fails closed with generic sanitized 500
    const resInsecure = await handler(new Request("https://relayer.test/health"), {
      ...env,
      STELLAR_RPC_URL: "http://plaintext-rpc.invalid",
    });
    assert.equal(resInsecure.status, 500);
    assert.equal((await resInsecure.json()).error, "Relayer misconfigured");

    // 5. Expired timeBounds rejected cleanly (400)
    const expiredTx = new TransactionBuilder(new Account(relayerPub, "100"), {
      fee: "50000",
      networkPassphrase: Networks.TESTNET,
      timebounds: { minTime: 1, maxTime: 100 },
    })
      .addOperation(
        Operation.invokeHostFunction({
          func: xdr.HostFunction.hostFunctionTypeInvokeContract(
            new xdr.InvokeContractArgs({
              contractAddress: Address.fromString(TEST_VAULT_ID).toScAddress(),
              functionName: "pq_only_mode",
              args: [],
            }),
          ),
          auth: [makeVaultAddrAuthEntry(TEST_VAULT_ID)],
        }),
      )
      .build();
    const resExpired = await handler(
      new Request("https://relayer.test/relay", {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
        body: JSON.stringify({ txXdr: expiredTx.toXDR("base64") }),
      }),
      env,
    );
    assert.equal(resExpired.status, 400);

    // 6. Failover skips http://, cancels 503 body, and sanitizes 502 error (no RPC API key leaked)
    const res502 = await handler(
      new Request("https://relayer.test/relay", {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
        body: JSON.stringify({ txXdr: okTx.toXDR("base64") }),
      }),
      env,
    );
    assert.equal(res502.status, 502);
    const body502 = await res502.text();
    assert.equal(body502.includes(secretRpcPathToken), false);
    assert.equal(body502.includes("rpc-boom.invalid"), false);
    assert.equal(calledUrls.some((u) => u.startsWith("http://")), false);
    assert.ok(cancelledBodies >= 1);
  } finally {
    ReadableStream.prototype.cancel = origCancel;
  }
});
