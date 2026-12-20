import assert from "node:assert/strict";
import test from "node:test";
import { Account, Keypair, Networks, Operation, StrKey, TransactionBuilder, rpc } from "@stellar/stellar-sdk";
import {
  ENTROPY_DOMAINS,
  buildCreateVaultOperation,
  buildManageDataEntropyTx,
  buildPqDerivationChallenge,
  bytesToHex,
  canonicalizeSep53Signature,
  deriveVaultKeySuiteFromEntropy,
  deriveVaultKeySuiteFromManageDataAndPrf,
  deriveVaultKeySuiteFromManageDataTx,
  deriveVaultKeySuiteFromRawEntropy,
  deriveVaultKeySuiteFromSep53AndPrf,
  deriveVaultKeySuiteFromSymmetricEntropy,
  deriveVaultSalt,
  predictVaultContractId,
  submitOperations,
  verifyManageDataEntropySignature,
} from "../src/index.js";

const TEST_WASM_HASH = "0e1d36894303d89a38e2acc9c82986593405b23ea84948a08c3932c5fa1242e5";
const FAST_ITERS = 100_000;

test("derive.js: buildPqDerivationChallenge is origin-free and validates inputs", () => {
  const kp = Keypair.random();
  const cPub = buildPqDerivationChallenge({
    networkPassphrase: Networks.PUBLIC,
    walletAddress: kp.publicKey(),
    vaultSlot: 0,
  });
  assert.equal(
    cPub,
    `mux204:v1:pq-derive\nnetwork=PUBLIC\nwallet=${kp.publicKey()}\nslot=0`,
  );
  assert.equal(cPub.includes("origin="), false);
  assert.throws(() =>
    buildPqDerivationChallenge({
      networkPassphrase: "Unknown Network",
      walletAddress: kp.publicKey(),
    }),
  );
  assert.throws(() =>
    buildPqDerivationChallenge({
      networkPassphrase: Networks.TESTNET,
      walletAddress: "BAD",
    }),
  );
  assert.throws(() =>
    buildPqDerivationChallenge({
      networkPassphrase: Networks.TESTNET,
      walletAddress: kp.publicKey(),
      vaultSlot: -1,
    }),
  );
});

test("derive.js: canonicalizeSep53Signature normalizes encodings and verifies Ed25519", () => {
  const kp = Keypair.random();
  const otherKp = Keypair.random();
  const challenge = buildPqDerivationChallenge({
    networkPassphrase: Networks.TESTNET,
    walletAddress: kp.publicKey(),
    vaultSlot: 2,
  });
  const sigRaw = Uint8Array.from(kp.signMessage(challenge));
  assert.equal(sigRaw.length, 64);

  const b64Once = Buffer.from(sigRaw).toString("base64");
  const b64Twice = Buffer.from(b64Once, "ascii").toString("base64");
  const bufferJson = { type: "Buffer", data: Array.from(sigRaw) };

  for (const variant of [sigRaw, b64Once, b64Twice, bufferJson, Buffer.from(b64Once, "ascii")]) {
    const out = canonicalizeSep53Signature({
      signedMessage: variant,
      signerAddress: kp.publicKey(),
      walletAddress: kp.publicKey(),
      challenge,
    });
    assert.deepEqual(out, sigRaw);
  }

  // Wrong signerAddress fails closed
  assert.throws(
    () =>
      canonicalizeSep53Signature({
        signedMessage: b64Once,
        signerAddress: otherKp.publicKey(),
        walletAddress: kp.publicKey(),
        challenge,
      }),
    /signerAddress mismatch/,
  );

  // Tampered signature byte fails local verification
  const tampered = Uint8Array.from(sigRaw);
  tampered[0] ^= 0xff;
  assert.throws(
    () =>
      canonicalizeSep53Signature({
        signedMessage: tampered,
        walletAddress: kp.publicKey(),
        challenge,
      }),
    /failed local Ed25519 verification/,
  );
});

test("derive.js: dual-factor PQ derivation is deterministic, passphrase-isolated, and zeroizes cleanly", async () => {
  const kp = Keypair.random();
  const challenge = buildPqDerivationChallenge({
    networkPassphrase: Networks.TESTNET,
    walletAddress: kp.publicKey(),
    vaultSlot: 0,
  });
  const sigB64 = Buffer.from(kp.signMessage(challenge)).toString("base64");

  // Short passphrase rejected
  await assert.rejects(
    () =>
      deriveVaultKeySuiteFromEntropy({
        walletAddress: kp.publicKey(),
        networkPassphrase: Networks.TESTNET,
        sep53Signature: sigB64,
        passphrase: "short",
        pbkdf2Iterations: FAST_ITERS,
      }),
    /at least 12 characters/,
  );

  // All-zero external cold hash rejected
  await assert.rejects(
    () =>
      deriveVaultKeySuiteFromEntropy({
        walletAddress: kp.publicKey(),
        networkPassphrase: Networks.TESTNET,
        sep53Signature: sigB64,
        passphrase: "correct-horse-battery-staple",
        pbkdf2Iterations: FAST_ITERS,
        coldRecoveryHashHex: "00".repeat(32),
      }),
    /all zeros/,
  );

  const s1 = await deriveVaultKeySuiteFromEntropy({
    walletAddress: kp.publicKey(),
    networkPassphrase: Networks.TESTNET,
    sep53Signature: sigB64,
    signerAddress: kp.publicKey(),
    passphrase: "correct-horse-battery-staple",
    pbkdf2Iterations: FAST_ITERS,
  });
  const s2 = await deriveVaultKeySuiteFromEntropy({
    walletAddress: kp.publicKey(),
    networkPassphrase: Networks.TESTNET,
    sep53Signature: sigB64,
    passphrase: "correct-horse-battery-staple",
    pbkdf2Iterations: FAST_ITERS,
  });
  const sOtherPass = await deriveVaultKeySuiteFromEntropy({
    walletAddress: kp.publicKey(),
    networkPassphrase: Networks.TESTNET,
    sep53Signature: sigB64,
    passphrase: "different-strong-pq-passphrase",
    pbkdf2Iterations: FAST_ITERS,
  });

  // Deterministic across unlocks
  assert.equal(s1.vaultId, s2.vaultId);
  assert.equal(s1.pq65HashHex, s2.pq65HashHex);
  assert.equal(s1.cold87HashHex, s2.cold87HashHex);
  assert.equal(StrKey.isValidContract(s1.vaultId), true);
  assert.equal(s1.pq65.publicKey.length, 1952);
  assert.equal(s1.pq44.publicKey.length, 1312);
  assert.equal(s1.cold87.publicKey.length, 2592);

  // Same Ed25519 signature + different passphrase produces completely independent keys
  assert.notEqual(s1.pq65HashHex, sOtherPass.pq65HashHex);
  assert.notEqual(s1.cold87HashHex, sOtherPass.cold87HashHex);
  assert.notEqual(bytesToHex(s1.pq44.publicKey), bytesToHex(sOtherPass.pq44.publicKey));
  assert.notEqual(s1.edSovKp.publicKey(), sOtherPass.edSovKp.publicKey());
  // Vault ID stays identical (public salt depends only on network + wallet + slot)
  assert.equal(s1.vaultId, sOtherPass.vaultId);

  // External cold hash override skips deriving ML-DSA-87 secret key
  const extHash = "ab".repeat(32);
  const sExt = await deriveVaultKeySuiteFromEntropy({
    walletAddress: kp.publicKey(),
    networkPassphrase: Networks.TESTNET,
    sep53Signature: sigB64,
    passphrase: "correct-horse-battery-staple",
    pbkdf2Iterations: FAST_ITERS,
    coldRecoveryHashHex: extHash,
  });
  assert.equal(sExt.externalColdHash, true);
  assert.equal(sExt.cold87, null);
  assert.equal(sExt.cold87HashHex, extHash);

  // Zeroize wipes every secret buffer in RAM
  s1.zeroize();
  assert.equal(s1.pq65.secretKey.every((b) => b === 0), true);
  assert.equal(s1.pq44.secretKey.every((b) => b === 0), true);
  assert.equal(s1.cold87.secretKey.every((b) => b === 0), true);
  if (s1.edSovKp._secretSeed) {
    assert.equal(s1.edSovKp._secretSeed.every((b) => b === 0), true);
  }
  s2.zeroize();
  sOtherPass.zeroize();
  sExt.zeroize();
});

test("derive.js: predictVaultContractId and 5-arg createCustomContract builder", async () => {
  const deployer = Keypair.random();
  const salt = await deriveVaultSalt({
    networkPassphrase: Networks.PUBLIC,
    walletAddress: deployer.publicKey(),
    vaultSlot: 1,
  });
  const predicted1 = await predictVaultContractId({
    networkPassphrase: Networks.PUBLIC,
    walletAddress: deployer.publicKey(),
    vaultSlot: 1,
  });
  const predicted2 = await predictVaultContractId({
    networkPassphrase: Networks.PUBLIC,
    walletAddress: deployer.publicKey(),
    vaultSlot: 1,
    salt,
  });
  assert.equal(predicted1, predicted2);
  assert.equal(StrKey.isValidContract(predicted1), true);

  const op = buildCreateVaultOperation({
    deployerAddress: deployer.publicKey(),
    wasmHashHex: TEST_WASM_HASH,
    salt,
    edSovPk32: Uint8Array.from(deployer.rawPublicKey()),
    pq65Pk: new Uint8Array(1952).fill(7),
    coldRecoveryHash32: new Uint8Array(32).fill(9),
  });
  const roundTripped = new TransactionBuilder(new Account(deployer.publicKey(), "1"), {
    fee: "10000",
    networkPassphrase: Networks.PUBLIC,
  })
    .addOperation(op)
    .setTimeout(60)
    .build();
  const parsedOp = roundTripped.operations[0];
  assert.equal(parsedOp.type, "invokeHostFunction");
  const args = parsedOp.func.value.constructorArgs;
  assert.equal(args.length, 5);
  assert.equal(args[1].type, "scvU32");
  assert.equal(args[1].value, 1);
  assert.equal(args[4].type, "scvVoid");
});

test("wallet.js: submitOperations with signFeePayerTx confirms valid signature and fails closed on tampering", async () => {
  const walletKp = Keypair.random();
  const destKp = Keypair.random();
  const srcAcc = new Account(walletKp.publicKey(), "42");
  const op = Operation.createAccount({
    destination: destKp.publicKey(),
    startingBalance: "10",
  });

  let sendCalls = 0;
  const mockServer = {
    async sendTransaction(tx) {
      sendCalls += 1;
      assert.equal(tx.signatures.length, 1);
      return { status: "PENDING" };
    },
    async getTransaction() {
      return { status: rpc.Api.GetTransactionStatus.SUCCESS, ledger: 12345 };
    },
  };

  // Valid external wallet signature confirms
  const ok = await submitOperations([op], {
    server: mockServer,
    sourceAccount: srcAcc,
    networkPassphrase: Networks.TESTNET,
    pollIntervalMs: 1,
    signFeePayerTx: async (unsignedXdr, ctx) => {
      const tx = TransactionBuilder.fromXDR(unsignedXdr, ctx.networkPassphrase);
      assert.equal(bytesToHex(tx.hash()), ctx.txHash);
      tx.sign(walletKp);
      return tx.toXDR("base64");
    },
  });
  assert.equal(ok.status, "confirmed");
  assert.equal(ok.ledger, 12345);
  assert.equal(sendCalls, 1);

  // Tampered XDR (fee changed by wallet -> hash mismatch) fails closed before broadcast
  await assert.rejects(
    () =>
      submitOperations([op], {
        server: mockServer,
        sourceAccount: srcAcc,
        networkPassphrase: Networks.TESTNET,
        signFeePayerTx: async (unsignedXdr, ctx) => {
          const tx = TransactionBuilder.fromXDR(unsignedXdr, ctx.networkPassphrase);
          const mutated = TransactionBuilder.cloneFrom(tx, {
            fee: "99999",
            networkPassphrase: ctx.networkPassphrase,
          }).build();
          mutated.sign(walletKp);
          return mutated.toXDR("base64");
        },
      }),
    /mutated transaction hash/,
  );

  // Unsigned returned envelope fails closed before broadcast
  await assert.rejects(
    () =>
      submitOperations([op], {
        server: mockServer,
        sourceAccount: srcAcc,
        networkPassphrase: Networks.TESTNET,
        signFeePayerTx: async (unsignedXdr) => unsignedXdr,
      }),
    /unsigned transaction envelope/,
  );
  assert.equal(sendCalls, 1);
});

test("derive.js: manageData challenge is triple-layer unbroadcastable and domain-separated from SEP-0053", async () => {
  const kp = Keypair.random();
  const built = await buildManageDataEntropyTx({
    walletAddress: kp.publicKey(),
    networkPassphrase: Networks.PUBLIC,
    vaultSlot: 0,
  });
  assert.equal(built.tx.sequence, "0");
  assert.equal(built.tx.fee, "0");
  assert.equal(built.tx.timeBounds.minTime, "1");
  assert.equal(built.tx.timeBounds.maxTime, "1");
  assert.equal(built.tx.operations.length, 1);
  assert.equal(built.tx.operations[0].type, "manageData");

  built.tx.sign(kp);
  const signedPubXdr = built.tx.toXDR("base64");

  // Wrong network passphrase must fail cleanly with actionable mismatch message
  await assert.rejects(
    () =>
      deriveVaultKeySuiteFromManageDataTx({
        walletAddress: kp.publicKey(),
        networkPassphrase: Networks.TESTNET,
        vaultSlot: 0,
        signedTxXdr: signedPubXdr,
        passphrase: "correct-horse-battery-staple",
        pbkdf2Iterations: FAST_ITERS,
      }),
    /different Stellar network|could not be decoded/,
  );

  // Direct verifyManageDataEntropySignature returns 64-byte signature
  const sig64 = verifyManageDataEntropySignature({
    signedTxXdr: signedPubXdr,
    expectedTxHash: built.txHash,
    walletAddress: kp.publicKey(),
    networkPassphrase: Networks.PUBLIC,
  });
  assert.equal(sig64.length, 64);

  const manageSuite = await deriveVaultKeySuiteFromManageDataTx({
    walletAddress: kp.publicKey(),
    networkPassphrase: Networks.PUBLIC,
    vaultSlot: 0,
    signedTxXdr: signedPubXdr,
    passphrase: "correct-horse-battery-staple",
    pbkdf2Iterations: FAST_ITERS,
  });
  const sep53SigB64 = Buffer.from(kp.signMessage(built.challenge)).toString("base64");
  const sep53Suite = await deriveVaultKeySuiteFromEntropy({
    walletAddress: kp.publicKey(),
    networkPassphrase: Networks.PUBLIC,
    vaultSlot: 0,
    sep53Signature: sep53SigB64,
    passphrase: "correct-horse-battery-staple",
    pbkdf2Iterations: FAST_ITERS,
  });

  assert.equal(manageSuite.entropyDomain, ENTROPY_DOMAINS.MANAGE_DATA_V1);
  assert.equal(sep53Suite.entropyDomain, ENTROPY_DOMAINS.SEP53);
  assert.equal(manageSuite.vaultId, sep53Suite.vaultId);
  assert.notEqual(manageSuite.pq65HashHex, sep53Suite.pq65HashHex);
  assert.notEqual(manageSuite.opPq44IdHex, sep53Suite.opPq44IdHex);
  assert.equal(manageSuite.opPq44Id.length, 32);

  // Non-Stellar cross-chain owner works seamlessly via deriveVaultKeySuiteFromRawEntropy
  const rawEntropy = new Uint8Array(64).fill(0x42);
  const evmSuite = await deriveVaultKeySuiteFromRawEntropy({
    ownerId: "evm:0x1111111111111111111111111111111111111111",
    rootEntropyBytes: rawEntropy,
    networkPassphrase: Networks.PUBLIC,
    vaultSlot: 0,
    entropyDomain: "eip191-demo",
    passphrase: "correct-horse-battery-staple",
    pbkdf2Iterations: FAST_ITERS,
  });
  assert.equal(evmSuite.vaultId, null);
  assert.equal(evmSuite.salt, null);
  assert.equal(evmSuite.pq65.publicKey.length, 1952);
  assert.equal(rawEntropy.every((b) => b === 0x42), true);

  manageSuite.zeroize();
  sep53Suite.zeroize();
  evmSuite.zeroize();
});

test("deriveVaultKeySuiteFromRawEntropy rejects delimiter chars in entropyDomain and ownerId", async () => {
  const rawEntropy = new Uint8Array(32).fill(0x5a);
  for (const badDomain of ["bad:domain", "bad|domain", "bad domain", "bad/domain"]) {
    await assert.rejects(
      () =>
        deriveVaultKeySuiteFromRawEntropy({
          ownerId: "owner-1",
          rootEntropyBytes: rawEntropy,
          networkPassphrase: Networks.PUBLIC,
          vaultSlot: 0,
          entropyDomain: badDomain,
          passphrase: "correct-horse-battery-staple",
          pbkdf2Iterations: FAST_ITERS,
        }),
      /entropyDomain/,
    );
  }
  for (const badOwner of ["a|b", "owner with space", "owner\nline"]) {
    await assert.rejects(
      () =>
        deriveVaultKeySuiteFromRawEntropy({
          ownerId: badOwner,
          rootEntropyBytes: rawEntropy,
          networkPassphrase: Networks.PUBLIC,
          vaultSlot: 0,
          entropyDomain: "valid-domain_v1.0",
          passphrase: "correct-horse-battery-staple",
          pbkdf2Iterations: FAST_ITERS,
        }),
      /ownerId/,
    );
  }
});

test("derive.js: symmetric / WebAuthn PRF zero-passphrase derivation is deterministic, domain-isolated, non-mutating, and zeroizes cleanly", async () => {
  const kp = Keypair.random();
  const prf32 = new Uint8Array(32).map((_, i) => (i * 13 + 7) & 0xff);
  const prfSnapshot = Uint8Array.from(prf32);
  const extra32 = new Uint8Array(32).fill(0xab);

  // Rejects short or all-zero symmetric / additional entropy
  await assert.rejects(
    () =>
      deriveVaultKeySuiteFromSymmetricEntropy({
        ownerId: kp.publicKey(),
        symmetricEntropyBytes: new Uint8Array(16).fill(1),
        networkPassphrase: Networks.PUBLIC,
      }),
    /non-zero Uint8Array of at least 32 bytes/,
  );
  await assert.rejects(
    () =>
      deriveVaultKeySuiteFromSymmetricEntropy({
        ownerId: kp.publicKey(),
        symmetricEntropyBytes: new Uint8Array(32),
        networkPassphrase: Networks.PUBLIC,
      }),
    /non-zero Uint8Array of at least 32 bytes/,
  );
  await assert.rejects(
    () =>
      deriveVaultKeySuiteFromSymmetricEntropy({
        ownerId: kp.publicKey(),
        symmetricEntropyBytes: prf32,
        additionalEntropyBytes: new Uint8Array(32),
        networkPassphrase: Networks.PUBLIC,
      }),
    /additionalEntropyBytes/,
  );

  // Standalone symmetric derivation is deterministic and non-mutating
  const symA = await deriveVaultKeySuiteFromSymmetricEntropy({
    ownerId: kp.publicKey(),
    symmetricEntropyBytes: prf32,
    networkPassphrase: Networks.PUBLIC,
    vaultSlot: 0,
    deployerAddress: kp.publicKey(),
  });
  const symB = await deriveVaultKeySuiteFromSymmetricEntropy({
    ownerId: kp.publicKey(),
    symmetricEntropyBytes: prf32,
    networkPassphrase: Networks.PUBLIC,
    vaultSlot: 0,
    deployerAddress: kp.publicKey(),
  });
  assert.equal(symA.entropyDomain, ENTROPY_DOMAINS.PASSKEY_PRF);
  assert.equal(symA.pq65HashHex, symB.pq65HashHex);
  assert.equal(symA.vaultId, symB.vaultId);
  assert.deepEqual(prf32, prfSnapshot);

  // SEP-0053 + PRF and manageData + PRF are strictly domain-separated from each other and passphrase mode
  const challenge = buildPqDerivationChallenge({
    networkPassphrase: Networks.PUBLIC,
    walletAddress: kp.publicKey(),
    vaultSlot: 0,
  });
  const sep53SigB64 = Buffer.from(kp.signMessage(challenge)).toString("base64");
  const sep53PrfSuite = await deriveVaultKeySuiteFromSep53AndPrf({
    walletAddress: kp.publicKey(),
    networkPassphrase: Networks.PUBLIC,
    vaultSlot: 0,
    sep53Signature: sep53SigB64,
    prfOutputBytes: prf32,
  });
  const builtMd = await buildManageDataEntropyTx({
    walletAddress: kp.publicKey(),
    networkPassphrase: Networks.PUBLIC,
    vaultSlot: 0,
  });
  builtMd.tx.sign(kp);
  const mdPrfSuite = await deriveVaultKeySuiteFromManageDataAndPrf({
    walletAddress: kp.publicKey(),
    networkPassphrase: Networks.PUBLIC,
    vaultSlot: 0,
    signedTxXdr: builtMd.tx.toXDR("base64"),
    prfOutputBytes: prf32,
  });
  const passSuite = await deriveVaultKeySuiteFromEntropy({
    walletAddress: kp.publicKey(),
    networkPassphrase: Networks.PUBLIC,
    vaultSlot: 0,
    sep53Signature: sep53SigB64,
    passphrase: "correct-horse-battery-staple",
    pbkdf2Iterations: FAST_ITERS,
  });
  const symWithExtra = await deriveVaultKeySuiteFromSymmetricEntropy({
    ownerId: kp.publicKey(),
    symmetricEntropyBytes: prf32,
    additionalEntropyBytes: extra32,
    networkPassphrase: Networks.PUBLIC,
    vaultSlot: 0,
  });

  assert.equal(sep53PrfSuite.entropyDomain, ENTROPY_DOMAINS.SEP53_PRF);
  assert.equal(mdPrfSuite.entropyDomain, ENTROPY_DOMAINS.MANAGE_DATA_PRF);
  assert.equal(sep53PrfSuite.vaultId, symA.vaultId);
  assert.equal(mdPrfSuite.vaultId, symA.vaultId);
  const distinctHashes = new Set([
    symA.pq65HashHex,
    sep53PrfSuite.pq65HashHex,
    mdPrfSuite.pq65HashHex,
    passSuite.pq65HashHex,
    symWithExtra.pq65HashHex,
  ]);
  assert.equal(distinctHashes.size, 5);
  assert.deepEqual(prf32, prfSnapshot);

  // zeroize() wipes all secret buffers
  symA.zeroize();
  assert.equal(symA.pq65.secretKey.every((b) => b === 0), true);
  assert.equal(symA.pq44.secretKey.every((b) => b === 0), true);
  assert.equal(symA.cold87.secretKey.every((b) => b === 0), true);
  symB.zeroize();
  sep53PrfSuite.zeroize();
  mdPrfSuite.zeroize();
  passSuite.zeroize();
  symWithExtra.zeroize();
});
