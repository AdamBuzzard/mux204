import assert from "node:assert/strict";
import test from "node:test";
import { Account, Address, Keypair, Networks, Operation, StrKey, xdr } from "@stellar/stellar-sdk";

import {
  CTX_COLD_RECOVERY,
  CTX_OPERATOR,
  CTX_SOVEREIGN,
  ML_DSA_SIZES,
  PQ_SCHEME,
  buildCap67DepositFilters,
  classifyCap67DepositEvent,
  decodeMuxedContractAddress,
  encodeColdRecoveryWitnessSig,
  encodeHybridSig,
  encodeMuxedContractAddress,
  encodeOperatorMlDsa44Sig,
  encodeSovereignMlDsaSig,
  extractCloseTimeMs,
  extractContractErrorCode,
  keygenMlDsa,
  parseCap67DepositEvents,
  sha256Bytes,
  signMlDsa,
  submitOperations,
  verifyMlDsa,
} from "../src/index.js";

test("ML-DSA-44 / 65 / 87 deterministic keygen, context-separated sign & verify", async () => {
  const payload = new Uint8Array(32).fill(0x42);

  for (const [scheme, ctx] of [
    [PQ_SCHEME.MlDsa44, CTX_OPERATOR],
    [PQ_SCHEME.MlDsa65, CTX_SOVEREIGN],
    [PQ_SCHEME.MlDsa87, CTX_COLD_RECOVERY],
  ]) {
    const seed = new Uint8Array(32).fill(scheme + 7);
    const { publicKey, secretKey } = keygenMlDsa(scheme, seed);
    assert.equal(publicKey.length, ML_DSA_SIZES[scheme].pkBytes);

    const sig = signMlDsa(scheme, payload, secretKey, ctx);
    assert.equal(sig.length, ML_DSA_SIZES[scheme].sigBytes);
    assert.equal(verifyMlDsa(scheme, sig, payload, publicKey, ctx), true);

    // Wrong FIPS 204 domain context MUST fail verification
    const wrongCtx = scheme === PQ_SCHEME.MlDsa44 ? CTX_SOVEREIGN : CTX_OPERATOR;
    assert.equal(verifyMlDsa(scheme, sig, payload, publicKey, wrongCtx), false);
  }

  const hash = await sha256Bytes(new Uint8Array([1, 2, 3]));
  assert.equal(hash.length, 32);

  // VaultSignature ScVal encoders produce well-formed vectors
  const kp65 = keygenMlDsa(PQ_SCHEME.MlDsa65, new Uint8Array(32).fill(9));
  const sig65 = signMlDsa(PQ_SCHEME.MlDsa65, payload, kp65.secretKey, CTX_SOVEREIGN);
  const pkHash65 = await sha256Bytes(kp65.publicKey);
  const sovVal = encodeSovereignMlDsaSig(pkHash65, sig65);
  assert.equal(sovVal.type, "scvVec");
  assert.equal(sovVal.vec.length, 3);

  const hybVal = encodeHybridSig(new Uint8Array(32).fill(1), new Uint8Array(64).fill(2), pkHash65, sig65);
  assert.equal(hybVal.vec.length, 5);

  const kp44 = keygenMlDsa(PQ_SCHEME.MlDsa44, new Uint8Array(32).fill(5));
  const sig44 = signMlDsa(PQ_SCHEME.MlDsa44, payload, kp44.secretKey, CTX_OPERATOR);
  const opVal = encodeOperatorMlDsa44Sig(await sha256Bytes(kp44.publicKey), sig44);
  assert.equal(opVal.vec.length, 3);

  const kp87 = keygenMlDsa(PQ_SCHEME.MlDsa87, new Uint8Array(32).fill(8));
  const sig87 = signMlDsa(PQ_SCHEME.MlDsa87, payload, kp87.secretKey, CTX_COLD_RECOVERY);
  const coldVal = encodeColdRecoveryWitnessSig(PQ_SCHEME.MlDsa87, kp87.publicKey, sig87);
  assert.equal(coldVal.vec.length, 4);
});

test("CAP-0067 W... StrKey roundtrip, transfer & mint parsing, and Fake-SAC filtering", async () => {
  const vaultId = StrKey.encodeContract(new Uint8Array(32).fill(0xab));
  const sacId = StrKey.encodeContract(new Uint8Array(32).fill(0xcd));
  const fakeSacId = StrKey.encodeContract(new Uint8Array(32).fill(0xef));
  const sender = Keypair.random().publicKey();

  const muxId = 18_446_744_073_709_551_610n;
  const wAddr = encodeMuxedContractAddress(vaultId, muxId);
  assert.equal(wAddr.startsWith("W"), true);

  const decoded = decodeMuxedContractAddress(wAddr);
  assert.equal(decoded.contractId, vaultId);
  assert.equal(decoded.muxId, muxId);

  const makeMapVal = (amount, id) =>
    xdr.ScVal.scvMap([
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol("amount"),
        val: xdr.ScVal.scvI128(
          new xdr.Int128Parts({
            hi: xdr.Int64.fromString("0"),
            lo: xdr.Uint64.fromString(String(amount)),
          }),
        ),
      }),
      new xdr.ScMapEntry({
        key: xdr.ScVal.scvSymbol("to_muxed_id"),
        val: xdr.ScVal.scvU64(xdr.Uint64.fromString(String(id))),
      }),
    ]);

  const transferEvt = {
    id: "0001-0001",
    txHash: "aa".repeat(32),
    ledger: 100,
    contractId: sacId,
    topic: [
      xdr.ScVal.scvSymbol("transfer"),
      Address.fromString(sender).toScVal(),
      Address.fromString(vaultId).toScVal(),
    ],
    value: makeMapVal(5_000_000n, 1042n),
  };

  const mintEvt = {
    id: "0002-0001",
    txHash: "bb".repeat(32),
    ledger: 101,
    contractId: sacId,
    topic: [
      xdr.ScVal.scvSymbol("mint"),
      Address.fromString(vaultId).toScVal(),
    ],
    value: makeMapVal(7_500_000n, 9999n),
  };

  const fakeSacEvt = {
    ...transferEvt,
    id: "0003-0001",
    contractId: fakeSacId,
  };

  const rejected = await classifyCap67DepositEvent(fakeSacEvt, {
    vaultContractId: vaultId,
    allowedSacIds: [sacId],
  });
  assert.equal(rejected.accepted, false);
  assert.equal(rejected.reason, "UNTRUSTED_CONTRACT_ID");

  const valid = await parseCap67DepositEvents([transferEvt, mintEvt, fakeSacEvt], {
    vaultContractId: vaultId,
    allowedSacIds: [sacId],
  });
  assert.equal(valid.length, 2);
  assert.equal(valid[0].kind, "transfer");
  assert.equal(valid[0].muxId, 1042n);
  assert.equal(valid[0].amount, 5_000_000n);
  assert.equal(valid[0].refHash.length, 32);
  assert.equal(valid[1].kind, "mint");
  assert.equal(valid[1].muxId, 9999n);
  assert.equal(valid[1].amount, 7_500_000n);

  const filters = buildCap67DepositFilters({
    vaultContractId: vaultId,
    allowedSacIds: [sacId],
  });
  assert.equal(filters.length, 2);
  assert.equal(filters[0].topics[0][1], "*");
  assert.equal(filters[0].topics[0][3], "**");
  assert.equal(filters[1].topics[0][2], "**");
  assert.deepEqual(filters[0].contractIds, [sacId]);
});

test("CAP-0088 extractCloseTimeMs handles signed millisecond headers and legacy fallback", () => {
  const msHeader = new xdr.LedgerHeader({
    ledgerVersion: 30,
    previousLedgerHash: new Uint8Array(32),
    scpValue: new xdr.StellarValue({
      txSetHash: new Uint8Array(32),
      closeTime: xdr.Uint64.fromString("1797265143"),
      upgrades: [],
      ext: xdr.StellarValueExt.stellarValueSignedMs(
        new xdr.StellarValueSignedMsValue({
          closeTimeMs: xdr.Uint64.fromString("1797265143789"),
          lcValueSignature: new xdr.LedgerCloseValueSignature({
            nodeId: xdr.PublicKey.publicKeyTypeEd25519(new Uint8Array(32)),
            signature: new Uint8Array(64),
          }),
        }),
      ),
    }),
    txSetResultHash: new Uint8Array(32),
    bucketListHash: new Uint8Array(32),
    ledgerSeq: 6248298,
    totalCoins: xdr.Int64.fromString("1000000"),
    feePool: xdr.Int64.fromString("0"),
    inflationSeq: 0,
    idPool: xdr.Uint64.fromString("0"),
    baseFee: 100,
    baseReserve: 5000000,
    maxTxSetSize: 1000,
    skipList: [new Uint8Array(32), new Uint8Array(32), new Uint8Array(32), new Uint8Array(32)],
    ext: xdr.LedgerHeaderExt.v0(),
  });

  const msDecoded = extractCloseTimeMs(msHeader.toXdr("base64"));
  assert.equal(msDecoded.hasMillisecondPrecision, true);
  assert.equal(msDecoded.closeTimeMs, 1797265143789n);
  assert.equal(msDecoded.rawCloseTimeSec, 1797265143n);

  const histEntry = new xdr.LedgerHeaderHistoryEntry({
    hash: new Uint8Array(32),
    header: new xdr.LedgerHeader({
      ...msHeader,
      scpValue: new xdr.StellarValue({
        txSetHash: new Uint8Array(32),
        closeTime: xdr.Uint64.fromString("1797265140"),
        upgrades: [],
        ext: xdr.StellarValueExt.stellarValueBasic(),
      }),
    }),
    ext: xdr.LedgerHeaderHistoryEntryExt.v0(),
  });

  const legacyDecoded = extractCloseTimeMs({ headerXdr: histEntry });
  assert.equal(legacyDecoded.hasMillisecondPrecision, false);
  assert.equal(legacyDecoded.closeTimeMs, 1797265140000n);
});

test("Draft SEP-43 submitOperations returns deterministic txHash on unknown transport failures", async () => {
  const kp = Keypair.random();
  const acc = new Account(kp.publicKey(), "100");
  const op = Operation.bumpSequence({ bumpTo: "105" });
  const opB64 = op.toXdr("base64");

  const failingServer = {
    async sendTransaction() {
      throw new Error("RPC network timeout");
    },
  };

  const res = await submitOperations([opB64], {
    server: failingServer,
    sourceAccount: acc,
    feePayerKeypair: kp,
    networkPassphrase: Networks.TESTNET,
  });

  assert.equal(res.status, "unknown");
  assert.match(res.txHash, /^[0-9a-f]{64}$/);
  assert.match(res.error, /timeout/i);
});

test("extractContractErrorCode recovers custom account __check_auth contract code from DiagnosticEvent XDR", () => {
  const diag = new xdr.DiagnosticEvent({
    inSuccessfulContractCall: false,
    event: new xdr.ContractEvent({
      ext: xdr.ExtensionPoint.v0(),
      contractId: null,
      type: xdr.ContractEventType.diagnostic,
      body: xdr.ContractEventBody.v0(
        new xdr.ContractEventV0({
          topics: [xdr.ScVal.scvSymbol("error"), xdr.ScVal.scvError(xdr.ScError.sceContract(4))],
          data: xdr.ScVal.scvString("escalating frame-exit"),
        }),
      ),
    }),
  });

  assert.equal(extractContractErrorCode([diag.toXdr("base64")]), 4);
  assert.equal(extractContractErrorCode([diag]), 4);
  assert.equal(extractContractErrorCode([]), null);
});
