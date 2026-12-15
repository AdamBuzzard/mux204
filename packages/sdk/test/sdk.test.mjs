import assert from "node:assert/strict";
import test from "node:test";
import {
  Account,
  Address,
  BASE_FEE,
  Contract,
  Keypair,
  Networks,
  Operation,
  SorobanDataBuilder,
  TransactionBuilder,
  xdr,
} from "@stellar/stellar-sdk";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import {
  CTX_COLD_RECOVERY,
  CTX_OPERATOR,
  CTX_SOVEREIGN,
  ML_DSA_SIZES,
  MUX204_ERROR_NAMES,
  PQ_SCHEME,
  RestoreRequiredError,
  buildCap67DepositFilters,
  bytesToHex,
  classifyCap67DepositEvent,
  computeAttributionRefHash,
  createFailoverRpcServer,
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
  prepareAndSignPqTransaction,
  sha256Bytes,
  signMlDsa,
  submitOperations,
  verifyMlDsa,
} from "../src/index.js";

function makeValidEntryFor(vaultId, op) {
  return new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsAddressV2(
      new xdr.SorobanAddressCredentials({
        address: Address.fromString(vaultId).toScAddress(),
        nonce: xdr.Int64.fromString("42"),
        signatureExpirationLedger: 0,
        signature: xdr.ScVal.scvVoid(),
      }),
    ),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        op.func.value,
      ),
      subInvocations: [],
    }),
  });
}

test("ML-DSA-44 / 65 / 87 keygen, context sign/verify, length guards, and string scheme names", async () => {
  const payload = new Uint8Array(32).fill(0x42);

  for (const [scheme, ctx] of [
    [PQ_SCHEME.MlDsa44, CTX_OPERATOR],
    [PQ_SCHEME.MlDsa65, CTX_SOVEREIGN],
    [PQ_SCHEME.MlDsa87, CTX_COLD_RECOVERY],
  ]) {
    const seed = new Uint8Array(32).fill(scheme + 7);
    const { publicKey, secretKey } = keygenMlDsa(scheme, seed);
    assert.equal(publicKey.length, ML_DSA_SIZES[scheme].pkBytes);
    assert.equal(secretKey.length, ML_DSA_SIZES[scheme].skBytes);

    const sig = signMlDsa(scheme, payload, secretKey, ctx);
    assert.equal(sig.length, ML_DSA_SIZES[scheme].sigBytes);
    assert.equal(verifyMlDsa(scheme, sig, payload, publicKey, ctx), true);

    const wrongCtx = scheme === PQ_SCHEME.MlDsa44 ? CTX_SOVEREIGN : CTX_OPERATOR;
    assert.equal(verifyMlDsa(scheme, sig, payload, publicKey, wrongCtx), false);
  }

  // Reject 32-byte seed passed as secretKey & bad sig lengths
  assert.throws(
    () => signMlDsa(PQ_SCHEME.MlDsa65, payload, new Uint8Array(32), CTX_SOVEREIGN),
    /secretKey must be 4032 bytes/,
  );

  const kp65 = keygenMlDsa(PQ_SCHEME.MlDsa65, new Uint8Array(32).fill(9));
  const pkHash65 = await sha256Bytes(kp65.publicKey);
  assert.throws(
    () => encodeSovereignMlDsaSig(pkHash65, new Uint8Array(10)),
    /valid FIPS 204 ML-DSA signature/,
  );

  // String scheme names normalize cleanly in encodeColdRecoveryWitnessSig
  const kp87 = keygenMlDsa("MlDsa87", new Uint8Array(32).fill(8));
  const sig87 = signMlDsa("MlDsa87", payload, kp87.secretKey, CTX_COLD_RECOVERY);
  const coldVal = encodeColdRecoveryWitnessSig("MlDsa87", kp87.publicKey, sig87);
  assert.equal(coldVal.vec.length, 4);
  assert.equal(coldVal.vec[1].u32, 2);

  // Also test operator & hybrid encoders
  const sig65 = signMlDsa(PQ_SCHEME.MlDsa65, payload, kp65.secretKey, CTX_SOVEREIGN);
  assert.equal(
    encodeHybridSig(new Uint8Array(32).fill(1), new Uint8Array(64).fill(2), pkHash65, sig65).vec
      .length,
    5,
  );
  const kp44 = keygenMlDsa(PQ_SCHEME.MlDsa44, new Uint8Array(32).fill(5));
  const sig44 = signMlDsa(PQ_SCHEME.MlDsa44, payload, kp44.secretKey, CTX_OPERATOR);
  assert.equal(
    encodeOperatorMlDsa44Sig(await sha256Bytes(kp44.publicKey), sig44).vec.length,
    3,
  );
});

test("FIPS 204 ML-DSA-65 golden vector keygen + deterministic signature cross-check", async () => {
  const seed = new Uint8Array(32).fill(0x24);
  const payload = new Uint8Array(32).fill(0x55);
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  const detSig = ml_dsa65.sign(payload, secretKey, {
    context: CTX_SOVEREIGN,
    extraEntropy: false,
  });
  assert.equal(ml_dsa65.verify(detSig, payload, publicKey, { context: CTX_SOVEREIGN }), true);
  assert.equal(
    bytesToHex(await sha256Bytes(publicKey)),
    "a840920f30f6acb0cbf68e91fc532da5bbc805521a7704cbef71201a5aba7ff8",
  );
  assert.equal(
    bytesToHex(await sha256Bytes(detSig)),
    "7bdf0f4e7e9472ab635a03282f9abfad6b86404f32808a82ab67abb61f169a04",
  );
});

test("CAP-0067 W... StrKey, transfer/mint parsing, filters, and fail-closed rejections", async () => {
  const vaultId = xdr.ContractId ? null : null;
  const sender = Keypair.random().publicKey();
  const cVault = "CA3X5ELS2M7SJWVPDBZNZQUI4VWM27SYPZPGX6AAPZROUX4HRCOUPLWL";
  const sacId = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
  const fakeSacId = "CDOT3ABZIZ42C43HIVMHMOLDY6T7PKHTTZQYS5POBAPCZKVVD4Y3EW57";
  void vaultId;

  const muxId = 18_446_744_073_709_551_610n;
  const wAddr = encodeMuxedContractAddress(cVault, muxId);
  assert.equal(wAddr.startsWith("W"), true);

  const decoded = decodeMuxedContractAddress(wAddr);
  assert.equal(decoded.contractId, cVault);
  assert.equal(decoded.muxId, muxId);
  assert.equal(decoded.versionByte, 0xb0);
  assert.equal(decoded.versionPrefix, "W");
  assert.match(decoded.crc16Hex, /^[0-9a-f]{4}$/);
  assert.match(decoded.contractIdHex, /^[0-9a-f]{64}$/);
  assert.match(decoded.muxIdHex, /^[0-9a-f]{16}$/);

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
    inSuccessfulContractCall: true,
    contractId: sacId,
    topic: [
      xdr.ScVal.scvSymbol("transfer"),
      Address.fromString(sender).toScVal(),
      Address.fromString(cVault).toScVal(),
      xdr.ScVal.scvString("native"),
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
      Address.fromString(cVault).toScVal(),
      xdr.ScVal.scvString("TUSD"),
    ],
    value: makeMapVal(7_500_000n, 9999n),
  };

  const legacyMintEvt = {
    ...mintEvt,
    topic: [
      xdr.ScVal.scvSymbol("mint"),
      Address.fromString(sender).toScVal(),
      Address.fromString(cVault).toScVal(),
      xdr.ScVal.scvString("TUSD"),
    ],
  };

  const cases = [
    [{ ...transferEvt, type: "diagnostic" }, "NON_CONTRACT_EVENT"],
    [legacyMintEvt, "MALFORMED_MINT_TOPICS"],
    [{ ...transferEvt, contractId: fakeSacId }, "UNTRUSTED_CONTRACT_ID"],
    [{ ...transferEvt, inSuccessfulContractCall: false }, "FAILED_CONTRACT_CALL"],
    [
      {
        ...transferEvt,
        topic: [
          xdr.ScVal.scvSymbol("transfer"),
          Address.fromString(cVault).toScVal(),
          Address.fromString(cVault).toScVal(),
          xdr.ScVal.scvString("native"),
        ],
      },
      "SELF_TRANSFER",
    ],
    [
      {
        ...transferEvt,
        value: xdr.ScVal.scvMap([
          new xdr.ScMapEntry({
            key: xdr.ScVal.scvSymbol("amount"),
            val: xdr.ScVal.scvString("100"),
          }),
          new xdr.ScMapEntry({
            key: xdr.ScVal.scvSymbol("to_muxed_id"),
            val: xdr.ScVal.scvString(""),
          }),
        ]),
      },
      "MALFORMED_EVENT",
    ],
    [{ ...transferEvt, txHash: "" }, "MISSING_TX_HASH"],
    [{ ...transferEvt, id: "" }, "MISSING_EVENT_ID"],
    [{ ...transferEvt, topic: ["NOT_VALID_BASE64!!!", "BAD", "XDR"] }, "MALFORMED_EVENT"],
  ];

  for (const [evt, expectedReason] of cases) {
    const res = await classifyCap67DepositEvent(evt, {
      vaultContractId: cVault,
      allowedSacIds: [sacId],
    });
    assert.equal(res.accepted, false);
    assert.equal(res.reason, expectedReason);
  }

  // Batch continues cleanly even with poisoned malformed event inside
  const valid = await parseCap67DepositEvents(
    [transferEvt, cases[8][0], mintEvt, cases[2][0]],
    { vaultContractId: cVault, allowedSacIds: [sacId] },
  );
  assert.equal(valid.length, 2);
  assert.equal(valid[0].kind, "transfer");
  assert.equal(valid[0].muxId, 1042n);
  assert.equal(valid[1].kind, "mint");
  assert.equal(valid[1].muxId, 9999n);

  const canonicalRef = await computeAttributionRefHash({
    txHash: transferEvt.txHash,
    eventId: transferEvt.id,
  });
  assert.deepEqual(valid[0].refHash, canonicalRef);

  const filters = buildCap67DepositFilters({
    vaultContractId: cVault,
    allowedSacIds: [sacId, sacId, sacId, sacId, sacId, fakeSacId],
  });
  assert.equal(filters.length, 4);
  assert.equal(filters[0].contractIds.length, 5);
  assert.equal(filters[2].contractIds.length, 1);
  assert.equal(filters[0].topics[0][1], "*");
  assert.equal(filters[1].topics[0][2], "**");
});

test("CAP-0088 extractCloseTimeMs handles signedMs, emptyTxSetMs, and legacy basic fallback", () => {
  const baseHeader = {
    ledgerVersion: 30,
    previousLedgerHash: new Uint8Array(32),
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
  };

  const lcSig = new xdr.LedgerCloseValueSignature({
    nodeId: xdr.PublicKey.publicKeyTypeEd25519(new Uint8Array(32)),
    signature: new Uint8Array(64),
  });

  const msHeader = new xdr.LedgerHeader({
    ...baseHeader,
    scpValue: new xdr.StellarValue({
      txSetHash: new Uint8Array(32),
      closeTime: xdr.Uint64.fromString("1797265143"),
      upgrades: [],
      ext: xdr.StellarValueExt.stellarValueSignedMs(
        new xdr.StellarValueSignedMsValue({
          closeTimeMs: xdr.Uint64.fromString("1797265143789"),
          lcValueSignature: lcSig,
        }),
      ),
    }),
  });
  const msDecoded = extractCloseTimeMs(msHeader.toXdr("base64"));
  assert.equal(msDecoded.hasMillisecondPrecision, true);
  assert.equal(msDecoded.closeTimeMs, 1797265143789n);

  const emptyMsHeader = new xdr.LedgerHeader({
    ...baseHeader,
    scpValue: new xdr.StellarValue({
      txSetHash: new Uint8Array(32),
      closeTime: xdr.Uint64.fromString("1797265150"),
      upgrades: [],
      ext: xdr.StellarValueExt.stellarValueEmptyTxSetMs(
        new xdr.StellarValueProposedMsValue({
          closeTimeMs: xdr.Uint64.fromString("1797265150321"),
          txSetHash: new Uint8Array(32),
          previousLedgerHash: new Uint8Array(32),
          previousLedgerVersion: 30,
          lcValueSignature: lcSig,
        }),
      ),
    }),
  });
  const emptyMsDecoded = extractCloseTimeMs(emptyMsHeader);
  assert.equal(emptyMsDecoded.hasMillisecondPrecision, true);
  assert.equal(emptyMsDecoded.closeTimeMs, 1797265150321n);

  const histEntry = new xdr.LedgerHeaderHistoryEntry({
    hash: new Uint8Array(32),
    header: new xdr.LedgerHeader({
      ...baseHeader,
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

test("sim.js preserves high inclusion fees, catches restorePreamble, supports delegates, and fails over", async () => {
  const vaultId = "CA3X5ELS2M7SJWVPDBZNZQUI4VWM27SYPZPGX6AAPZROUX4HRCOUPLWL";
  const kp = Keypair.random();
  const acc = new Account(kp.publicKey(), "10");
  const callerFee = 1_000_000;
  const tx = new TransactionBuilder(acc, {
    fee: String(callerFee),
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(new Contract(vaultId).call("activate_pq_only_mode"))
    .setTimeout(30)
    .build();

  const recordedEntry = makeValidEntryFor(vaultId, tx.operations[0]);
  const sd1 = new SorobanDataBuilder().setResourceFee(50_000).setResources(1_000_000, 0, 0);
  const sd2 = new SorobanDataBuilder().setResourceFee(75_000).setResources(5_500_000, 0, 0);

  let enforceCalled = false;
  const mockServer = {
    async simulateTransaction(simTx, _addl, authMode) {
      if (authMode === "enforce") {
        enforceCalled = true;
        // Must have omitted prior sorobanData before Pass 2 so assembleTransaction won't subtract sim1 fee!
        assert.equal(Number(simTx.fee), callerFee);
        return {
          _parsed: true,
          latestLedger: 1001,
          minResourceFee: "75000",
          transactionData: sd2,
          events: [],
          result: { auth: [], retval: xdr.ScVal.scvVoid() },
        };
      }
      return {
        _parsed: true,
        latestLedger: 1000,
        minResourceFee: "50000",
        transactionData: sd1,
        events: [],
        result: { auth: [recordedEntry], retval: xdr.ScVal.scvVoid() },
      };
    },
  };

  const stages = [];
  const prepared = await prepareAndSignPqTransaction({
    server: mockServer,
    tx,
    vaultContractId: vaultId,
    signPayload: () => xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("MockSig")]),
    feePayerKeypair: kp,
    networkPassphrase: Networks.TESTNET,
    onStage: (stage) => stages.push(stage),
  });
  assert.equal(enforceCalled, true);
  assert.equal(prepared.totalFeeStroops, callerFee + 75_000);
  assert.equal(prepared.cpuInstructions, 5_500_000);
  assert.equal(prepared.tx.signatures.length, 1);
  assert.equal(typeof prepared.signMs, "number");
  assert.deepEqual(stages, [
    "pass1_start",
    "pass1_done",
    "sign_start",
    "sign_done",
    "pass2_start",
    "pass2_done",
  ]);

  // Pass 2 simulation error attaches rawHostError, contractErrorCode, and contractErrorName
  const diagErr = new xdr.DiagnosticEvent({
    inSuccessfulContractCall: false,
    event: new xdr.ContractEvent({
      ext: xdr.ExtensionPoint.v0(),
      contractId: null,
      type: xdr.ContractEventType.diagnostic,
      body: xdr.ContractEventBody.v0(
        new xdr.ContractEventV0({
          topics: [xdr.ScVal.scvSymbol("error"), xdr.ScVal.scvError(xdr.ScError.sceContract(8))],
          data: xdr.ScVal.scvString("auth rejected"),
        }),
      ),
    }),
  });
  assert.equal(MUX204_ERROR_NAMES[8], "PqOnlyModeActive");
  await assert.rejects(
    () =>
      prepareAndSignPqTransaction({
        server: {
          async simulateTransaction(_t, _a, mode) {
            return mode === "enforce"
              ? {
                  error: "HostError: Error(Auth, InvalidAction)",
                  events: [diagErr],
                }
              : {
                  _parsed: true,
                  latestLedger: 1000,
                  minResourceFee: "50000",
                  transactionData: sd1,
                  events: [],
                  result: { auth: [recordedEntry], retval: xdr.ScVal.scvVoid() },
                };
          },
        },
        tx,
        vaultContractId: vaultId,
        signPayload: () => xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("MockSig")]),
        networkPassphrase: Networks.TESTNET,
      }),
    (err) =>
      err.simulationPass === 2 &&
      err.rawHostError === "HostError: Error(Auth, InvalidAction)" &&
      err.contractErrorCode === 8 &&
      err.contractErrorName === "PqOnlyModeActive",
  );

  // Pass 1 contract body rejection (e.g., #37 UpgradeTimelocked) also attaches structured error fields
  await assert.rejects(
    () =>
      prepareAndSignPqTransaction({
        server: {
          async simulateTransaction() {
            return {
              error: "HostError: Error(Contract, #37)",
              events: [],
            };
          },
        },
        tx,
        vaultContractId: vaultId,
        signPayload: () => xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("MockSig")]),
        networkPassphrase: Networks.TESTNET,
      }),
    (err) =>
      err.simulationPass === 1 &&
      err.rawHostError === "HostError: Error(Contract, #37)" &&
      err.contractErrorCode === 37 &&
      err.contractErrorName === "UpgradeTimelocked",
  );

  // Pass 1 external-contract rejection (e.g., SAC #10 BalanceError) preserves code without mux204 error name
  const externalSacId = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
  const extTx = new TransactionBuilder(acc, {
    fee: String(callerFee),
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(new Contract(externalSacId).call("balance", new Address(vaultId).toScVal()))
    .setTimeout(30)
    .build();
  await assert.rejects(
    () =>
      prepareAndSignPqTransaction({
        server: {
          async simulateTransaction() {
            return {
              error: "HostError: Error(Contract, #10)",
              events: [],
            };
          },
        },
        tx: extTx,
        vaultContractId: vaultId,
        signPayload: () => xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("MockSig")]),
        networkPassphrase: Networks.TESTNET,
      }),
    (err) =>
      err.simulationPass === 1 &&
      err.rawHostError === "HostError: Error(Contract, #10)" &&
      err.contractErrorCode === 10 &&
      err.contractErrorName === null,
  );

  // RestoreRequiredError surfaced cleanly when restorePreamble is present
  await assert.rejects(
    () =>
      prepareAndSignPqTransaction({
        server: {
          async simulateTransaction() {
            return {
              _parsed: true,
              latestLedger: 1000,
              minResourceFee: "10000",
              transactionData: sd1,
              restorePreamble: { minResourceFee: "100", transactionData: sd1 },
            };
          },
        },
        tx,
        vaultContractId: vaultId,
        signPayload: () => xdr.ScVal.scvVoid(),
        networkPassphrase: Networks.TESTNET,
      }),
    (err) => err instanceof RestoreRequiredError && Boolean(err.restorePreamble),
  );

  // Delegate credentials supported cleanly in Pass 1 & Pass 2 verification
  const delegateEntry = new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsAddressWithDelegates(
      new xdr.SorobanAddressCredentialsWithDelegates({
        addressCredentials: new xdr.SorobanAddressCredentials({
          address: Address.fromString(vaultId).toScAddress(),
          nonce: xdr.Int64.fromString("43"),
          signatureExpirationLedger: 0,
          signature: xdr.ScVal.scvVoid(),
        }),
        delegates: [],
      }),
    ),
    rootInvocation: recordedEntry.rootInvocation,
  });
  const delPrep = await prepareAndSignPqTransaction({
    server: {
      async simulateTransaction(_t, _a, mode) {
        return mode === "enforce"
          ? {
              _parsed: true,
              latestLedger: 1001,
              minResourceFee: "75000",
              transactionData: sd2,
              events: [],
              result: { auth: [], retval: xdr.ScVal.scvVoid() },
            }
          : {
              _parsed: true,
              latestLedger: 1000,
              minResourceFee: "50000",
              transactionData: sd1,
              events: [],
              result: { auth: [delegateEntry], retval: xdr.ScVal.scvVoid() },
            };
      },
    },
    tx,
    vaultContractId: vaultId,
    signPayload: () => xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("DelSig")]),
    networkPassphrase: Networks.TESTNET,
  });
  assert.equal(
    delPrep.tx.operations[0].auth[0].credentials.type,
    "sorobanCredentialsAddressWithDelegates",
  );

  const failover = createFailoverRpcServer(["https://rpc1.example", "https://rpc2.example"]);
  assert.equal(typeof failover.simulateTransaction, "function");

  await assert.rejects(
    () =>
      prepareAndSignPqTransaction({
        server: mockServer,
        tx,
        vaultContractId: vaultId,
        signPayload: () => xdr.ScVal.scvVoid(),
        networkPassphrase: Networks.TESTNET,
        expirationLeadLedgers: 0,
      }),
    /positive integer/,
  );

  await assert.rejects(
    () =>
      prepareAndSignPqTransaction({
        server: mockServer,
        tx,
        vaultContractId: "CDOT3ABZIZ42C43HIVMHMOLDY6T7PKHTTZQYS5POBAPCZKVVD4Y3EW57",
        signPayload: () => xdr.ScVal.scvVoid(),
        networkPassphrase: Networks.TESTNET,
      }),
    /matched vaultContractId/,
  );
});

test("Draft SEP-43 submitOperations returns unknown on timeout, retryable on TRY_AGAIN_LATER, and never mutates sourceAccount seq", async () => {
  const kp = Keypair.random();
  const opB64 = Operation.bumpSequence({ bumpTo: "105" }).toXdr("base64");
  const callerAcc = new Account(kp.publicKey(), "100");

  const unknownRes = await submitOperations([opB64], {
    server: {
      async sendTransaction() {
        throw new Error("RPC network timeout");
      },
    },
    sourceAccount: callerAcc,
    feePayerKeypair: kp,
    networkPassphrase: Networks.TESTNET,
  });
  assert.equal(unknownRes.status, "unknown");
  assert.match(unknownRes.txHash, /^[0-9a-f]{64}$/);
  assert.equal(callerAcc.sequenceNumber(), "100");

  const retryRes = await submitOperations([opB64], {
    server: {
      async sendTransaction() {
        return { status: "TRY_AGAIN_LATER", hash: "00" };
      },
    },
    sourceAccount: new Account(kp.publicKey(), "101"),
    feePayerKeypair: kp,
    networkPassphrase: Networks.TESTNET,
  });
  assert.equal(retryRes.status, "retryable");
  assert.match(retryRes.txHash, /^[0-9a-f]{64}$/);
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
