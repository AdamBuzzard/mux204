import assert from "node:assert/strict";
import http from "node:http";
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
  rpc,
  xdr,
} from "@stellar/stellar-sdk";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import {
  CTX_COLD_RECOVERY,
  CTX_OPERATOR,
  CTX_SOVEREIGN,
  ML_DSA_SIZES,
  MUX204_ERROR_NAMES,
  OPERATOR_SCHEME,
  PQ_SCHEME,
  RestoreRequiredError,
  assembleSorobanTxSafe,
  buildCap67DepositFilters,
  bytesToHex,
  classifyCap67DepositEvent,
  computeAttributionRefHash,
  createFailoverRpcServer,
  decodeMuxedContractAddress,
  encodeColdRecoveryWitnessSig,
  encodeHybridSig,
  encodeMuxedContractAddress,
  encodeOperatorEd25519Sig,
  encodeOperatorMlDsa44Sig,
  encodeSovereignMlDsaSig,
  extractCloseTimeMs,
  extractContractErrorCode,
  getMlDsaAlg,
  keygenMlDsa,
  normalizePqScheme,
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

test("CAP-0067 W-address StrKey, transfer/mint parsing, filters, and fail-closed rejections", async () => {
  const sender = Keypair.random().publicKey();
  const cVault = "CA3X5ELS2M7SJWVPDBZNZQUI4VWM27SYPZPGX6AAPZROUX4HRCOUPLWL";
  const sacId = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
  const fakeSacId = "CDOT3ABZIZ42C43HIVMHMOLDY6T7PKHTTZQYS5POBAPCZKVVD4Y3EW57";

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

  // CAP-0015 FeeBumpTransaction overflow fallback when resourceFee > uint32::MAX
  const highFeeKp = Keypair.random();
  const sdHigh = new SorobanDataBuilder()
    .setResourceFee(10_500_000_000)
    .setResources(5_500_000, 0, 0);
  const simHigh = {
    _parsed: true,
    latestLedger: 1001,
    minResourceFee: "10500000000",
    transactionData: sdHigh,
    events: [],
    result: { auth: [], retval: xdr.ScVal.scvVoid() },
  };
  const signedAuthTx = TransactionBuilder.cloneFrom(tx, {
    networkPassphrase: Networks.TESTNET,
  })
    .clearOperations()
    .addOperation(
      Operation.invokeHostFunction({
        source: tx.operations[0].source,
        func: tx.operations[0].func,
        auth: [recordedEntry],
      }),
    )
    .build();
  const wrapped = assembleSorobanTxSafe(signedAuthTx, simHigh, {
    networkPassphrase: Networks.TESTNET,
    feePayerKeypair: highFeeKp,
  });
  assert.equal(wrapped.isFeeBump, true);
  assert.equal(wrapped.innerTx.fee, "0");
  assert.ok(BigInt(wrapped.tx.fee) > 10_500_000_000n);
  assert.equal(wrapped.innerTx.operations[0].auth.length, 1);
  assert.throws(
    () =>
      assembleSorobanTxSafe(signedAuthTx, simHigh, {
        networkPassphrase: Networks.TESTNET,
      }),
    /uint32 single-tx fee ceiling/i,
  );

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

test("mldsa.js: getMlDsaAlg, normalizePqScheme, unsupported scheme, and bad seed/payload/context/key length guards", () => {
  assert.equal(normalizePqScheme(PQ_SCHEME.MlDsa44), 0);
  assert.equal(normalizePqScheme("MlDsa44"), 0);
  assert.equal(normalizePqScheme(PQ_SCHEME.MlDsa65), 1);
  assert.equal(normalizePqScheme("MlDsa65"), 1);
  assert.equal(normalizePqScheme(PQ_SCHEME.MlDsa87), 2);
  assert.equal(normalizePqScheme("MlDsa87"), 2);

  assert.equal(typeof getMlDsaAlg("MlDsa44").sign, "function");
  assert.equal(typeof getMlDsaAlg(1).sign, "function");
  assert.equal(typeof getMlDsaAlg(2).verify, "function");

  assert.throws(() => normalizePqScheme(99), /Unsupported ML-DSA scheme/);
  assert.throws(() => normalizePqScheme("Ed25519"), /Unsupported ML-DSA scheme/);
  assert.throws(() => getMlDsaAlg("Ed25519"), /Unsupported ML-DSA scheme/);

  assert.throws(() => keygenMlDsa(PQ_SCHEME.MlDsa44, new Uint8Array(31)), /32-byte Uint8Array/);
  assert.throws(() => keygenMlDsa(PQ_SCHEME.MlDsa65, new Uint8Array(33)), /32-byte Uint8Array/);
  const randomKp44 = keygenMlDsa(PQ_SCHEME.MlDsa44);
  assert.equal(randomKp44.publicKey.length, 1312);

  const payload = new Uint8Array(32).fill(0x2a);
  const kp44 = keygenMlDsa(PQ_SCHEME.MlDsa44, new Uint8Array(32).fill(1));
  const kp65 = keygenMlDsa(PQ_SCHEME.MlDsa65, new Uint8Array(32).fill(2));
  const kp87 = keygenMlDsa(PQ_SCHEME.MlDsa87, new Uint8Array(32).fill(3));

  assert.throws(() => signMlDsa(PQ_SCHEME.MlDsa44, new Uint8Array(31), kp44.secretKey), /32-byte/);
  assert.throws(
    () => signMlDsa(PQ_SCHEME.MlDsa44, payload, kp44.secretKey, new Uint8Array(256)),
    /at most 255 bytes/,
  );
  assert.throws(() => signMlDsa(PQ_SCHEME.MlDsa44, payload, new Uint8Array(2559)), /2560 bytes/);
  assert.throws(() => signMlDsa(PQ_SCHEME.MlDsa65, payload, new Uint8Array(4031)), /4032 bytes/);
  assert.throws(() => signMlDsa(PQ_SCHEME.MlDsa87, payload, new Uint8Array(4895)), /4896 bytes/);

  const sig65 = signMlDsa(PQ_SCHEME.MlDsa65, payload, kp65.secretKey, CTX_SOVEREIGN);
  const badSig = Uint8Array.from(sig65);
  badSig[10] ^= 0x01;
  const badPayload = Uint8Array.from(payload);
  badPayload[0] ^= 0x01;

  assert.equal(verifyMlDsa(PQ_SCHEME.MlDsa65, badSig, payload, kp65.publicKey, CTX_SOVEREIGN), false);
  assert.equal(verifyMlDsa(PQ_SCHEME.MlDsa65, sig65, badPayload, kp65.publicKey, CTX_SOVEREIGN), false);
  assert.equal(
    verifyMlDsa(PQ_SCHEME.MlDsa65, sig65.subarray(0, 100), payload, kp65.publicKey, CTX_SOVEREIGN),
    false,
  );
  const sig87 = signMlDsa(PQ_SCHEME.MlDsa87, payload, kp87.secretKey, CTX_COLD_RECOVERY);
  assert.throws(
    () => verifyMlDsa(PQ_SCHEME.MlDsa87, sig87, payload, new Uint8Array(10), CTX_COLD_RECOVERY),
    /2592 bytes/,
  );
});

test("mldsa.js: signature XDR encoders validate exact byte lengths across all 5 VaultSignature variants", async () => {
  assert.equal(OPERATOR_SCHEME.Ed25519, 0);
  assert.equal(OPERATOR_SCHEME.MlDsa44, 1);

  const b32 = new Uint8Array(32).fill(0x11);
  const b64 = new Uint8Array(64).fill(0x22);
  const edOp = encodeOperatorEd25519Sig(b32, b64);
  assert.equal(edOp.vec.length, 3);
  assert.equal(edOp.vec[0].sym.toString(), "OperatorEd25519");

  assert.throws(() => encodeOperatorEd25519Sig(new Uint8Array(31), b64), /opId32 must be 32 bytes/);
  assert.throws(() => encodeOperatorEd25519Sig(b32, new Uint8Array(63)), /edSig64 must be 64 bytes/);

  assert.throws(
    () => encodeOperatorMlDsa44Sig(new Uint8Array(31), new Uint8Array(2420)),
    /opId32 must be 32 bytes/,
  );
  assert.throws(
    () => encodeOperatorMlDsa44Sig(b32, new Uint8Array(3309)),
    /ML-DSA-44 signature must be 2420 bytes/,
  );

  assert.throws(() => encodeHybridSig(new Uint8Array(31), b64, b32, new Uint8Array(3309)), /edPk32/);
  assert.throws(() => encodeHybridSig(b32, new Uint8Array(63), b32, new Uint8Array(3309)), /edSig64/);
  assert.throws(
    () => encodeHybridSig(b32, b64, new Uint8Array(31), new Uint8Array(3309)),
    /pqPkHash32/,
  );
  assert.throws(
    () => encodeHybridSig(b32, b64, b32, new Uint8Array(100)),
    /valid FIPS 204 ML-DSA signature/,
  );

  const kp87 = keygenMlDsa(PQ_SCHEME.MlDsa87, new Uint8Array(32).fill(15));
  const payload = new Uint8Array(32).fill(0x77);
  const sig87 = signMlDsa(PQ_SCHEME.MlDsa87, payload, kp87.secretKey, CTX_COLD_RECOVERY);
  assert.throws(
    () => encodeColdRecoveryWitnessSig(PQ_SCHEME.MlDsa87, new Uint8Array(1952), sig87),
    /ML-DSA-87 public key must be 2592 bytes/,
  );
  assert.throws(
    () => encodeColdRecoveryWitnessSig(PQ_SCHEME.MlDsa87, kp87.publicKey, new Uint8Array(3309)),
    /ML-DSA-87 signature must be 4627 bytes/,
  );

  const sov44 = encodeSovereignMlDsaSig(
    await sha256Bytes(new Uint8Array(1312).fill(1)),
    new Uint8Array(2420),
  );
  assert.equal(sov44.vec[0].sym.toString(), "SovereignMlDsa");
});

test("cap67.js: W-address StrKey boundary values (0n, u64::MAX) and invalid C-address/W-address errors", () => {
  const cVault = "CA3X5ELS2M7SJWVPDBZNZQUI4VWM27SYPZPGX6AAPZROUX4HRCOUPLWL";

  const wZero = encodeMuxedContractAddress(cVault, 0n);
  const dZero = decodeMuxedContractAddress(wZero);
  assert.equal(dZero.contractId, cVault);
  assert.equal(dZero.muxId, 0n);
  assert.equal(dZero.muxIdHex, "0000000000000000");

  const u64Max = 18_446_744_073_709_551_615n;
  const wMax = encodeMuxedContractAddress(cVault, u64Max);
  const dMax = decodeMuxedContractAddress(wMax);
  assert.equal(dMax.contractId, cVault);
  assert.equal(dMax.muxId, u64Max);
  assert.equal(dMax.muxIdHex, "ffffffffffffffff");

  assert.throws(() => encodeMuxedContractAddress(cVault, -1n), RangeError);
  assert.throws(() => encodeMuxedContractAddress(cVault, u64Max + 1n), RangeError);
  assert.throws(() => encodeMuxedContractAddress(Keypair.random().publicKey(), 1n), TypeError);
  assert.throws(() => decodeMuxedContractAddress(cVault), TypeError);

  const corrupted = `${wZero.slice(0, -1)}${wZero.endsWith("A") ? "B" : "A"}`;
  assert.throws(() => decodeMuxedContractAddress(corrupted), TypeError);
});

test("cap67.js: classifyCap67DepositEvent covers base64 RPC XDR inputs and every rejection reason", async () => {
  const sender = Keypair.random().publicKey();
  const otherDest = Keypair.random().publicKey();
  const cVault = "CA3X5ELS2M7SJWVPDBZNZQUI4VWM27SYPZPGX6AAPZROUX4HRCOUPLWL";
  const sacId = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";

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

  const baseEvt = {
    id: "0010-0001",
    txHash: "cc".repeat(32),
    ledger: 555,
    inSuccessfulContractCall: true,
    type: "contract",
    contractId: sacId,
    topic: [
      xdr.ScVal.scvSymbol("transfer").toXdr("base64"),
      Address.fromString(sender).toScVal().toXdr("base64"),
      Address.fromString(cVault).toScVal().toXdr("base64"),
      xdr.ScVal.scvString("native").toXdr("base64"),
    ],
    value: makeMapVal(1_250_000n, 42n).toXdr("base64"),
  };

  const okRes = await classifyCap67DepositEvent(baseEvt, {
    vaultContractId: cVault,
    allowedSacIds: [sacId],
  });
  assert.equal(okRes.accepted, true);
  assert.equal(okRes.deposit.amount, 1_250_000n);
  assert.equal(okRes.deposit.muxId, 42n);

  const rejections = [
    [
      {
        ...baseEvt,
        topic: baseEvt.topic.slice(0, 2),
      },
      "MISSING_TOPICS",
    ],
    [
      {
        ...baseEvt,
        topic: baseEvt.topic.slice(0, 3),
      },
      "MALFORMED_TRANSFER_TOPICS",
    ],
    [
      {
        ...baseEvt,
        topic: [
          xdr.ScVal.scvSymbol("burn"),
          Address.fromString(sender).toScVal(),
          xdr.ScVal.scvString("native"),
        ],
      },
      "IGNORED_EVENT_TYPE",
    ],
    [
      {
        ...baseEvt,
        topic: [
          xdr.ScVal.scvSymbol("transfer"),
          Address.fromString(sender).toScVal(),
          Address.fromString(otherDest).toScVal(),
          xdr.ScVal.scvString("native"),
        ],
      },
      "WRONG_DESTINATION",
    ],
    [
      {
        ...baseEvt,
        value: xdr.ScVal.scvI128(
          new xdr.Int128Parts({
            hi: xdr.Int64.fromString("0"),
            lo: xdr.Uint64.fromString("100"),
          }),
        ),
      },
      "MISSING_MUXED_ID",
    ],
    [
      {
        ...baseEvt,
        value: makeMapVal(0n, 42n),
      },
      "NON_POSITIVE_AMOUNT",
    ],
  ];

  for (const [evt, expected] of rejections) {
    const out = await classifyCap67DepositEvent(evt, {
      vaultContractId: cVault,
      allowedSacIds: [sacId],
    });
    assert.equal(out.accepted, false);
    assert.equal(out.reason, expected);
  }

  await assert.rejects(
    () => classifyCap67DepositEvent(baseEvt, { vaultContractId: "BAD", allowedSacIds: [sacId] }),
    TypeError,
  );
  await assert.rejects(
    () => classifyCap67DepositEvent(baseEvt, { vaultContractId: cVault, allowedSacIds: [] }),
    TypeError,
  );
  assert.throws(() => buildCap67DepositFilters({ vaultContractId: "BAD", allowedSacIds: [sacId] }), TypeError);
  assert.throws(() => buildCap67DepositFilters({ vaultContractId: cVault, allowedSacIds: [] }), TypeError);
  await assert.rejects(() => computeAttributionRefHash({ txHash: "", eventId: "1" }), TypeError);
  await assert.rejects(() => computeAttributionRefHash({ txHash: "aa", eventId: "" }), TypeError);
});

test("cap88.js: extractCloseTimeMs decodes base64 LedgerHeaderHistoryEntry and rejects invalid inputs", () => {
  const baseHeader = {
    ledgerVersion: 30,
    previousLedgerHash: new Uint8Array(32),
    txSetResultHash: new Uint8Array(32),
    bucketListHash: new Uint8Array(32),
    ledgerSeq: 6250000,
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
  const signedHeader = new xdr.LedgerHeader({
    ...baseHeader,
    scpValue: new xdr.StellarValue({
      txSetHash: new Uint8Array(32),
      closeTime: xdr.Uint64.fromString("1797270000"),
      upgrades: [],
      ext: xdr.StellarValueExt.stellarValueSignedMs(
        new xdr.StellarValueSignedMsValue({
          closeTimeMs: xdr.Uint64.fromString("1797270000456"),
          lcValueSignature: lcSig,
        }),
      ),
    }),
  });
  const histEntry = new xdr.LedgerHeaderHistoryEntry({
    hash: new Uint8Array(32),
    header: signedHeader,
    ext: xdr.LedgerHeaderHistoryEntryExt.v0(),
  });

  const histDecoded = extractCloseTimeMs(histEntry.toXdr("base64"));
  assert.equal(histDecoded.hasMillisecondPrecision, true);
  assert.equal(histDecoded.closeTimeMs, 1797270000456n);

  const objDecoded = extractCloseTimeMs({ headerXdr: signedHeader.toXdr("base64") });
  assert.equal(objDecoded.closeTimeMs, 1797270000456n);

  assert.throws(() => extractCloseTimeMs(null), TypeError);
  assert.throws(() => extractCloseTimeMs({}), TypeError);
  assert.throws(() => extractCloseTimeMs("!!!not-valid-xdr!!!"));
});

test("sim.js: createFailoverRpcServer retries transient 503, fails over to healthy URL, and aborts on 400", async () => {
  assert.throws(() => createFailoverRpcServer([]), TypeError);

  const startServer = (handler) =>
    new Promise((resolve) => {
      const srv = http.createServer((req, res) => {
        const chunks = [];
        req.on("data", (c) => chunks.push(c));
        req.on("end", () => handler(req, res, Buffer.concat(chunks).toString("utf8")));
      });
      srv.listen(0, "127.0.0.1", () => {
        const addr = srv.address();
        resolve({ srv, url: `http://127.0.0.1:${addr.port}`, close: () => new Promise((r) => srv.close(r)) });
      });
    });

  // Case A: Failover from failing 503 URL to healthy URL
  let s1Calls = 0;
  let s2Calls = 0;
  const s1 = await startServer((_req, res) => {
    s1Calls += 1;
    res.writeHead(503, { "content-type": "application/json" });
    res.end("{}");
  });
  const s2 = await startServer((_req, res, body) => {
    s2Calls += 1;
    const reqJson = JSON.parse(body || "{}");
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ jsonrpc: "2.0", id: reqJson.id ?? 1, result: { status: "healthy" } }));
  });
  try {
    const client = createFailoverRpcServer([s1.url, s2.url], { allowHttp: true });
    const h1 = await client.getHealth();
    const h2 = await client.getHealth();
    assert.equal(h1.status, "healthy");
    assert.equal(h2.status, "healthy");
    assert.equal(s1Calls, 1);
    assert.equal(s2Calls, 2);
  } finally {
    await s1.close();
    await s2.close();
  }

  // Case B: Single-URL retry (503 x2 -> 200)
  let retryCalls = 0;
  const sRetry = await startServer((_req, res, body) => {
    retryCalls += 1;
    if (retryCalls < 3) {
      res.writeHead(503);
      res.end("busy");
      return;
    }
    const reqJson = JSON.parse(body || "{}");
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ jsonrpc: "2.0", id: reqJson.id ?? 1, result: { status: "healthy" } }));
  });
  try {
    const singleClient = createFailoverRpcServer([sRetry.url], { allowHttp: true });
    const res = await singleClient.getHealth();
    assert.equal(res.status, "healthy");
    assert.equal(retryCalls, 3);
  } finally {
    await sRetry.close();
  }

  // Case C: Non-retryable 400 aborts immediately without retry
  let badCalls = 0;
  const sBad = await startServer((_req, res) => {
    badCalls += 1;
    res.writeHead(400);
    res.end("bad request");
  });
  try {
    const badClient = createFailoverRpcServer([sBad.url], { allowHttp: true });
    await assert.rejects(() => badClient.getHealth());
    assert.equal(badCalls, 1);
  } finally {
    await sBad.close();
  }
});

test("sim.js: prepareAndSignPqTransaction handles multi-op guard, Pass-2 RestoreRequiredError, extraSigners, and noisy diagnostics", async () => {
  const vaultId = "CA3X5ELS2M7SJWVPDBZNZQUI4VWM27SYPZPGX6AAPZROUX4HRCOUPLWL";
  const kp = Keypair.random();
  const extraKp = Keypair.random();
  const acc = new Account(kp.publicKey(), "10");

  await assert.rejects(() => prepareAndSignPqTransaction({}), TypeError);

  const multiTx = new TransactionBuilder(acc, { fee: BASE_FEE, networkPassphrase: Networks.TESTNET })
    .addOperation(new Contract(vaultId).call("activate_pq_only_mode"))
    .addOperation(new Contract(vaultId).call("activate_pq_only_mode"))
    .setTimeout(30)
    .build();
  await assert.rejects(
    () =>
      prepareAndSignPqTransaction({
        server: { async simulateTransaction() {} },
        tx: multiTx,
        vaultContractId: vaultId,
        signPayload: () => xdr.ScVal.scvVoid(),
        networkPassphrase: Networks.TESTNET,
      }),
    TypeError,
  );

  const singleTx = new TransactionBuilder(new Account(kp.publicKey(), "11"), {
    fee: BASE_FEE,
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(new Contract(vaultId).call("activate_pq_only_mode"))
    .setTimeout(30)
    .build();
  const vaultEntry = makeValidEntryFor(vaultId, singleTx.operations[0]);
  const extraEntry = makeValidEntryFor(extraKp.publicKey(), singleTx.operations[0]);
  const sd = new SorobanDataBuilder().setResourceFee(50_000).setResources(1_000_000, 0, 0);

  // Pass-2 RestoreRequiredError
  await assert.rejects(
    () =>
      prepareAndSignPqTransaction({
        server: {
          async simulateTransaction(_t, _a, mode) {
            return mode === "enforce"
              ? {
                  _parsed: true,
                  latestLedger: 1001,
                  minResourceFee: "50000",
                  transactionData: sd,
                  restorePreamble: { minResourceFee: "200", transactionData: sd },
                }
              : {
                  _parsed: true,
                  latestLedger: 1000,
                  minResourceFee: "50000",
                  transactionData: sd,
                  events: [],
                  result: { auth: [vaultEntry], retval: xdr.ScVal.scvVoid() },
                };
          },
        },
        tx: singleTx,
        vaultContractId: vaultId,
        signPayload: () => xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("MockSig")]),
        networkPassphrase: Networks.TESTNET,
      }),
    (err) => err instanceof RestoreRequiredError && Boolean(err.restorePreamble),
  );

  // extraSigners authorizes non-vault account entries alongside vaultContractId
  const extraPrep = await prepareAndSignPqTransaction({
    server: {
      async simulateTransaction(_t, _a, mode) {
        return mode === "enforce"
          ? {
              _parsed: true,
              latestLedger: 1001,
              minResourceFee: "50000",
              transactionData: sd,
              events: [],
              result: { auth: [], retval: xdr.ScVal.scvVoid() },
            }
          : {
              _parsed: true,
              latestLedger: 1000,
              minResourceFee: "50000",
              transactionData: sd,
              events: [],
              result: { auth: [vaultEntry, extraEntry], retval: xdr.ScVal.scvVoid() },
            };
      },
    },
    tx: singleTx,
    vaultContractId: vaultId,
    signPayload: () => xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("VaultSig")]),
    extraSigners: [
      {
        address: extraKp.publicKey(),
        signer: extraKp,
      },
    ],
    networkPassphrase: Networks.TESTNET,
  });
  assert.equal(extraPrep.tx.operations[0].auth.length, 2);
  assert.notEqual(extraPrep.tx.operations[0].auth[1].credentials.value.signature.type, "scvVoid");

  // Noisy diagnostic event extraction tolerates invalid entries before valid DiagnosticEvent
  const validDiag = new xdr.DiagnosticEvent({
    inSuccessfulContractCall: false,
    event: new xdr.ContractEvent({
      ext: xdr.ExtensionPoint.v0(),
      contractId: null,
      type: xdr.ContractEventType.diagnostic,
      body: xdr.ContractEventBody.v0(
        new xdr.ContractEventV0({
          topics: [xdr.ScVal.scvSymbol("error"), xdr.ScVal.scvError(xdr.ScError.sceContract(13))],
          data: xdr.ScVal.scvString("over per tx cap"),
        }),
      ),
    }),
  });
  assert.equal(extractContractErrorCode(["NOT_BASE64!!!", validDiag.toXdr("base64")]), 13);
});

test("wallet.js: submitOperations confirmed & failed lifecycles with Soroban PQ pipeline and base64 Operation XDR", async () => {
  const vaultId = "CA3X5ELS2M7SJWVPDBZNZQUI4VWM27SYPZPGX6AAPZROUX4HRCOUPLWL";
  const kp = Keypair.random();
  const callerAcc = new Account(kp.publicKey(), "200");
  const rawOp = new Contract(vaultId).call("activate_pq_only_mode");
  const opB64 = rawOp.toXdr("base64");
  const tempTx = new TransactionBuilder(new Account(kp.publicKey(), "200"), {
    fee: BASE_FEE,
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(rawOp)
    .setTimeout(30)
    .build();
  const entry = makeValidEntryFor(vaultId, tempTx.operations[0]);
  const sd1 = new SorobanDataBuilder().setResourceFee(50_000).setResources(1_000_000, 0, 0);
  const sd2 = new SorobanDataBuilder().setResourceFee(75_000).setResources(5_100_000, 0, 0);

  let polls = 0;
  const mockServer = {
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
            result: { auth: [entry], retval: xdr.ScVal.scvVoid() },
          };
    },
    async sendTransaction() {
      return { status: "PENDING" };
    },
    async getTransaction() {
      polls += 1;
      if (polls === 1) {
        return { status: rpc.Api.GetTransactionStatus.NOT_FOUND };
      }
      return { status: rpc.Api.GetTransactionStatus.SUCCESS, ledger: 6260000 };
    },
  };

  const okOut = await submitOperations([opB64], {
    server: mockServer,
    sourceAccount: callerAcc,
    vaultContractId: vaultId,
    signPayload: () => xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("SovSig")]),
    feePayerKeypair: kp,
    networkPassphrase: Networks.TESTNET,
    pollIntervalMs: 5,
    pollTimeoutMs: 500,
  });
  assert.equal(okOut.status, "confirmed");
  assert.equal(okOut.ledger, 6260000);
  assert.match(okOut.txHash, /^[0-9a-f]{64}$/);
  assert.equal(okOut.prepared.cpuInstructions, 5_100_000);
  assert.equal(callerAcc.sequenceNumber(), "200");

  const bumpB64 = Operation.bumpSequence({ bumpTo: "205" }).toXdr("base64");
  const sendErrOut = await submitOperations([bumpB64], {
    server: {
      async sendTransaction() {
        return { status: "ERROR" };
      },
    },
    sourceAccount: callerAcc,
    feePayerKeypair: kp,
    networkPassphrase: Networks.TESTNET,
  });
  assert.equal(sendErrOut.status, "failed");
  assert.match(sendErrOut.txHash, /^[0-9a-f]{64}$/);

  const pollErrOut = await submitOperations([bumpB64], {
    server: {
      async sendTransaction() {
        return { status: "PENDING" };
      },
      async getTransaction() {
        return { status: rpc.Api.GetTransactionStatus.FAILED, ledger: 6260001 };
      },
    },
    sourceAccount: callerAcc,
    feePayerKeypair: kp,
    networkPassphrase: Networks.TESTNET,
    pollIntervalMs: 5,
    pollTimeoutMs: 200,
  });
  assert.equal(pollErrOut.status, "failed");
  assert.equal(pollErrOut.ledger, 6260001);

  await assert.rejects(
    () =>
      submitOperations([], {
        server: mockServer,
        sourceAccount: callerAcc,
        networkPassphrase: Networks.TESTNET,
      }),
    TypeError,
  );
});

test("utils.js: bytesToHex and sha256Bytes NIST vectors and string/Uint8Array parity", async () => {
  assert.equal(bytesToHex(new Uint8Array([0x00, 0x0a, 0xff])), "000aff");

  const abcStr = await sha256Bytes("abc");
  const abcBytes = await sha256Bytes(new TextEncoder().encode("abc"));
  assert.equal(
    bytesToHex(abcStr),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  );
  assert.deepEqual(abcStr, abcBytes);

  assert.equal(
    bytesToHex(await sha256Bytes("")),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  );
});

test("sim.js: MUX204_ERROR_NAMES maps every contract error discriminant 1..=40 without gaps", () => {
  const keys = Object.keys(MUX204_ERROR_NAMES);
  assert.equal(keys.length, 40);
  for (let i = 1; i <= 40; i++) {
    const name = MUX204_ERROR_NAMES[i];
    assert.equal(typeof name, "string");
    assert.match(name, /^[A-Z][A-Za-z0-9]+$/);
  }
});
