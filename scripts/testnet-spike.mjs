import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import {
  Address,
  Asset,
  BASE_FEE,
  Contract,
  Keypair,
  Networks,
  Operation,
  StrKey,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";

import {
  CTX_COLD_RECOVERY,
  CTX_OPERATOR,
  CTX_SOVEREIGN,
  OPERATOR_SCHEME,
  PQ_SCHEME,
  buildCap67DepositFilters,
  bytesToHex,
  classifyCap67DepositEvent,
  createFailoverRpcServer,
  encodeColdRecoveryWitnessSig,
  encodeHybridSig,
  encodeMuxedContractAddress,
  encodeOperatorEd25519Sig,
  encodeOperatorMlDsa44Sig,
  encodeSovereignMlDsaSig,
  extractCloseTimeMs,
  keygenMlDsa,
  parseCap67DepositEvents,
  prepareAndSignPqTransaction,
  sha256Bytes,
  signMlDsa,
  submitOperations,
} from "../packages/sdk/src/index.js";

const RPC_URLS = (
  process.env.STELLAR_RPC_URLS ??
  process.env.STELLAR_RPC_URL ??
  "https://soroban-testnet.stellar.org"
)
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);
const FRIENDBOT_URL = "https://friendbot.stellar.org";
const NETWORK = Networks.TESTNET;

const scU64 = (n) => xdr.ScVal.scvU64(xdr.Uint64.fromString(String(n)));
const scI128 = (n) => nativeToScVal(BigInt(n), { type: "i128" });
const scBytes = (u8) => xdr.ScVal.scvBytes(u8);
const scU32 = (n) => xdr.ScVal.scvU32(Number(n));
const scBool = (b) => xdr.ScVal.scvBool(Boolean(b));
const scAddr = (s) => Address.fromString(s).toScVal();

async function fundAccount(publicKey) {
  for (let attempt = 1; attempt <= 5; attempt++) {
    const res = await fetch(`${FRIENDBOT_URL}/?addr=${encodeURIComponent(publicKey)}`);
    if (res.ok) return;
    if (attempt === 5) {
      throw new Error(`Friendbot funding failed for ${publicKey} (${res.status})`);
    }
    await new Promise((r) => setTimeout(r, 1500 * attempt));
  }
}

async function sendAndConfirm(server, tx, signers = []) {
  for (const kp of signers) {
    tx.sign(kp);
  }
  const txHash = bytesToHex(tx.hash());
  const txBytes = tx.toEnvelope().toXdr().length;
  const sent = await server.sendTransaction(tx);
  if (sent.status === "ERROR") {
    throw new Error(`sendTransaction ERROR (${txHash}): ${JSON.stringify(sent.errorResult ?? sent)}`);
  }
  const deadline = Date.now() + 45_000;
  while (Date.now() < deadline) {
    const polled = await server.getTransaction(txHash);
    if (polled.status === rpc.Api.GetTransactionStatus.SUCCESS) {
      return {
        txHash,
        txBytes,
        ledger: polled.ledger,
        feeChargedStroops: Number(polled.resultXdr.feeCharged),
        returnValue: polled.returnValue,
      };
    }
    if (polled.status === rpc.Api.GetTransactionStatus.FAILED) {
      throw new Error(`Transaction FAILED on-chain (${txHash}) at ledger ${polled.ledger}`);
    }
    await new Promise((r) => setTimeout(r, 1200));
  }
  throw new Error(`Timed out confirming tx ${txHash}`);
}

async function submitStandardOp(server, sourceKp, op, signers = [sourceKp], { prepare = true } = {}) {
  const account = await server.getAccount(sourceKp.publicKey());
  const built = new TransactionBuilder(account, {
    fee: String(Number(BASE_FEE) * 100),
    networkPassphrase: NETWORK,
  })
    .addOperation(op)
    .setTimeout(60)
    .build();
  const tx = prepare ? await server.prepareTransaction(built) : built;
  return sendAndConfirm(server, tx, signers);
}

async function queryReadOnly(server, contractId, callerPublicKey, method, args = []) {
  const contract = new Contract(contractId);
  const caller = await server.getAccount(callerPublicKey);
  const tx = new TransactionBuilder(caller, {
    fee: BASE_FEE,
    networkPassphrase: NETWORK,
  })
    .addOperation(contract.call(method, ...args))
    .setTimeout(30)
    .build();
  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim)) {
    throw new Error(`Read-only ${method} failed: ${sim.error}`);
  }
  return scValToNative(sim.result.retval);
}

async function invokeWithVaultAuth(server, {
  vaultContractId,
  feePayerKp,
  contractId = vaultContractId,
  method,
  args,
  signPayload,
}) {
  const target = new Contract(contractId);
  const sourceAccount = await server.getAccount(feePayerKp.publicKey());
  const tx = new TransactionBuilder(sourceAccount, {
    fee: String(Number(BASE_FEE) * 100),
    networkPassphrase: NETWORK,
  })
    .addOperation(target.call(method, ...args))
    .setTimeout(60)
    .build();

  const prepared = await prepareAndSignPqTransaction({
    server,
    tx,
    vaultContractId,
    signPayload,
    feePayerKeypair: feePayerKp,
    networkPassphrase: NETWORK,
  });

  const confirmed = await sendAndConfirm(server, prepared.tx);
  assert.equal(confirmed.txBytes, prepared.txBytes);
  return {
    ...confirmed,
    cpuInstructions: prepared.cpuInstructions,
    txBytes: prepared.txBytes,
    minResourceFee: prepared.minResourceFee,
    totalFeeStroops: prepared.totalFeeStroops,
  };
}

function makeHybridSigner({ edSovKp, pq65, pq65Hash }) {
  return (payload32) => {
    const edSig = Uint8Array.from(edSovKp.sign(payload32));
    const pqSig = signMlDsa(PQ_SCHEME.MlDsa65, payload32, pq65.secretKey, CTX_SOVEREIGN);
    return encodeHybridSig(Uint8Array.from(edSovKp.rawPublicKey()), edSig, pq65Hash, pqSig);
  };
}

function makeSovereignPqSigner({ scheme = PQ_SCHEME.MlDsa65, pqKp, pqHash }) {
  return (payload32) => {
    const pqSig = signMlDsa(scheme, payload32, pqKp.secretKey, CTX_SOVEREIGN);
    return encodeSovereignMlDsaSig(pqHash, pqSig);
  };
}

async function main() {
  const server = createFailoverRpcServer(RPC_URLS);
  const wasmPath = path.resolve("target/wasm32v1-none/release/mux204.wasm");
  const wasmBytes = fs.readFileSync(wasmPath);
  const wasmHash = await sha256Bytes(wasmBytes);

  // Ephemeral RAM-only keys; secret seeds never leave RAM or hit stdout/disk.
  const deployerKp = Keypair.random();
  const customerKp = Keypair.random();
  const issuerKp = Keypair.random();
  const recipientKp = Keypair.random();
  const edSovKp = Keypair.random();
  const edOpKp = Keypair.random();

  const pq65 = keygenMlDsa(PQ_SCHEME.MlDsa65);
  const pq65Hash = await sha256Bytes(pq65.publicKey);
  const pq44 = keygenMlDsa(PQ_SCHEME.MlDsa44);
  const cold87 = keygenMlDsa(PQ_SCHEME.MlDsa87);
  const cold87Hash = await sha256Bytes(cold87.publicKey);
  const pq65New = keygenMlDsa(PQ_SCHEME.MlDsa65);

  console.log("0. Funding ephemeral Testnet RAM accounts via Friendbot...");
  await Promise.all([
    fundAccount(deployerKp.publicKey()),
    fundAccount(customerKp.publicKey()),
    fundAccount(issuerKp.publicKey()),
    fundAccount(recipientKp.publicKey()),
  ]);

  const tusdAsset = new Asset("TUSD", issuerKp.publicKey());
  const xlmSacId = Asset.native().contractId(NETWORK);
  const tusdSacId = tusdAsset.contractId(NETWORK);

  console.log("0b. Opening TUSD trustline on recipient & deploying TUSD SAC...");
  await submitStandardOp(
    server,
    recipientKp,
    Operation.changeTrust({ asset: tusdAsset }),
    [recipientKp],
    { prepare: false },
  );
  await submitStandardOp(
    server,
    deployerKp,
    Operation.createStellarAssetContract({ asset: tusdAsset }),
  );

  console.log("0c. Uploading & instantiating hardened mux204.wasm on live Stellar Testnet...");
  await submitStandardOp(server, deployerKp, Operation.uploadContractWasm({ wasm: wasmBytes }));

  const salt = globalThis.crypto.getRandomValues(new Uint8Array(32));
  const deployTx = await submitStandardOp(
    server,
    deployerKp,
    Operation.createCustomContract({
      address: Address.fromString(deployerKp.publicKey()),
      wasmHash,
      salt,
      constructorArgs: [
        scBytes(Uint8Array.from(edSovKp.rawPublicKey())),
        scU32(PQ_SCHEME.MlDsa65),
        scBytes(pq65.publicKey),
        scBytes(cold87Hash),
        xdr.ScVal.scvVoid(),
      ],
    }),
  );
  const vaultContractId = Address.fromScVal(deployTx.returnValue).toString();
  assert.equal(StrKey.isValidContract(vaultContractId), true);
  console.log(`   Deployed mux204 Contract ID: ${vaultContractId}`);

  const hybridSign = makeHybridSigner({ edSovKp, pq65, pq65Hash });
  const w1042 = encodeMuxedContractAddress(vaultContractId, 1042n);
  const metrics = {
    rpcUrl: RPC_URLS[0],
    vaultContractId,
    wasmBytes: wasmBytes.length,
    wasmHashHex: bytesToHex(wasmHash),
    xlmSacId,
    tusdSacId,
    deployTxHash: deployTx.txHash,
    proofs: {},
  };

  // ── Proof 1: Passive W... SAC transfer + issuer TUSD mint + CAP-0067 + CAP-0088 + attribute_unallocated
  console.log("1. Proof 1: Passive W... XLM transfer + TUSD issuer mint + CAP-0067/88 + reconcile...");
  const tx1a = await submitStandardOp(
    server,
    customerKp,
    new Contract(xlmSacId).call(
      "transfer",
      scAddr(customerKp.publicKey()),
      scAddr(w1042),
      scI128(50_000_000n),
    ),
  );
  const tx1b = await submitStandardOp(
    server,
    issuerKp,
    new Contract(tusdSacId).call(
      "transfer",
      scAddr(issuerKp.publicKey()),
      scAddr(w1042),
      scI128(25_000_000n),
    ),
  );

  const startLedger = Math.min(tx1a.ledger, tx1b.ledger);
  const endLedger = Math.max(tx1a.ledger, tx1b.ledger) + 1;
  const eventsRes = await server.getEvents({
    startLedger,
    endLedger,
    filters: buildCap67DepositFilters({
      vaultContractId,
      allowedSacIds: [xlmSacId, tusdSacId],
    }),
    limit: 50,
  });

  const fakeSacId = StrKey.encodeContract(new Uint8Array(32).fill(0x5a));
  const spoofCheck = await classifyCap67DepositEvent(
    { ...eventsRes.events[0], contractId: fakeSacId },
    { vaultContractId, allowedSacIds: [xlmSacId, tusdSacId] },
  );
  assert.equal(spoofCheck.accepted, false);
  assert.equal(spoofCheck.reason, "UNTRUSTED_CONTRACT_ID");

  const parsedDeposits = await parseCap67DepositEvents(eventsRes.events, {
    vaultContractId,
    allowedSacIds: [xlmSacId, tusdSacId],
  });
  const xlmEvt = parsedDeposits.find((d) => d.kind === "transfer" && d.sacContractId === xlmSacId);
  const tusdEvt = parsedDeposits.find((d) => d.kind === "mint" && d.sacContractId === tusdSacId);
  assert.ok(xlmEvt && xlmEvt.muxId === 1042n && xlmEvt.amount === 50_000_000n);
  assert.ok(tusdEvt && tusdEvt.muxId === 1042n && tusdEvt.amount === 25_000_000n);

  const ledgersRes = await server.getLedgers({ startLedger: tx1a.ledger, pagination: { limit: 2 } });
  const cap88Sample = extractCloseTimeMs(ledgersRes.ledgers[0].headerXdr);
  assert.equal(cap88Sample.hasMillisecondPrecision, true);

  const tx1c = await invokeWithVaultAuth(server, {
    vaultContractId,
    feePayerKp: deployerKp,
    method: "attribute_unallocated",
    args: [scAddr(xlmSacId), scU64(1042n), scI128(xlmEvt.amount), scBytes(xlmEvt.refHash)],
    signPayload: hybridSign,
  });
  const tx1d = await invokeWithVaultAuth(server, {
    vaultContractId,
    feePayerKp: deployerKp,
    method: "attribute_unallocated",
    args: [scAddr(tusdSacId), scU64(1042n), scI128(tusdEvt.amount), scBytes(tusdEvt.refHash)],
    signPayload: hybridSign,
  });

  metrics.proofs.proof1_passiveW_cap67_cap88 = {
    xlmTransferTxHash: tx1a.txHash,
    tusdMintTxHash: tx1b.txHash,
    attributeXlmTxHash: tx1c.txHash,
    attributeTusdTxHash: tx1d.txHash,
    cap88LedgerSeq: ledgersRes.ledgers[0].sequence,
    cap88CloseTimeMs: cap88Sample.closeTimeMs.toString(),
    fakeSacRejectedReason: spoofCheck.reason,
  };

  // ── Proof 2: Hybrid AND withdraw_from_sub via Draft SEP-43 submitOperations
  console.log("2. Proof 2: Hybrid AND (Ed25519 + ML-DSA-65) withdraw_from_sub via submitOperations...");
  const withdrawOp = new Contract(vaultContractId).call(
    "withdraw_from_sub",
    scU64(1042n),
    scAddr(xlmSacId),
    scAddr(recipientKp.publicKey()),
    scI128(10_000_000n),
  );
  const feeAccount2 = await server.getAccount(deployerKp.publicKey());
  const p2Res = await submitOperations([withdrawOp.toXdr("base64")], {
    server,
    sourceAccount: feeAccount2,
    vaultContractId,
    signPayload: hybridSign,
    feePayerKeypair: deployerKp,
    networkPassphrase: NETWORK,
    baseFee: String(Number(BASE_FEE) * 100),
  });
  assert.equal(p2Res.status, "confirmed");
  metrics.proofs.proof2_hybridWithdraw = {
    txHash: p2Res.txHash,
    cpuInstructions: p2Res.prepared.cpuInstructions,
    txBytes: p2Res.prepared.txBytes,
    minResourceFee: p2Res.prepared.minResourceFee,
    totalFeeStroops: p2Res.prepared.totalFeeStroops,
    feeChargedStroops: Number(p2Res.result.resultXdr.feeCharged),
  };

  // ── Proof 3: [CRIT-02] Direct external SAC.transfer(vault, recipient) REJECTED in Pass 2 enforce
  console.log("3. Proof 3: [CRIT-02] Direct external SAC.transfer(vault, external) rejected in enforce...");
  await assert.rejects(
    () =>
      invokeWithVaultAuth(server, {
        vaultContractId,
        feePayerKp: deployerKp,
        contractId: xlmSacId,
        method: "transfer",
        args: [scAddr(vaultContractId), scAddr(recipientKp.publicKey()), scI128(1_000_000n)],
        signPayload: hybridSign,
      }),
    /Error\(Contract, #4\)/,
  );
  metrics.proofs.proof3_directSacBlocked = { rejectedWithErrorCode: 4 };

  // ── Proof 4: Register Operators, run confirmed OperatorEd25519 baseline, then Q-Day Lockdown
  console.log("4. Proof 4: Register operators, confirm OperatorEd25519 baseline, & execute Q-Day Lockdown...");
  const futureTs = BigInt(Math.floor(Date.now() / 1000) + 86_400 * 30);
  const setEdOp = await invokeWithVaultAuth(server, {
    vaultContractId,
    feePayerKp: deployerKp,
    method: "set_operator",
    args: [scU32(OPERATOR_SCHEME.Ed25519), scBytes(Uint8Array.from(edOpKp.rawPublicKey()))],
    signPayload: hybridSign,
  });
  const opEdId = scValToNative(setEdOp.returnValue);
  await invokeWithVaultAuth(server, {
    vaultContractId,
    feePayerKp: deployerKp,
    method: "set_operator_policy",
    args: [scBytes(opEdId), scAddr(xlmSacId), scI128(5_000_000n), scI128(10_000_000n), scU64(futureTs)],
    signPayload: hybridSign,
  });

  const signOpEd = (payload32) =>
    encodeOperatorEd25519Sig(Uint8Array.from(opEdId), Uint8Array.from(edOpKp.sign(payload32)));

  const opEdBaseline = await invokeWithVaultAuth(server, {
    vaultContractId,
    feePayerKp: deployerKp,
    method: "withdraw_from_sub",
    args: [scU64(1042n), scAddr(xlmSacId), scAddr(recipientKp.publicKey()), scI128(2_000_000n)],
    signPayload: signOpEd,
  });

  const setPqOp = await invokeWithVaultAuth(server, {
    vaultContractId,
    feePayerKp: deployerKp,
    method: "set_operator",
    args: [scU32(OPERATOR_SCHEME.MlDsa44), scBytes(pq44.publicKey)],
    signPayload: hybridSign,
  });
  const opPq44Id = scValToNative(setPqOp.returnValue);
  await invokeWithVaultAuth(server, {
    vaultContractId,
    feePayerKp: deployerKp,
    method: "set_operator_policy",
    args: [scBytes(opPq44Id), scAddr(xlmSacId), scI128(6_000_000n), scI128(12_000_000n), scU64(futureTs)],
    signPayload: hybridSign,
  });
  await invokeWithVaultAuth(server, {
    vaultContractId,
    feePayerKp: deployerKp,
    method: "set_operator_policy",
    args: [scBytes(opPq44Id), scAddr(tusdSacId), scI128(10_000_000n), scI128(20_000_000n), scU64(futureTs)],
    signPayload: hybridSign,
  });

  const lockdownTx = await invokeWithVaultAuth(server, {
    vaultContractId,
    feePayerKp: deployerKp,
    method: "activate_pq_only_mode",
    args: [],
    signPayload: hybridSign,
  });
  assert.equal(
    await queryReadOnly(server, vaultContractId, deployerKp.publicKey(), "pq_only_mode"),
    true,
  );
  metrics.proofs.proof4_operatorBaseline_and_qDayLockdown = {
    operatorEd25519Baseline: {
      txHash: opEdBaseline.txHash,
      cpuInstructions: opEdBaseline.cpuInstructions,
      txBytes: opEdBaseline.txBytes,
      minResourceFee: opEdBaseline.minResourceFee,
      feeChargedStroops: opEdBaseline.feeChargedStroops,
    },
    qDayLockdown: {
      txHash: lockdownTx.txHash,
      cpuInstructions: lockdownTx.cpuInstructions,
      txBytes: lockdownTx.txBytes,
      minResourceFee: lockdownTx.minResourceFee,
      feeChargedStroops: lockdownTx.feeChargedStroops,
    },
  };

  // ── Proof 5: Post-Lockdown Classical OperatorEd25519 REJECTED
  console.log("5. Proof 5: Post-lockdown classical OperatorEd25519 rejected with Error(Contract, #8)...");
  await assert.rejects(
    () =>
      invokeWithVaultAuth(server, {
        vaultContractId,
        feePayerKp: deployerKp,
        method: "withdraw_from_sub",
        args: [scU64(1042n), scAddr(xlmSacId), scAddr(recipientKp.publicKey()), scI128(1_000_000n)],
        signPayload: signOpEd,
      }),
    /Error\(Contract, #8\)/,
  );
  metrics.proofs.proof5_postLockdownEdRejected = { rejectedWithErrorCode: 8 };

  // ── Proof 6: Post-Lockdown OperatorMlDsa44 (Multi-Asset Pass + Over-Cap Reject) + SovereignMlDsa
  console.log("6. Proof 6: Post-lockdown OperatorMlDsa44 (XLM + TUSD + over-cap reject) & SovereignMlDsa...");
  const signOpPq44 = (payload32) =>
    encodeOperatorMlDsa44Sig(
      Uint8Array.from(opPq44Id),
      signMlDsa(PQ_SCHEME.MlDsa44, payload32, pq44.secretKey, CTX_OPERATOR),
    );

  const p6Xlm = await invokeWithVaultAuth(server, {
    vaultContractId,
    feePayerKp: deployerKp,
    method: "withdraw_from_sub",
    args: [scU64(1042n), scAddr(xlmSacId), scAddr(recipientKp.publicKey()), scI128(5_000_000n)],
    signPayload: signOpPq44,
  });
  const p6Tusd = await invokeWithVaultAuth(server, {
    vaultContractId,
    feePayerKp: deployerKp,
    method: "withdraw_from_sub",
    args: [scU64(1042n), scAddr(tusdSacId), scAddr(recipientKp.publicKey()), scI128(8_000_000n)],
    signPayload: signOpPq44,
  });
  await assert.rejects(
    () =>
      invokeWithVaultAuth(server, {
        vaultContractId,
        feePayerKp: deployerKp,
        method: "withdraw_from_sub",
        args: [scU64(1042n), scAddr(xlmSacId), scAddr(recipientKp.publicKey()), scI128(6_000_001n)],
        signPayload: signOpPq44,
      }),
    /Error\(Contract, #13\)/,
  );

  const sovPq65Sign = makeSovereignPqSigner({ pqKp: pq65, pqHash: pq65Hash });
  const p6Sov = await invokeWithVaultAuth(server, {
    vaultContractId,
    feePayerKp: deployerKp,
    method: "withdraw_from_sub",
    args: [scU64(1042n), scAddr(xlmSacId), scAddr(recipientKp.publicKey()), scI128(10_000_000n)],
    signPayload: sovPq65Sign,
  });

  // Exercise 7-day timelocked upgrade proposal + verify timelock rejection before cold recovery clears it
  const p6ProposeUpgrade = await invokeWithVaultAuth(server, {
    vaultContractId,
    feePayerKp: deployerKp,
    method: "propose_upgrade",
    args: [scBytes(wasmHash)],
    signPayload: sovPq65Sign,
  });
  await assert.rejects(
    () =>
      invokeWithVaultAuth(server, {
        vaultContractId,
        feePayerKp: deployerKp,
        method: "execute_upgrade",
        args: [],
        signPayload: sovPq65Sign,
      }),
    /Error\(Contract, #37\)/,
  );

  metrics.proofs.proof6_postLockdownPqOps = {
    operatorMlDsa44_xlm: {
      txHash: p6Xlm.txHash,
      cpuInstructions: p6Xlm.cpuInstructions,
      txBytes: p6Xlm.txBytes,
      minResourceFee: p6Xlm.minResourceFee,
      feeChargedStroops: p6Xlm.feeChargedStroops,
    },
    operatorMlDsa44_tusd: {
      txHash: p6Tusd.txHash,
      cpuInstructions: p6Tusd.cpuInstructions,
      txBytes: p6Tusd.txBytes,
      minResourceFee: p6Tusd.minResourceFee,
      feeChargedStroops: p6Tusd.feeChargedStroops,
    },
    operatorOverCapRejectedCode: 13,
    sovereignMlDsa65: {
      txHash: p6Sov.txHash,
      cpuInstructions: p6Sov.cpuInstructions,
      txBytes: p6Sov.txBytes,
      minResourceFee: p6Sov.minResourceFee,
      feeChargedStroops: p6Sov.feeChargedStroops,
    },
    proposeUpgradeTxHash: p6ProposeUpgrade.txHash,
    prematureUpgradeRejectedCode: 37,
  };

  // ── Proof 7: 81x Rent-Compressed ML-DSA-87 Cold Recovery & Epoch Wipe (clears PendingUpgrade)
  console.log("7. Proof 7: 81x compressed ML-DSA-87 execute_cold_recovery & epoch-0 key wipe...");
  const p7Cold = await invokeWithVaultAuth(server, {
    vaultContractId,
    feePayerKp: deployerKp,
    method: "execute_cold_recovery",
    args: [
      xdr.ScVal.scvVoid(),
      scU32(PQ_SCHEME.MlDsa65),
      scBytes(pq65New.publicKey),
      xdr.ScVal.scvVoid(),
      scBool(true),
    ],
    signPayload: (payload32) => {
      const sig87 = signMlDsa(PQ_SCHEME.MlDsa87, payload32, cold87.secretKey, CTX_COLD_RECOVERY);
      return encodeColdRecoveryWitnessSig(PQ_SCHEME.MlDsa87, cold87.publicKey, sig87);
    },
  });
  assert.equal(
    await queryReadOnly(server, vaultContractId, deployerKp.publicKey(), "signer_epoch"),
    1n,
  );
  await assert.rejects(
    () =>
      invokeWithVaultAuth(server, {
        vaultContractId,
        feePayerKp: deployerKp,
        method: "withdraw_from_sub",
        args: [scU64(1042n), scAddr(xlmSacId), scAddr(recipientKp.publicKey()), scI128(1_000_000n)],
        signPayload: sovPq65Sign,
      }),
    /Error\(Contract, #6\)/,
  );

  metrics.proofs.proof7_coldRecoveryMlDsa87 = {
    txHash: p7Cold.txHash,
    cpuInstructions: p7Cold.cpuInstructions,
    txBytes: p7Cold.txBytes,
    minResourceFee: p7Cold.minResourceFee,
    feeChargedStroops: p7Cold.feeChargedStroops,
    signerEpochAfter: 1,
    oldSovereignRejectedCode: 6,
  };

  console.log("\n=== LIVE PROTOCOL 30 HARDENED TESTNET SPIKE SUMMARY ===");
  console.log(JSON.stringify(metrics, null, 2));
}

main().catch((err) => {
  console.error("Testnet spike failed:", err);
  process.exit(1);
});
