import {
  Account,
  Address,
  Asset,
  AuthClawbackEnabledFlag,
  AuthRevocableFlag,
  BASE_FEE,
  Contract,
  Keypair,
  Networks,
  Operation,
  StrKey,
  Transaction,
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
  ML_DSA_SIZES,
  OPERATOR_SCHEME,
  PQ_SCHEME,
  assembleSorobanTxSafe,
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
} from "@mux204/sdk";
import {
  FRIENDBOT_URL,
  MAINNET_RPC_URLS,
  MAINNET_USDC_SAC_ID,
  MAINNET_XLM_SAC_ID,
  PINNED_TUSD_SAC_ID,
  PINNED_VAULT_ID,
  PINNED_WASM_SHA256,
  PINNED_XLM_SAC_ID,
  TESTNET_RPC_URLS,
  TESTNET_USDC_SAC_ID,
  TESTNET_XLM_SAC_ID,
} from "./constants.js";

const NETWORK = Networks.TESTNET;
const READONLY_DUMMY_ACCOUNT = StrKey.encodeEd25519PublicKey(new Uint8Array(32));

const scU64 = (n) => xdr.ScVal.scvU64(xdr.Uint64.fromString(String(n)));
const scI128 = (n) => nativeToScVal(BigInt(n), { type: "i128" });
const scBytes = (u8) => xdr.ScVal.scvBytes(u8);
const scU32 = (n) => xdr.ScVal.scvU32(Number(n));
const scBool = (b) => xdr.ScVal.scvBool(Boolean(b));
const scAddr = (s) => Address.fromString(s).toScVal();

export function createTestnetServer() {
  return createFailoverRpcServer(TESTNET_RPC_URLS, { timeout: 20_000 });
}

export function createMainnetServer() {
  return createFailoverRpcServer(MAINNET_RPC_URLS, { timeout: 20_000 });
}

async function sleep(ms) {
  await new Promise((resolve) => setTimeout(resolve, ms));
}

function getHighWaterSeqMap(session) {
  if (!session._highWaterSeq) {
    session._highWaterSeq = new Map();
  }
  return session._highWaterSeq;
}

async function loadSyncedAccount(server, publicKey, seqMap) {
  const rpcAccount = await server.getAccount(publicKey);
  const rpcSeq = BigInt(rpcAccount.sequenceNumber());
  const tracked = seqMap?.get(publicKey) ?? 0n;
  const effectiveSeq = rpcSeq > tracked ? rpcSeq : tracked;
  return new Account(publicKey, effectiveSeq.toString());
}

function markConfirmedSequence(tx, seqMap) {
  if (!seqMap) return;
  try {
    const inner = tx?.innerTransaction ?? tx;
    const src = inner.source;
    const txSeq = BigInt(inner.sequence);
    const prev = seqMap.get(src) ?? 0n;
    if (txSeq > prev) {
      seqMap.set(src, txSeq);
    }
  } catch {
    // Ignore non-standard sources.
  }
}

function isBadSeqError(err) {
  const msg = String(err?.message ?? err ?? "");
  return /tx_bad_seq|txBadSeq/i.test(msg);
}

async function fundAccountWithRetry(publicKey, onAttempt) {
  for (let attempt = 1; attempt <= 5; attempt++) {
    onAttempt?.(attempt);
    try {
      const res = await fetch(`${FRIENDBOT_URL}/?addr=${encodeURIComponent(publicKey)}`, {
        signal: AbortSignal.timeout(15_000),
      });
      if (res.ok) return;
      if (res.status === 400) {
        const text = await res.text().catch(() => "");
        if (/createAccountAlreadyExist|already exist/i.test(text)) {
          return;
        }
      }
      if (attempt === 5) {
        throw new Error(`Friendbot funding failed for ${publicKey} (HTTP ${res.status})`);
      }
    } catch (err) {
      if (attempt === 5) {
        throw err instanceof Error
          ? err
          : new Error(`Friendbot funding failed for ${publicKey}: ${String(err)}`);
      }
    }
    await sleep(1200 * attempt);
  }
}

export async function queryReadOnly(
  server,
  contractId,
  method,
  args = [],
  networkPassphrase = NETWORK,
) {
  const contract = new Contract(contractId);
  const dummy = new Account(READONLY_DUMMY_ACCOUNT, "0");
  const tx = new TransactionBuilder(dummy, {
    fee: BASE_FEE,
    networkPassphrase,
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

async function readContractInstanceMeta(server, vaultId, latestLedgerSeq) {
  try {
    const res = await server.getLedgerEntries(new Contract(vaultId).getFootprint());
    const entry = res?.entries?.[0];
    const exec = entry?.val?.contractData?.val?.instance?.executable;
    const wasmHashHex = exec?.wasmHash ? bytesToHex(Uint8Array.from(exec.wasmHash.value)) : null;
    const liveUntilLedgerSeq =
      entry?.liveUntilLedgerSeq != null ? Number(entry.liveUntilLedgerSeq) : null;
    const ttlLedgers =
      liveUntilLedgerSeq != null && latestLedgerSeq != null
        ? Math.max(0, liveUntilLedgerSeq - Number(latestLedgerSeq))
        : null;
    return { wasmHashHex, liveUntilLedgerSeq, ttlLedgers };
  } catch {
    return { wasmHashHex: null, liveUntilLedgerSeq: null, ttlLedgers: null };
  }
}

export async function fetchCloseTimeMsForLedger(server, ledgerSeq) {
  for (const seq of [Number(ledgerSeq), Number(ledgerSeq) - 1]) {
    if (!Number.isFinite(seq) || seq < 2) continue;
    try {
      const res = await server.getLedgers({
        startLedger: seq,
        pagination: { limit: 1 },
      });
      const entry = res?.ledgers?.[0];
      if (entry?.headerXdr) {
        return extractCloseTimeMs(entry.headerXdr);
      }
    } catch {
      // Never fail a confirmed transaction receipt because of a ledger header poll hiccup.
    }
  }
  return null;
}

export async function readVaultMetricsSnapshot(
  server,
  {
    vaultId = PINNED_VAULT_ID,
    xlmSacId = PINNED_XLM_SAC_ID,
    tusdSacId = PINNED_TUSD_SAC_ID,
    muxId = 1042n,
    secondaryMuxId = 2001n,
  } = {},
) {
  const [
    pqOnlyMode,
    signerEpoch,
    sovereignCount,
    upgradesFrozen,
    subXlm1042,
    subTusd1042,
    subXlm2001,
    allocXlm,
    allocTusd,
    sacXlm,
    sacTusd,
    latestLedger,
  ] = await Promise.all([
    queryReadOnly(server, vaultId, "pq_only_mode"),
    queryReadOnly(server, vaultId, "signer_epoch"),
    queryReadOnly(server, vaultId, "sovereign_count"),
    queryReadOnly(server, vaultId, "upgrades_frozen"),
    queryReadOnly(server, vaultId, "sub_balance", [scU64(muxId), scAddr(xlmSacId)]),
    queryReadOnly(server, vaultId, "sub_balance", [scU64(muxId), scAddr(tusdSacId)]),
    queryReadOnly(server, vaultId, "sub_balance", [scU64(secondaryMuxId), scAddr(xlmSacId)]),
    queryReadOnly(server, vaultId, "total_allocated", [scAddr(xlmSacId)]),
    queryReadOnly(server, vaultId, "total_allocated", [scAddr(tusdSacId)]),
    queryReadOnly(server, xlmSacId, "balance", [scAddr(vaultId)]),
    queryReadOnly(server, tusdSacId, "balance", [scAddr(vaultId)]),
    server.getLatestLedger(),
  ]);

  const instanceMeta = await readContractInstanceMeta(server, vaultId, latestLedger.sequence);

  let cap88 = null;
  if (latestLedger?.headerXdr) {
    try {
      cap88 = extractCloseTimeMs(latestLedger.headerXdr);
    } catch {
      cap88 = null;
    }
  }
  if (!cap88) {
    cap88 = await fetchCloseTimeMsForLedger(server, latestLedger.sequence);
  }

  const allocXlmBi = BigInt(allocXlm ?? 0);
  const allocTusdBi = BigInt(allocTusd ?? 0);
  const sacXlmBi = BigInt(sacXlm ?? 0);
  const sacTusdBi = BigInt(sacTusd ?? 0);

  return {
    vaultId,
    muxId: BigInt(muxId),
    pqOnlyMode: Boolean(pqOnlyMode),
    signerEpoch: Number(signerEpoch ?? 0),
    sovereignCount: Number(sovereignCount ?? 0),
    upgradesFrozen: Boolean(upgradesFrozen),
    wasmHashHex: instanceMeta.wasmHashHex,
    matchesPinnedWasm:
      instanceMeta.wasmHashHex != null ? instanceMeta.wasmHashHex === PINNED_WASM_SHA256 : null,
    liveUntilLedgerSeq: instanceMeta.liveUntilLedgerSeq,
    ttlLedgers: instanceMeta.ttlLedgers,
    subXlm1042: BigInt(subXlm1042 ?? 0),
    subTusd1042: BigInt(subTusd1042 ?? 0),
    subXlm2001: BigInt(subXlm2001 ?? 0),
    allocXlm: allocXlmBi,
    allocTusd: allocTusdBi,
    sacXlm: sacXlmBi,
    sacTusd: sacTusdBi,
    xlmDelta: sacXlmBi - allocXlmBi,
    tusdDelta: sacTusdBi - allocTusdBi,
    latestLedgerSeq: Number(latestLedger.sequence),
    closeTimeMs: cap88 ? cap88.closeTimeMs.toString() : null,
    hasMillisecondPrecision: cap88?.hasMillisecondPrecision ?? false,
  };
}

export async function readMainnetHealthSnapshot(mainnetServer) {
  const latest = await mainnetServer.getLatestLedger();
  let cap88 = null;
  if (latest?.headerXdr) {
    try {
      cap88 = extractCloseTimeMs(latest.headerXdr);
    } catch {
      cap88 = null;
    }
  }
  if (!cap88) {
    cap88 = await fetchCloseTimeMsForLedger(mainnetServer, latest.sequence);
  }
  return {
    latestLedgerSeq: Number(latest.sequence),
    protocolVersion: Number(latest.protocolVersion ?? 0),
    closeTimeMs: cap88 ? cap88.closeTimeMs.toString() : null,
    hasMillisecondPrecision: cap88?.hasMillisecondPrecision ?? false,
  };
}

export async function inspectAnyVaultSnapshot(
  targetServer,
  { network = "mainnet", vaultId, assets = [], muxIds = [1042n, 2001n] } = {},
) {
  const cleanVaultId = String(vaultId ?? "").trim();
  if (!StrKey.isValidContract(cleanVaultId)) {
    throw new Error("Enter a valid Soroban vault contract ID (56-character C-address StrKey).");
  }
  const normalizedNetwork = network === "testnet" ? "testnet" : "mainnet";
  const networkPassphrase = normalizedNetwork === "mainnet" ? Networks.PUBLIC : Networks.TESTNET;

  const defaultAssets =
    normalizedNetwork === "mainnet"
      ? [
          { symbol: "XLM", sacId: MAINNET_XLM_SAC_ID },
          { symbol: "USDC", sacId: MAINNET_USDC_SAC_ID },
        ]
      : [
          { symbol: "XLM", sacId: TESTNET_XLM_SAC_ID },
          { symbol: "USDC", sacId: TESTNET_USDC_SAC_ID },
        ];
  const assetList = assets.length > 0 ? assets : defaultAssets;

  const seenMux = new Set();
  const normalizedMuxIds = [];
  for (const raw of muxIds) {
    const id = typeof raw === "bigint" ? raw : BigInt(raw);
    if (seenMux.has(id.toString())) continue;
    seenMux.add(id.toString());
    normalizedMuxIds.push(id);
    if (normalizedMuxIds.length >= 16) break;
  }

  const [pqOnlyMode, signerEpoch, sovereignCount, upgradesFrozen, latestLedger] = await Promise.all([
    queryReadOnly(targetServer, cleanVaultId, "pq_only_mode", [], networkPassphrase),
    queryReadOnly(targetServer, cleanVaultId, "signer_epoch", [], networkPassphrase),
    queryReadOnly(targetServer, cleanVaultId, "sovereign_count", [], networkPassphrase),
    queryReadOnly(targetServer, cleanVaultId, "upgrades_frozen", [], networkPassphrase),
    targetServer.getLatestLedger(),
  ]);

  const instanceMeta = await readContractInstanceMeta(
    targetServer,
    cleanVaultId,
    latestLedger.sequence,
  );

  let cap88 = null;
  if (latestLedger?.headerXdr) {
    try {
      cap88 = extractCloseTimeMs(latestLedger.headerXdr);
    } catch {
      cap88 = null;
    }
  }
  if (!cap88) {
    cap88 = await fetchCloseTimeMsForLedger(targetServer, latestLedger.sequence);
  }

  const assetResults = await Promise.all(
    assetList.map(async (asset) => {
      const symbol = String(asset.symbol || "TOKEN").trim().slice(0, 12);
      const sacId = String(asset.sacId || "").trim();
      if (!StrKey.isValidContract(sacId)) {
        return { symbol, sacId, error: "Invalid C-address SAC contract ID." };
      }
      const settled = await Promise.allSettled([
        queryReadOnly(targetServer, cleanVaultId, "total_allocated", [scAddr(sacId)], networkPassphrase),
        queryReadOnly(
          targetServer,
          cleanVaultId,
          "unallocated_balance",
          [scAddr(sacId)],
          networkPassphrase,
        ),
        queryReadOnly(targetServer, sacId, "balance", [scAddr(cleanVaultId)], networkPassphrase),
      ]);
      const failure = settled.find((r) => r.status === "rejected");
      if (failure) {
        return {
          symbol,
          sacId,
          error: failure.reason instanceof Error ? failure.reason.message : String(failure.reason),
        };
      }
      const totalAllocated = BigInt(settled[0].value ?? 0);
      const unallocated = BigInt(settled[1].value ?? 0);
      const sacBalance = BigInt(settled[2].value ?? 0);
      return {
        symbol,
        sacId,
        sacBalance,
        totalAllocated,
        unallocated,
        delta: sacBalance - totalAllocated,
        error: null,
      };
    }),
  );

  const validAssets = assetResults.filter((a) => !a.error);

  const buckets = await Promise.all(
    normalizedMuxIds.map(async (muxId) => {
      const wAddress = encodeMuxedContractAddress(cleanVaultId, muxId);
      const entries = await Promise.all(
        validAssets.map(async (a) => {
          try {
            const val = await queryReadOnly(
              targetServer,
              cleanVaultId,
              "sub_balance",
              [scU64(muxId), scAddr(a.sacId)],
              networkPassphrase,
            );
            return [a.sacId, BigInt(val ?? 0)];
          } catch {
            return [a.sacId, null];
          }
        }),
      );
      return {
        muxId,
        wAddress,
        balances: Object.fromEntries(entries),
      };
    }),
  );

  return {
    network: normalizedNetwork,
    vaultId: cleanVaultId,
    pqOnlyMode: Boolean(pqOnlyMode),
    signerEpoch: Number(signerEpoch ?? 0),
    sovereignCount: Number(sovereignCount ?? 0),
    upgradesFrozen: Boolean(upgradesFrozen),
    wasmHashHex: instanceMeta.wasmHashHex,
    matchesPinnedWasm:
      instanceMeta.wasmHashHex != null ? instanceMeta.wasmHashHex === PINNED_WASM_SHA256 : null,
    liveUntilLedgerSeq: instanceMeta.liveUntilLedgerSeq,
    ttlLedgers: instanceMeta.ttlLedgers,
    latestLedgerSeq: Number(latestLedger.sequence),
    protocolVersion: Number(latestLedger.protocolVersion ?? 0),
    closeTimeMs: cap88 ? cap88.closeTimeMs.toString() : null,
    hasMillisecondPrecision: cap88?.hasMillisecondPrecision ?? false,
    assets: assetResults,
    buckets,
  };
}

async function sendAndConfirm(server, tx, signers = [], seqMap = null) {
  for (const kp of signers) {
    tx.sign(kp);
  }
  const txHash = bytesToHex(tx.hash());
  const txBytes = tx.toEnvelope().toXdr().length;

  for (let sendAttempt = 1; sendAttempt <= 4; sendAttempt++) {
    const sent = await server.sendTransaction(tx);
    if (sent.status === "PENDING" || sent.status === "DUPLICATE") {
      break;
    }
    if (sent.status === "TRY_AGAIN_LATER") {
      if (sendAttempt === 4) {
        throw new Error(`sendTransaction stayed TRY_AGAIN_LATER after 4 attempts (${txHash})`);
      }
      await sleep(1500 * sendAttempt);
      continue;
    }
    if (sent.status === "ERROR") {
      throw new Error(`sendTransaction ERROR (${txHash}): ${JSON.stringify(sent.errorResult ?? sent)}`);
    }
    throw new Error(`Unexpected sendTransaction status ${sent.status} (${txHash})`);
  }

  const deadline = Date.now() + 60_000;
  while (Date.now() < deadline) {
    let polled;
    try {
      polled = await server.getTransaction(txHash);
    } catch {
      await sleep(1200);
      continue;
    }
    if (polled.status === rpc.Api.GetTransactionStatus.SUCCESS) {
      markConfirmedSequence(tx, seqMap);
      const cap88 = await fetchCloseTimeMsForLedger(server, polled.ledger);
      return {
        txHash,
        txBytes,
        ledger: Number(polled.ledger),
        feeChargedStroops: Number(polled.resultXdr.feeCharged),
        returnValue: polled.returnValue,
        closeTimeMs: cap88 ? cap88.closeTimeMs.toString() : null,
      };
    }
    if (polled.status === rpc.Api.GetTransactionStatus.FAILED) {
      throw new Error(`Transaction FAILED on-chain (${txHash}) at ledger ${polled.ledger}`);
    }
    await sleep(1200);
  }
  throw new Error(`Timed out confirming transaction ${txHash}`);
}

async function ensureTestnetFeeHeadroom(server, feePayerKp, requiredStroops) {
  const req = BigInt(requiredStroops ?? 0);
  if (req <= 500_000_000n) return;
  const target = req + 2_000_000_000n;
  for (let attempt = 1; attempt <= 3; attempt++) {
    let balance = 0n;
    try {
      balance = BigInt(
        await queryReadOnly(server, PINNED_XLM_SAC_ID, "balance", [
          scAddr(feePayerKp.publicKey()),
        ]),
      );
    } catch {
      return;
    }
    if (balance >= target) return;
    const topUpKp = Keypair.random();
    await fundAccountWithRetry(topUpKp.publicKey());
    await submitStandardOp(
      server,
      topUpKp,
      Operation.accountMerge({ destination: feePayerKp.publicKey() }),
      [topUpKp],
      { prepare: false, seqMap: null },
    );
  }
}

async function restoreFootprintWithAccount(server, sourceKp, restorePreamble, seqMap) {
  const account = await loadSyncedAccount(server, sourceKp.publicKey(), seqMap);
  const sorobanData = restorePreamble.transactionData.build();
  const minResFee = BigInt(restorePreamble.minResourceFee ?? sorobanData?.resourceFee?.toString() ?? 0);
  const classicFee = BigInt(Number(BASE_FEE) * 150);

  if (minResFee + classicFee > 0xffff_ffffn) {
    const innerBase = new TransactionBuilder(account, {
      fee: "0",
      networkPassphrase: NETWORK,
    })
      .addOperation(Operation.restoreFootprint({}))
      .setTimeout(60)
      .build();
    const innerEnv = innerBase.toEnvelope();
    innerEnv.value.tx.ext = xdr.TransactionExt.sorobanData(sorobanData);
    const innerTx = new Transaction(innerEnv, NETWORK);
    innerTx.sign(sourceKp);
    const fb = TransactionBuilder.buildFeeBumpTransaction(
      sourceKp.publicKey(),
      classicFee.toString(),
      innerTx,
      NETWORK,
    );
    fb.sign(sourceKp);
    await ensureTestnetFeeHeadroom(server, sourceKp, BigInt(fb.fee));
    await sendAndConfirm(server, fb, [], seqMap);
    return;
  }

  const built = new TransactionBuilder(account, {
    fee: classicFee.toString(),
    networkPassphrase: NETWORK,
  })
    .addOperation(Operation.restoreFootprint({}))
    .setSorobanData(sorobanData)
    .setTimeout(60)
    .build();
  await ensureTestnetFeeHeadroom(server, sourceKp, BigInt(built.fee));
  await sendAndConfirm(server, built, [sourceKp], seqMap);
}

async function submitStandardOp(
  server,
  sourceKp,
  op,
  signers = [sourceKp],
  { prepare = true, seqMap = null } = {},
) {
  for (let seqAttempt = 1; seqAttempt <= 2; seqAttempt++) {
    const account = await loadSyncedAccount(server, sourceKp.publicKey(), seqMap);
    const built = new TransactionBuilder(account, {
      fee: String(Number(BASE_FEE) * 150),
      networkPassphrase: NETWORK,
    })
      .addOperation(op)
      .setTimeout(60)
      .build();

    let tx = built;
    let pendingSigners = signers;
    if (prepare) {
      let targetBuilt = built;
      let activeSim = await server.simulateTransaction(built);
      if (rpc.Api.isSimulationError(activeSim)) {
        throw new Error(`Simulation failed: ${activeSim.error}`);
      }
      if (rpc.Api.isSimulationRestore(activeSim)) {
        await restoreFootprintWithAccount(server, sourceKp, activeSim.restorePreamble, seqMap);
        const refreshedAccount = await loadSyncedAccount(server, sourceKp.publicKey(), seqMap);
        targetBuilt = new TransactionBuilder(refreshedAccount, {
          fee: String(Number(BASE_FEE) * 150),
          networkPassphrase: NETWORK,
        })
          .addOperation(op)
          .setTimeout(60)
          .build();
        activeSim = await server.simulateTransaction(targetBuilt);
        if (rpc.Api.isSimulationError(activeSim)) {
          throw new Error(`Simulation failed after restore: ${activeSim.error}`);
        }
      }
      const assembled = assembleSorobanTxSafe(targetBuilt, activeSim, {
        networkPassphrase: NETWORK,
        feePayerKeypair: sourceKp,
        signers,
      });
      tx = assembled.tx;
      pendingSigners = [];
      await ensureTestnetFeeHeadroom(server, sourceKp, BigInt(tx.fee));
    }

    try {
      return await sendAndConfirm(server, tx, pendingSigners, seqMap);
    } catch (err) {
      if (seqAttempt === 1 && isBadSeqError(err)) {
        if (seqMap) {
          const bumped = BigInt(account.sequenceNumber());
          const prev = seqMap.get(sourceKp.publicKey()) ?? 0n;
          if (bumped > prev) seqMap.set(sourceKp.publicKey(), bumped);
        }
        await sleep(1000);
        continue;
      }
      throw err;
    }
  }
  throw new Error("submitStandardOp exhausted sequence retries");
}

function makeCapturableVaultSigner({ mode, edSovKp, pqKp, pqHash, opId, pqScheme = PQ_SCHEME.MlDsa65 }) {
  let capturedSig = null;
  const signPayload = (payload32) => {
    const start = globalThis.performance?.now?.() ?? Date.now();
    if (mode === "hybrid") {
      const edSig = Uint8Array.from(edSovKp.sign(payload32));
      const pqSig = signMlDsa(PQ_SCHEME.MlDsa65, payload32, pqKp.secretKey, CTX_SOVEREIGN);
      const signMs = Number(((globalThis.performance?.now?.() ?? Date.now()) - start).toFixed(2));
      capturedSig = {
        schemeLabel: "Hybrid AND (Ed25519 + ML-DSA-65)",
        contextLabel: "mux204:v1:sovereign",
        sigBytes: pqSig.length,
        pkBytes: ML_DSA_SIZES[PQ_SCHEME.MlDsa65].pkBytes,
        signMs,
        payloadHex: bytesToHex(payload32),
        sigHex: bytesToHex(pqSig),
      };
      return encodeHybridSig(Uint8Array.from(edSovKp.rawPublicKey()), edSig, pqHash, pqSig);
    }

    if (mode === "sovereign_pq") {
      const pqSig = signMlDsa(pqScheme, payload32, pqKp.secretKey, CTX_SOVEREIGN);
      const signMs = Number(((globalThis.performance?.now?.() ?? Date.now()) - start).toFixed(2));
      capturedSig = {
        schemeLabel: `SovereignMlDsa (${ML_DSA_SIZES[pqScheme].name})`,
        contextLabel: "mux204:v1:sovereign",
        sigBytes: pqSig.length,
        pkBytes: ML_DSA_SIZES[pqScheme].pkBytes,
        signMs,
        payloadHex: bytesToHex(payload32),
        sigHex: bytesToHex(pqSig),
      };
      return encodeSovereignMlDsaSig(pqHash, pqSig);
    }

    if (mode === "operator_pq44") {
      const pqSig = signMlDsa(PQ_SCHEME.MlDsa44, payload32, pqKp.secretKey, CTX_OPERATOR);
      const signMs = Number(((globalThis.performance?.now?.() ?? Date.now()) - start).toFixed(2));
      capturedSig = {
        schemeLabel: "OperatorMlDsa44 (Capped Daily Ops)",
        contextLabel: "mux204:v1:operator",
        sigBytes: pqSig.length,
        pkBytes: ML_DSA_SIZES[PQ_SCHEME.MlDsa44].pkBytes,
        signMs,
        payloadHex: bytesToHex(payload32),
        sigHex: bytesToHex(pqSig),
      };
      return encodeOperatorMlDsa44Sig(Uint8Array.from(opId), pqSig);
    }

    if (mode === "operator_ed") {
      const edSig = Uint8Array.from(edSovKp.sign(payload32));
      const signMs = Number(((globalThis.performance?.now?.() ?? Date.now()) - start).toFixed(2));
      capturedSig = {
        schemeLabel: "OperatorEd25519 (Classical)",
        contextLabel: "raw 32B Soroban payload",
        sigBytes: edSig.length,
        pkBytes: 32,
        signMs,
        payloadHex: bytesToHex(payload32),
        sigHex: bytesToHex(edSig),
      };
      return encodeOperatorEd25519Sig(Uint8Array.from(opId), edSig);
    }

    if (mode === "cold_recovery") {
      const pqSig = signMlDsa(PQ_SCHEME.MlDsa87, payload32, pqKp.secretKey, CTX_COLD_RECOVERY);
      const signMs = Number(((globalThis.performance?.now?.() ?? Date.now()) - start).toFixed(2));
      capturedSig = {
        schemeLabel: "ColdRecoveryWitness (ML-DSA-87 • 81x Hash-Committed)",
        contextLabel: "mux204:v1:cold_recovery",
        sigBytes: pqSig.length,
        pkBytes: ML_DSA_SIZES[PQ_SCHEME.MlDsa87].pkBytes,
        signMs,
        payloadHex: bytesToHex(payload32),
        sigHex: bytesToHex(pqSig),
      };
      return encodeColdRecoveryWitnessSig(PQ_SCHEME.MlDsa87, pqKp.publicKey, pqSig);
    }

    throw new Error(`Unsupported signer mode: ${mode}`);
  };

  return {
    signPayload,
    getCapturedSig: () => capturedSig,
  };
}

function activeSovereignConfig(session, overrideMode = null) {
  if (overrideMode === "old_epoch0") {
    return makeCapturableVaultSigner({
      mode: session.state.pqOnlyMode ? "sovereign_pq" : "hybrid",
      edSovKp: session.keys.edSovKp,
      pqKp: session.keys.pq65,
      pqHash: session.keys.pq65Hash,
    });
  }
  const active = session.activeSovereign;
  return makeCapturableVaultSigner({
    mode: session.state.pqOnlyMode ? "sovereign_pq" : active.allowsHybrid ? "hybrid" : "sovereign_pq",
    edSovKp: active.edSovKp,
    pqKp: active.pqKp,
    pqHash: active.pqHash,
  });
}

async function invokeVaultTx(session, { contractId = session.vaultContractId, method, args, signer, onStage }) {
  const target = new Contract(contractId);
  const seqMap = getHighWaterSeqMap(session);

  for (let seqAttempt = 1; seqAttempt <= 2; seqAttempt++) {
    const sourceAccount = await loadSyncedAccount(
      session.server,
      session.keys.deployerKp.publicKey(),
      seqMap,
    );
    const tx = new TransactionBuilder(sourceAccount, {
      fee: String(Number(BASE_FEE) * 150),
      networkPassphrase: NETWORK,
    })
      .addOperation(target.call(method, ...args))
      .setTimeout(60)
      .build();

    let prepared;
    try {
      prepared = await prepareAndSignPqTransaction({
        server: session.server,
        tx,
        vaultContractId: session.vaultContractId,
        signPayload: signer.signPayload,
        feePayerKeypair: session.keys.deployerKp,
        networkPassphrase: NETWORK,
        onStage,
      });
    } catch (err) {
      if (err?.name === "RestoreRequiredError" && err.restorePreamble && seqAttempt === 1) {
        await restoreFootprintWithAccount(
          session.server,
          session.keys.deployerKp,
          err.restorePreamble,
          seqMap,
        );
        continue;
      }
      throw err;
    }

    await ensureTestnetFeeHeadroom(
      session.server,
      session.keys.deployerKp,
      BigInt(prepared.totalFeeStroops),
    );
    onStage?.("broadcast_start", { txHash: prepared.txHash });
    try {
      const confirmed = await sendAndConfirm(session.server, prepared.tx, [], seqMap);
      onStage?.("finalized", { txHash: confirmed.txHash, ledger: confirmed.ledger });
      return {
        ...confirmed,
        cpuInstructions: prepared.cpuInstructions,
        txBytes: prepared.txBytes,
        minResourceFee: prepared.minResourceFee,
        totalFeeStroops: prepared.totalFeeStroops,
        signMs: prepared.signMs,
        sigCapture: signer.getCapturedSig(),
      };
    } catch (err) {
      if (seqAttempt === 1 && isBadSeqError(err)) {
        const bumped = BigInt(sourceAccount.sequenceNumber());
        const prev = seqMap.get(session.keys.deployerKp.publicKey()) ?? 0n;
        if (bumped > prev) seqMap.set(session.keys.deployerKp.publicKey(), bumped);
        await sleep(1000);
        continue;
      }
      throw err;
    }
  }
  throw new Error("invokeVaultTx exhausted retries");
}

export function zeroizeSessionKeys(session) {
  if (!session?.keys) return;
  for (const field of ["pq65", "pq44", "cold87", "pq65New"]) {
    if (session.keys[field]?.secretKey instanceof Uint8Array) {
      session.keys[field].secretKey.fill(0);
    }
  }
  for (const kpField of ["deployerKp", "recipientKp", "edSovKp", "edOpKp"]) {
    const kp = session.keys[kpField];
    if (kp?._secretSeed instanceof Uint8Array) kp._secretSeed.fill(0);
    if (kp?._secretKey instanceof Uint8Array) kp._secretKey.fill(0);
  }
}

export async function refreshSessionState(session) {
  const snap = await readVaultMetricsSnapshot(session.server, {
    vaultId: session.vaultContractId,
    xlmSacId: session.xlmSacId,
    tusdSacId: session.tusdSacId,
    muxId: session.defaultMuxId,
  });
  session.state = { ...snap };
  return session.state;
}

export async function launchEphemeralTreasury({ server, onProgress } = {}) {
  const rpcServer = server ?? createTestnetServer();
  const seqMap = new Map();

  onProgress?.("Generating RAM-only Ed25519 + NIST FIPS 204 ML-DSA-44/65/87 keys…");
  const deployerKp = Keypair.random();
  const recipientKp = Keypair.random();
  const edSovKp = Keypair.random();
  const edOpKp = Keypair.random();

  const pq65 = keygenMlDsa(PQ_SCHEME.MlDsa65);
  const pq65Hash = await sha256Bytes(pq65.publicKey);
  const pq44 = keygenMlDsa(PQ_SCHEME.MlDsa44);
  const cold87 = keygenMlDsa(PQ_SCHEME.MlDsa87);
  const cold87Hash = await sha256Bytes(cold87.publicKey);
  const pq65New = keygenMlDsa(PQ_SCHEME.MlDsa65);
  const pq65NewHash = await sha256Bytes(pq65New.publicKey);

  try {
    return await deployAndConfigureEphemeralVault({
      rpcServer,
      seqMap,
      onProgress,
      deployerKp,
      recipientKp,
      edSovKp,
      edOpKp,
      pq65,
      pq65Hash,
      pq44,
      cold87,
      cold87Hash,
      pq65New,
      pq65NewHash,
    });
  } catch (err) {
    zeroizeSessionKeys({
      keys: { deployerKp, recipientKp, edSovKp, edOpKp, pq65, pq44, cold87, pq65New },
    });
    throw err;
  }
}

async function deployAndConfigureEphemeralVault({
  rpcServer,
  seqMap,
  onProgress,
  deployerKp,
  recipientKp,
  edSovKp,
  edOpKp,
  pq65,
  pq65Hash,
  pq44,
  cold87,
  cold87Hash,
  pq65New,
  pq65NewHash,
}) {
  onProgress?.("Fetching pinned mux204.wasm & funding 2 ephemeral Testnet accounts via Friendbot…");
  const [{ bytes: wasmBytes, hash: wasmHash }] = await Promise.all([
    fetch("./mux204.wasm", { signal: AbortSignal.timeout(15_000) }).then(async (res) => {
      if (!res.ok) throw new Error(`Failed to fetch mux204.wasm (HTTP ${res.status})`);
      const bytes = new Uint8Array(await res.arrayBuffer());
      const hash = await sha256Bytes(bytes);
      const hex = bytesToHex(hash);
      if (hex !== PINNED_WASM_SHA256) {
        throw new Error(`mux204.wasm SHA-256 mismatch: expected ${PINNED_WASM_SHA256}, got ${hex}`);
      }
      return { bytes, hash };
    }),
    fundAccountWithRetry(deployerKp.publicKey()),
    fundAccountWithRetry(recipientKp.publicKey()),
  ]);

  const tusdAsset = new Asset("TUSD", deployerKp.publicKey());
  const xlmSacId = Asset.native().contractId(NETWORK);
  const tusdSacId = tusdAsset.contractId(NETWORK);

  onProgress?.("Configuring issuer AUTH_REVOCABLE | AUTH_CLAWBACK_ENABLED flags…");
  await submitStandardOp(
    rpcServer,
    deployerKp,
    Operation.setOptions({ setFlags: AuthRevocableFlag | AuthClawbackEnabledFlag }),
    [deployerKp],
    { prepare: false, seqMap },
  );

  onProgress?.("Opening recipient TUSD trustline & deploying TUSD Stellar Asset Contract…");
  await Promise.all([
    submitStandardOp(
      rpcServer,
      recipientKp,
      Operation.changeTrust({ asset: tusdAsset }),
      [recipientKp],
      { prepare: false, seqMap },
    ),
    submitStandardOp(
      rpcServer,
      deployerKp,
      Operation.createStellarAssetContract({ asset: tusdAsset }),
      [deployerKp],
      { prepare: true, seqMap },
    ),
  ]);

  onProgress?.("Checking mux204.wasm ledger state & instantiating vault…");
  const contractCodeKey = xdr.LedgerKey.contractCode(
    new xdr.LedgerKeyContractCode({ hash: wasmHash }),
  );
  let wasmCachedOnChain = false;
  try {
    const codeEntries = await rpcServer.getLedgerEntries(contractCodeKey);
    wasmCachedOnChain = (codeEntries?.entries?.length ?? 0) > 0;
  } catch {
    wasmCachedOnChain = false;
  }

  if (!wasmCachedOnChain) {
    onProgress?.("Uploading mux204.wasm bytes to Testnet before instantiating vault…");
    await submitStandardOp(
      rpcServer,
      deployerKp,
      Operation.uploadContractWasm({ wasm: wasmBytes }),
      [deployerKp],
      { prepare: true, seqMap },
    );
  }

  const buildCreateOp = (acc) =>
    Operation.createCustomContract({
      address: Address.fromString(acc),
      wasmHash,
      salt: globalThis.crypto.getRandomValues(new Uint8Array(32)),
      constructorArgs: [
        scBytes(Uint8Array.from(edSovKp.rawPublicKey())),
        scU32(PQ_SCHEME.MlDsa65),
        scBytes(pq65.publicKey),
        scBytes(cold87Hash),
        xdr.ScVal.scvVoid(),
      ],
    });

  const deployTx = await submitStandardOp(
    rpcServer,
    deployerKp,
    buildCreateOp(deployerKp.publicKey()),
    [deployerKp],
    { prepare: true, seqMap },
  );

  const vaultContractId = Address.fromScVal(deployTx.returnValue).toString();
  if (!StrKey.isValidContract(vaultContractId)) {
    throw new Error(`Invalid deployed contract ID: ${vaultContractId}`);
  }

  const defaultMuxId = 1042n;
  const session = {
    server: rpcServer,
    vaultContractId,
    xlmSacId,
    tusdSacId,
    tusdAsset,
    wasmHash,
    deployTxHash: deployTx.txHash,
    defaultMuxId,
    _highWaterSeq: seqMap,
    w1042: encodeMuxedContractAddress(vaultContractId, defaultMuxId),
    keys: {
      deployerKp,
      recipientKp,
      edSovKp,
      edOpKp,
      pq65,
      pq65Hash,
      pq44,
      cold87,
      cold87Hash,
      pq65New,
      pq65NewHash,
      opEdId: null,
      opPq44Id: null,
    },
    activeSovereign: {
      allowsHybrid: true,
      edSovKp,
      pqKp: pq65,
      pqHash: pq65Hash,
    },
    capturedDeposits: null,
    state: null,
  };

  session.state = await readVaultMetricsSnapshot(rpcServer, {
    vaultId: vaultContractId,
    xlmSacId,
    tusdSacId,
    muxId: defaultMuxId,
  });

  onProgress?.("Registering OperatorEd25519 (5/10 XLM) & OperatorMlDsa44 (6/12 XLM, 10/20 TUSD)…");
  const validUntilTs = BigInt(Math.floor(Date.now() / 1000) + 86_400 * 30);
  const sov = activeSovereignConfig(session);

  const setEdOp = await invokeVaultTx(session, {
    method: "set_operator",
    args: [scU32(OPERATOR_SCHEME.Ed25519), scBytes(Uint8Array.from(edOpKp.rawPublicKey()))],
    signer: sov,
  });
  session.keys.opEdId = Uint8Array.from(scValToNative(setEdOp.returnValue));

  await invokeVaultTx(session, {
    method: "set_operator_policy",
    args: [
      scBytes(session.keys.opEdId),
      scAddr(xlmSacId),
      scI128(50_000_000n),
      scI128(100_000_000n),
      scU64(validUntilTs),
    ],
    signer: sov,
  });

  const setPqOp = await invokeVaultTx(session, {
    method: "set_operator",
    args: [scU32(OPERATOR_SCHEME.MlDsa44), scBytes(pq44.publicKey)],
    signer: sov,
  });
  session.keys.opPq44Id = Uint8Array.from(scValToNative(setPqOp.returnValue));

  await invokeVaultTx(session, {
    method: "set_operator_policy",
    args: [
      scBytes(session.keys.opPq44Id),
      scAddr(xlmSacId),
      scI128(60_000_000n),
      scI128(120_000_000n),
      scU64(validUntilTs),
    ],
    signer: sov,
  });

  await invokeVaultTx(session, {
    method: "set_operator_policy",
    args: [
      scBytes(session.keys.opPq44Id),
      scAddr(tusdSacId),
      scI128(100_000_000n),
      scI128(200_000_000n),
      scU64(validUntilTs),
    ],
    signer: sov,
  });

  await refreshSessionState(session);
  return session;
}

export async function runStep1DepositAndReconcile(session, muxId = session.defaultMuxId, onStage) {
  const targetW = encodeMuxedContractAddress(session.vaultContractId, muxId);
  const seqMap = getHighWaterSeqMap(session);
  onStage?.("broadcast_start", { detail: "Sending 50 XLM + 25 TUSD to W-address" });

  const xlmTx = await submitStandardOp(
    session.server,
    session.keys.deployerKp,
    new Contract(session.xlmSacId).call(
      "transfer",
      scAddr(session.keys.deployerKp.publicKey()),
      scAddr(targetW),
      scI128(500_000_000n),
    ),
    [session.keys.deployerKp],
    { prepare: true, seqMap },
  );

  const tusdTx = await submitStandardOp(
    session.server,
    session.keys.deployerKp,
    new Contract(session.tusdSacId).call(
      "transfer",
      scAddr(session.keys.deployerKp.publicKey()),
      scAddr(targetW),
      scI128(250_000_000n),
    ),
    [session.keys.deployerKp],
    { prepare: true, seqMap },
  );

  const startLedger = Math.min(xlmTx.ledger, tusdTx.ledger);
  const endLedger = Math.max(xlmTx.ledger, tusdTx.ledger) + 1;
  const filters = buildCap67DepositFilters({
    vaultContractId: session.vaultContractId,
    allowedSacIds: [session.xlmSacId, session.tusdSacId],
  });

  let rawEvents = [];
  let xlmEvt = null;
  let tusdEvt = null;
  for (let pollAttempt = 1; pollAttempt <= 5; pollAttempt++) {
    try {
      const eventsRes = await session.server.getEvents({
        startLedger,
        endLedger,
        filters,
        limit: 100,
      });
      rawEvents = eventsRes.events ?? [];
      const parsed = await parseCap67DepositEvents(rawEvents, {
        vaultContractId: session.vaultContractId,
        allowedSacIds: [session.xlmSacId, session.tusdSacId],
      });
      xlmEvt = parsed.find((d) => d.txHash === xlmTx.txHash && d.muxId === BigInt(muxId));
      tusdEvt = parsed.find((d) => d.txHash === tusdTx.txHash && d.muxId === BigInt(muxId));
      if (xlmEvt && tusdEvt) {
        break;
      }
    } catch (err) {
      if (pollAttempt === 5) throw err;
    }
    if (pollAttempt < 5) {
      await sleep(1000);
    }
  }

  if (!xlmEvt || !tusdEvt) {
    throw new Error("Expected both XLM transfer and TUSD mint CAP-0067 events to index");
  }

  session.capturedDeposits = { rawEvents, xlmEvt, tusdEvt };
  await refreshSessionState(session);

  const sov = activeSovereignConfig(session);
  const attrXlm = await invokeVaultTx(session, {
    method: "attribute_unallocated",
    args: [scAddr(session.xlmSacId), scU64(muxId), scI128(xlmEvt.amount), scBytes(xlmEvt.refHash)],
    signer: sov,
    onStage,
  });
  const attrTusd = await invokeVaultTx(session, {
    method: "attribute_unallocated",
    args: [scAddr(session.tusdSacId), scU64(muxId), scI128(tusdEvt.amount), scBytes(tusdEvt.refHash)],
    signer: sov,
    onStage,
  });

  await refreshSessionState(session);
  return { xlmTx, tusdTx, xlmEvt, tusdEvt, attrXlm, attrTusd };
}

export async function runFakeSacSpoofCheck(session) {
  const sampleEvent = session.capturedDeposits?.rawEvents?.[0];
  const fakeSacId = StrKey.encodeContract(new Uint8Array(32).fill(0x5a));
  const targetEvent = sampleEvent
    ? { ...sampleEvent, contractId: fakeSacId }
    : {
        id: "0001-0001",
        txHash: "aa".repeat(32),
        inSuccessfulContractCall: true,
        contractId: fakeSacId,
        topic: [],
        value: "",
      };

  const result = await classifyCap67DepositEvent(targetEvent, {
    vaultContractId: session.vaultContractId,
    allowedSacIds: [session.xlmSacId, session.tusdSacId],
  });
  return { fakeSacId, ...result };
}

export async function runClassicalEd25519OperatorPayout(
  session,
  muxId = session.defaultMuxId,
  amountStroops = 20_000_000n,
  onStage,
) {
  const signer = makeCapturableVaultSigner({
    mode: "operator_ed",
    edSovKp: session.keys.edOpKp,
    opId: session.keys.opEdId,
  });
  const res = await invokeVaultTx(session, {
    method: "withdraw_from_sub",
    args: [scU64(muxId), scAddr(session.xlmSacId), scAddr(session.keys.recipientKp.publicKey()), scI128(amountStroops)],
    signer,
    onStage,
  });
  await refreshSessionState(session);
  return res;
}

export async function runTriggerQDayLockdown(session, onStage) {
  const sov = activeSovereignConfig(session);
  const res = await invokeVaultTx(session, {
    method: "activate_pq_only_mode",
    args: [],
    signer: sov,
    onStage,
  });
  await refreshSessionState(session);
  return res;
}

export async function runDirectSacBypassAttack(session, onStage) {
  const sov = activeSovereignConfig(session);
  return invokeVaultTx(session, {
    contractId: session.xlmSacId,
    method: "transfer",
    args: [scAddr(session.vaultContractId), scAddr(session.keys.recipientKp.publicKey()), scI128(10_000_000n)],
    signer: sov,
    onStage,
  });
}

export async function runSovereignMlDsa65Payout(
  session,
  muxId = session.defaultMuxId,
  amountStroops = 100_000_000n,
  onStage,
) {
  const seqMap = getHighWaterSeqMap(session);
  const sov = activeSovereignConfig(session);
  const op = new Contract(session.vaultContractId).call(
    "withdraw_from_sub",
    scU64(muxId),
    scAddr(session.xlmSacId),
    scAddr(session.keys.recipientKp.publicKey()),
    scI128(amountStroops),
  );

  let submitted;
  await ensureTestnetFeeHeadroom(session.server, session.keys.deployerKp, 2_500_000_000n);
  for (let retry = 1; retry <= 2; retry++) {
    const sourceAccount = await loadSyncedAccount(
      session.server,
      session.keys.deployerKp.publicKey(),
      seqMap,
    );
    submitted = await submitOperations([op.toXdr("base64")], {
      server: session.server,
      sourceAccount,
      vaultContractId: session.vaultContractId,
      signPayload: sov.signPayload,
      feePayerKeypair: session.keys.deployerKp,
      networkPassphrase: NETWORK,
      baseFee: String(Number(BASE_FEE) * 150),
      onStage,
    });
    if (submitted.status === "confirmed") {
      markConfirmedSequence(submitted.prepared.tx, seqMap);
      break;
    }
    if (submitted.status === "retryable" && retry < 2) {
      await sleep(1500);
      continue;
    }
    throw new Error(
      `submitOperations status=${submitted.status} txHash=${submitted.txHash}${
        submitted.error ? ` (${submitted.error})` : ""
      }`,
    );
  }

  onStage?.("finalized", { txHash: submitted.txHash, ledger: submitted.ledger });
  const cap88 = await fetchCloseTimeMsForLedger(session.server, submitted.ledger);
  await refreshSessionState(session);

  return {
    txHash: submitted.txHash,
    ledger: Number(submitted.ledger),
    cpuInstructions: submitted.prepared.cpuInstructions,
    txBytes: submitted.prepared.txBytes,
    minResourceFee: submitted.prepared.minResourceFee,
    feeChargedStroops: Number(submitted.result.resultXdr.feeCharged),
    signMs: submitted.prepared.signMs,
    closeTimeMs: cap88 ? cap88.closeTimeMs.toString() : null,
    sigCapture: sov.getCapturedSig(),
  };
}

export async function runOperatorMlDsa44Payout(
  session,
  { muxId = session.defaultMuxId, asset = "XLM", amountStroops } = {},
  onStage,
) {
  const sacId = asset === "TUSD" ? session.tusdSacId : session.xlmSacId;
  const signer = makeCapturableVaultSigner({
    mode: "operator_pq44",
    pqKp: session.keys.pq44,
    opId: session.keys.opPq44Id,
  });
  const res = await invokeVaultTx(session, {
    method: "withdraw_from_sub",
    args: [scU64(muxId), scAddr(sacId), scAddr(session.keys.recipientKp.publicKey()), scI128(amountStroops)],
    signer,
    onStage,
  });
  await refreshSessionState(session);
  return res;
}

export async function runColdRecoveryMlDsa87(session, onStage) {
  const signer = makeCapturableVaultSigner({
    mode: "cold_recovery",
    pqKp: session.keys.cold87,
  });
  const res = await invokeVaultTx(session, {
    method: "execute_cold_recovery",
    args: [
      xdr.ScVal.scvVoid(),
      scU32(PQ_SCHEME.MlDsa65),
      scBytes(session.keys.pq65New.publicKey),
      xdr.ScVal.scvVoid(),
      scBool(true),
    ],
    signer,
    onStage,
  });
  session.activeSovereign = {
    allowsHybrid: false,
    edSovKp: null,
    pqKp: session.keys.pq65New,
    pqHash: session.keys.pq65NewHash,
  };
  await refreshSessionState(session);
  return res;
}

export async function runOldEpochKeyAttack(session, muxId = session.defaultMuxId, onStage) {
  const oldSov = activeSovereignConfig(session, "old_epoch0");
  return invokeVaultTx(session, {
    method: "withdraw_from_sub",
    args: [scU64(muxId), scAddr(session.xlmSacId), scAddr(session.keys.recipientKp.publicKey()), scI128(10_000_000n)],
    signer: oldSov,
    onStage,
  });
}

export async function runTimelockedUpgradeTest(session, onStage) {
  const sov = activeSovereignConfig(session);
  const proposeTx = await invokeVaultTx(session, {
    method: "propose_upgrade",
    args: [scBytes(session.wasmHash)],
    signer: sov,
    onStage,
  });
  await refreshSessionState(session);

  let blockedErr = null;
  try {
    await invokeVaultTx(session, {
      method: "execute_upgrade",
      args: [],
      signer: sov,
      onStage,
    });
  } catch (err) {
    blockedErr = err;
  }

  return { proposeTx, blockedErr };
}

export async function runClawbackAndReconcile(
  session,
  muxId = session.defaultMuxId,
  amountStroops = 50_000_000n,
  onStage,
) {
  const seqMap = getHighWaterSeqMap(session);
  onStage?.("broadcast_start", { detail: "Issuer executing TUSD SAC.clawback on vault" });
  const clawbackTx = await submitStandardOp(
    session.server,
    session.keys.deployerKp,
    new Contract(session.tusdSacId).call(
      "clawback",
      scAddr(session.vaultContractId),
      scI128(amountStroops),
    ),
    [session.keys.deployerKp],
    { prepare: true, seqMap },
  );
  const deficitState = await refreshSessionState(session);

  const sov = activeSovereignConfig(session);
  const reconcileTx = await invokeVaultTx(session, {
    method: "reconcile_clawback",
    args: [scAddr(session.tusdSacId), scU64(muxId), scI128(amountStroops)],
    signer: sov,
    onStage,
  });
  const finalState = await refreshSessionState(session);
  return { clawbackTx, deficitState, reconcileTx, finalState };
}

export async function runInternalSubTransfer(
  session,
  { fromMuxId = 1042n, toMuxId = 2001n, asset = "XLM", amountStroops = 50_000_000n } = {},
  onStage,
) {
  const sacId = asset === "TUSD" ? session.tusdSacId : session.xlmSacId;
  const sov = activeSovereignConfig(session);
  const res = await invokeVaultTx(session, {
    method: "transfer_sub",
    args: [scU64(fromMuxId), scU64(toMuxId), scAddr(sacId), scI128(amountStroops)],
    signer: sov,
    onStage,
  });
  await refreshSessionState(session);
  return res;
}

export function resyncDeployerSequence(session) {
  const pk = session?.keys?.deployerKp?.publicKey?.();
  if (pk && session?._highWaterSeq instanceof Map) {
    session._highWaterSeq.delete(pk);
  }
}
