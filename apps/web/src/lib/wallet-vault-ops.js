import {
  Account,
  Address,
  Contract,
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
  PQ_SCHEME,
  RestoreRequiredError,
  buildCap67DepositFilters,
  buildCreateVaultOperation,
  bytesToHex,
  createFailoverRpcServer,
  encodeColdRecoveryWitnessSig,
  encodeHybridSig,
  encodeMuxedContractAddress,
  encodeOperatorMlDsa44Sig,
  encodeSovereignMlDsaSig,
  parseCap67DepositEvents,
  sha256Bytes,
  signMlDsa,
  submitOperations,
} from "@mux204/sdk";
import {
  MAINNET_RPC_URLS,
  MAINNET_USDC_SAC_ID,
  MAINNET_XLM_SAC_ID,
  PINNED_WASM_SHA256,
  TESTNET_RPC_URLS,
  TESTNET_USDC_SAC_ID,
  TESTNET_XLM_SAC_ID,
} from "./constants.js";
import { formatWalletError } from "./format.js";
import { filterAllowedRpcUrl } from "./wallet-adapters.js";
import { queryReadOnly } from "./stellar-client.js";

export { formatWalletError };

const scU64 = (n) => xdr.ScVal.scvU64(xdr.Uint64.fromString(String(n)));
const scI128 = (n) => nativeToScVal(BigInt(n), { type: "i128" });
const scBytes = (u8) => xdr.ScVal.scvBytes(u8);
const scU32 = (n) => xdr.ScVal.scvU32(Number(n));
const scBool = (b) => xdr.ScVal.scvBool(Boolean(b));
const scAddr = (s) => Address.fromString(s).toScVal();

const WALLET_TIMEOUT_SECS = 180;
const WALLET_POLL_TIMEOUT_MS = 60_000;
const OPERATOR_SCHEME_ML_DSA_44 = 1;

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function getNetworkPassphrase(network) {
  return network === "mainnet" ? Networks.PUBLIC : Networks.TESTNET;
}

export function getCanonicalSacs(network) {
  return network === "mainnet"
    ? { XLM: MAINNET_XLM_SAC_ID, USDC: MAINNET_USDC_SAC_ID }
    : { XLM: TESTNET_XLM_SAC_ID, USDC: TESTNET_USDC_SAC_ID };
}

export function getWalletRpcServer(network, optionalWalletRpcUrl = null) {
  const baseUrls = network === "mainnet" ? MAINNET_RPC_URLS : TESTNET_RPC_URLS;
  const safeWalletUrl = filterAllowedRpcUrl(optionalWalletRpcUrl);
  const urls = safeWalletUrl ? [safeWalletUrl, ...baseUrls.filter((u) => u !== safeWalletUrl)] : baseUrls;
  return createFailoverRpcServer(urls, { timeout: 20_000 });
}

function hexToBytes32(hex) {
  const clean = String(hex ?? "").trim().replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new Error("Expected a 32-byte (64-char) hex digest");
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function parseAmountToStroops(raw) {
  const cleaned = String(raw ?? "").trim();
  if (!/^\d+(\.\d{1,7})?$/.test(cleaned)) {
    throw new Error("Enter a positive amount with up to 7 decimal places (e.g. 0.50).");
  }
  const [whole, frac = ""] = cleaned.split(".");
  const stroops = BigInt(whole) * 10_000_000n + BigInt(frac.padEnd(7, "0"));
  if (stroops <= 0n) {
    throw new Error("Amount must be greater than zero.");
  }
  return stroops;
}

const U64_MAX = 18_446_744_073_709_551_615n;

export function parseU64MuxId(raw, label = "mux_id") {
  const cleaned = String(raw ?? "").trim();
  if (!/^\d+$/.test(cleaned)) {
    throw new Error(`${label} must be a non-negative integer.`);
  }
  const val = BigInt(cleaned);
  if (val > U64_MAX) {
    throw new Error(`${label} exceeds maximum u64 value (${U64_MAX.toString()}).`);
  }
  return val;
}

export function isValidWithdrawDestination(addr) {
  return (
    typeof addr === "string" &&
    (StrKey.isValidEd25519PublicKey(addr) ||
      StrKey.isValidMed25519PublicKey(addr) ||
      StrKey.isValidContract(addr) ||
      StrKey.isValidMuxedContract(addr))
  );
}

function isBadSeqError(err) {
  return /tx_bad_seq|txBadSeq/i.test(String(err?.message ?? err ?? ""));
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
    const seq = BigInt(tx.sequence);
    const prev = seqMap.get(tx.source) ?? 0n;
    if (seq > prev) seqMap.set(tx.source, seq);
  } catch {
    // Ignore non-standard sources.
  }
}

/**
 * Fetches live network inclusion fee via `getFeeStats()`, picking `p70` (fallback `p50` / `10,000`)
 * and clamping strictly to `[1_000, 100_000]` stroops to avoid overpaying on spikes.
 */
export async function selectClampedFeeStroops(server) {
  try {
    const stats = await server.getFeeStats();
    const raw =
      stats?.sorobanInclusionFee?.p70 ??
      stats?.sorobanInclusionFee?.p50 ??
      stats?.inclusionFee?.p70 ??
      stats?.inclusionFee?.p50 ??
      "10000";
    const parsed = Number(raw);
    if (Number.isFinite(parsed) && parsed > 0) {
      return Math.min(Math.max(Math.ceil(parsed), 1_000), 100_000);
    }
  } catch {
    // Fallback cleanly when RPC omits fee stats.
  }
  return 10_000;
}

export async function checkWasmCachedOnChain(server, wasmHashHex = PINNED_WASM_SHA256) {
  try {
    const key = xdr.LedgerKey.contractCode(
      new xdr.LedgerKeyContractCode({ hash: hexToBytes32(wasmHashHex) }),
    );
    const res = await server.getLedgerEntries(key);
    return Array.isArray(res?.entries) && res.entries.length > 0;
  } catch {
    return false;
  }
}

export async function checkVaultDeployedOnChain(server, vaultId) {
  const res = await server.getLedgerEntries(new Contract(vaultId).getFootprint());
  return Array.isArray(res?.entries) && res.entries.length > 0;
}

function buildPersistentDataKey(vaultId, keyScVal) {
  return xdr.LedgerKey.contractData(
    new xdr.LedgerKeyContractData({
      contract: Address.fromString(vaultId).toScAddress(),
      key: keyScVal,
      durability: xdr.ContractDataDurability.persistent,
    }),
  );
}

/**
 * Pre-verifies that the derived RAM suite actually matches the vault's on-chain
 * `SignerEpoch` storage keys BEFORE triggering any wallet transaction prompt.
 */
export async function verifyDerivedSuiteOnChain(
  server,
  { vaultId, network, pq65Hash, edSovPk32, opPq44Id },
) {
  const networkPassphrase = getNetworkPassphrase(network);
  const [epochRaw, pqOnlyRaw] = await Promise.all([
    queryReadOnly(server, vaultId, "signer_epoch", [], networkPassphrase),
    queryReadOnly(server, vaultId, "pq_only_mode", [], networkPassphrase),
  ]);
  const epoch = Number(epochRaw);
  const pqOnlyMode = Boolean(pqOnlyRaw);

  const sovPqKey = buildPersistentDataKey(
    vaultId,
    xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("Sovereign"), scU64(epoch), scBytes(pq65Hash)]),
  );
  const sovEdKey = buildPersistentDataKey(
    vaultId,
    xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("ClassicalSovereign"), scU64(epoch), scBytes(edSovPk32)]),
  );
  const opKey = buildPersistentDataKey(
    vaultId,
    xdr.ScVal.scvVec([xdr.ScVal.scvSymbol("Operator"), scU64(epoch), scBytes(opPq44Id)]),
  );

  const res = await server.getLedgerEntries(sovPqKey, sovEdKey, opKey);
  const foundXdr = new Set(
    (res?.entries ?? []).map((e) => {
      try {
        return e.key?.toXDR?.("base64") || "";
      } catch {
        return "";
      }
    }),
  );

  const hasSovereignPq = foundXdr.has(sovPqKey.toXDR("base64"));
  const hasSovereignEd = foundXdr.has(sovEdKey.toXDR("base64"));
  const hasOperatorPq44 = foundXdr.has(opKey.toXDR("base64"));
  const sovereignReady = hasSovereignPq && (pqOnlyMode || hasSovereignEd);

  return {
    epoch,
    pqOnlyMode,
    hasSovereignPq,
    hasSovereignEd,
    hasOperatorPq44,
    sovereignReady,
  };
}

async function pollConfirmed(server, txHash) {
  const deadline = Date.now() + WALLET_POLL_TIMEOUT_MS;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const res = await server.getTransaction(txHash);
      if (res.status === rpc.Api.GetTransactionStatus.SUCCESS) {
        return res;
      }
      if (res.status === rpc.Api.GetTransactionStatus.FAILED) {
        throw new Error(`Transaction failed on-chain (${txHash}) at ledger ${res.ledger}`);
      }
    } catch (err) {
      if (String(err?.message ?? "").startsWith("Transaction failed on-chain")) {
        throw err;
      }
      lastErr = err;
    }
    await sleep(1500);
  }
  const suffix = lastErr ? ` (last RPC error: ${formatWalletError(lastErr)})` : "";
  throw new Error(`Timed out confirming transaction ${txHash}${suffix}`);
}

async function signAndSendRestorePreamble(
  server,
  { wallet, walletAddress, networkPassphrase, restorePreamble, feeStroops, seqMap, onStage },
) {
  onStage?.("restore_start");
  const account = await loadSyncedAccount(server, walletAddress, seqMap);
  const restoreTx = new TransactionBuilder(account, {
    fee: String(feeStroops),
    networkPassphrase,
  })
    .addOperation(Operation.restoreFootprint({}))
    .setSorobanData(restorePreamble.transactionData.build())
    .setTimeout(WALLET_TIMEOUT_SECS)
    .build();
  const txHash = bytesToHex(restoreTx.hash());
  const signedXdr = await wallet.signL1FeeTx(restoreTx.toXDR("base64"), {
    networkPassphrase,
    sourceAddress: walletAddress,
    txHash,
  });
  const signedTx = TransactionBuilder.fromXDR(signedXdr.trim(), networkPassphrase);
  if (bytesToHex(signedTx.hash()) !== txHash) {
    throw new Error("External wallet mutated restoreFootprint transaction hash");
  }
  const sent = await server.sendTransaction(signedTx);
  if (sent.status === "ERROR") {
    throw new Error(`restoreFootprint rejected: ${JSON.stringify(sent.errorResult ?? sent)}`);
  }
  const confirmed = await pollConfirmed(server, txHash);
  markConfirmedSequence(signedTx, seqMap);
  onStage?.("finalized", { ledger: Number(confirmed.ledger) });
  await sleep(networkPassphrase === Networks.PUBLIC ? 2500 : 500);
}

async function executeStandardWalletOp(
  server,
  { wallet, walletAddress, network, op, seqMap, onStage },
) {
  const networkPassphrase = getNetworkPassphrase(network);
  const isMainnet = network === "mainnet";
  const baseFee = await selectClampedFeeStroops(server);

  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const account = await loadSyncedAccount(server, walletAddress, seqMap);
      const built = new TransactionBuilder(account, {
        fee: String(baseFee),
        networkPassphrase,
      })
        .addOperation(op)
        .setTimeout(WALLET_TIMEOUT_SECS)
        .build();

      onStage?.("pass1_start");
      const sim = await server.simulateTransaction(built);
      if (rpc.Api.isSimulationError(sim)) {
        throw new Error(`Simulation failed: ${sim.error}`);
      }
      if (rpc.Api.isSimulationRestore(sim) && attempt === 1) {
        await signAndSendRestorePreamble(server, {
          wallet,
          walletAddress,
          networkPassphrase,
          restorePreamble: sim.restorePreamble,
          feeStroops: baseFee,
          seqMap,
          onStage,
        });
        continue;
      }
      const prepared = rpc.assembleTransaction(built, sim).build();
      const txHash = bytesToHex(prepared.hash());
      onStage?.("broadcast_start");
      const signedXdr = await wallet.signL1FeeTx(prepared.toXDR("base64"), {
        networkPassphrase,
        sourceAddress: walletAddress,
        txHash,
      });
      const signedTx = TransactionBuilder.fromXDR(signedXdr.trim(), networkPassphrase);
      if (bytesToHex(signedTx.hash()) !== txHash) {
        throw new Error("External wallet mutated transaction hash; broadcast aborted");
      }
      if (!Array.isArray(signedTx.signatures) || signedTx.signatures.length === 0) {
        throw new Error("External wallet returned an unsigned transaction envelope");
      }
      const sent = await server.sendTransaction(signedTx);
      if (sent.status === "ERROR") {
        throw new Error(`Transaction rejected: ${JSON.stringify(sent.errorResult ?? sent)}`);
      }
      if (sent.status === "TRY_AGAIN_LATER") {
        throw new Error("RPC congestion (TRY_AGAIN_LATER) — retry shortly");
      }
      const confirmed = await pollConfirmed(server, txHash);
      markConfirmedSequence(signedTx, seqMap);
      onStage?.("finalized", { ledger: Number(confirmed.ledger) });
      await sleep(isMainnet ? 2500 : 500);
      return {
        txHash,
        ledger: Number(confirmed.ledger),
        feeChargedStroops: Number(confirmed.resultXdr?.feeCharged ?? 0),
        returnValue: confirmed.returnValue ?? null,
      };
    } catch (err) {
      if (isBadSeqError(err) && attempt === 1) {
        seqMap?.delete(walletAddress);
        continue;
      }
      throw err;
    }
  }
  throw new Error("Transaction failed after retry");
}

function makeSuiteSigner(suite, mode, pqOnlyMode) {
  let effective = mode || "auto";
  if (effective === "auto") {
    effective = pqOnlyMode ? "sovereign" : "hybrid";
  }
  if (effective === "hybrid") {
    return {
      scheme: "Hybrid AND (Ed25519 + ML-DSA-65)",
      signPayload: (payload32) => {
        const edSig = Uint8Array.from(suite.edSovKp.sign(payload32));
        const pqSig = signMlDsa(PQ_SCHEME.MlDsa65, payload32, suite.pq65.secretKey, CTX_SOVEREIGN);
        return encodeHybridSig(suite.edSovPk32, edSig, suite.pq65Hash, pqSig);
      },
    };
  }
  if (effective === "sovereign") {
    return {
      scheme: "SovereignMlDsa (ML-DSA-65)",
      signPayload: (payload32) => {
        const pqSig = signMlDsa(PQ_SCHEME.MlDsa65, payload32, suite.pq65.secretKey, CTX_SOVEREIGN);
        return encodeSovereignMlDsaSig(suite.pq65Hash, pqSig);
      },
    };
  }
  if (effective === "operator44") {
    return {
      scheme: "OperatorMlDsa44",
      signPayload: (payload32) => {
        const pqSig = signMlDsa(PQ_SCHEME.MlDsa44, payload32, suite.pq44.secretKey, CTX_OPERATOR);
        return encodeOperatorMlDsa44Sig(suite.opPq44Id, pqSig);
      },
    };
  }
  throw new Error(`Unsupported signer mode "${mode}"`);
}

async function executeVaultAuthWalletOp(
  server,
  { wallet, walletAddress, network, vaultId, method, args, signPayload, seqMap, onStage },
) {
  const networkPassphrase = getNetworkPassphrase(network);
  const isMainnet = network === "mainnet";
  const baseFee = await selectClampedFeeStroops(server);

  for (let attempt = 1; attempt <= 2; attempt++) {
    try {
      const sourceAccount = await loadSyncedAccount(server, walletAddress, seqMap);
      const op = new Contract(vaultId).call(method, ...args);
      const res = await submitOperations([op], {
        server,
        sourceAccount,
        vaultContractId: vaultId,
        signPayload,
        networkPassphrase,
        baseFee: String(baseFee),
        timeoutSeconds: WALLET_TIMEOUT_SECS,
        pollTimeoutMs: WALLET_POLL_TIMEOUT_MS,
        expirationLeadLedgers: 120,
        signFeePayerTx: (xdrStr, meta) => wallet.signL1FeeTx(xdrStr, meta),
        onStage,
      });
      if (res.status === "retryable") {
        throw new Error(`RPC congestion (retryable, txHash=${res.txHash}) — retry shortly`);
      }
      if (res.status === "unknown") {
        throw new Error(
          `Broadcast outcome unknown (txHash=${res.txHash}) — check explorer before retrying`,
        );
      }
      if (res.status !== "confirmed") {
        const detail = res.sendResult?.errorResult ?? res.sendResult ?? "";
        const detailStr = detail ? ` — ${typeof detail === "string" ? detail : JSON.stringify(detail)}` : "";
        throw new Error(
          `Vault call ${method} failed (status=${res.status}, txHash=${res.txHash})${detailStr}`,
        );
      }
      if (res.prepared?.tx) {
        markConfirmedSequence(res.prepared.tx, seqMap);
      }
      onStage?.("finalized", { ledger: Number(res.ledger) });
      await sleep(isMainnet ? 2500 : 500);
      return {
        txHash: res.txHash,
        ledger: Number(res.ledger),
        cpuInstructions: res.prepared?.cpuInstructions ?? null,
        txBytes: res.prepared?.txBytes ?? null,
        feeChargedStroops: Number(res.result?.resultXdr?.feeCharged ?? 0),
        returnValue: res.result?.returnValue ?? null,
      };
    } catch (err) {
      if (err instanceof RestoreRequiredError && attempt === 1) {
        await signAndSendRestorePreamble(server, {
          wallet,
          walletAddress,
          networkPassphrase,
          restorePreamble: err.restorePreamble,
          feeStroops: baseFee,
          seqMap,
          onStage,
        });
        continue;
      }
      if (isBadSeqError(err) && attempt === 1) {
        seqMap?.delete(walletAddress);
        continue;
      }
      throw err;
    }
  }
  throw new Error(`Vault call ${method} failed after retry`);
}

export async function walletDeployVault(server, { wallet, suite, network, seqMap, onStage }) {
  const cached = await checkWasmCachedOnChain(server, PINNED_WASM_SHA256);
  if (!cached) {
    throw new Error(
      `Pinned mux204 WASM (${PINNED_WASM_SHA256.slice(0, 10)}...) is not currently live on ${network}. Restore or upload it via CLI first.`,
    );
  }
  const op = buildCreateVaultOperation({
    deployerAddress: suite.walletAddress,
    wasmHashHex: PINNED_WASM_SHA256,
    salt: suite.salt,
    edSovPk32: suite.edSovPk32,
    pq65Pk: suite.pq65.publicKey,
    coldRecoveryHash32: suite.cold87Hash,
    reconcilerAddress: null,
  });
  return executeStandardWalletOp(server, {
    wallet,
    walletAddress: suite.walletAddress,
    network,
    op,
    seqMap,
    onStage,
  });
}

export async function walletRegisterOperatorAndCaps(
  server,
  { wallet, suite, network, vaultId, pqOnlyMode, xlmPerTx, xlmDaily, usdcPerTx, usdcDaily, seqMap, onStage },
) {
  const signer = makeSuiteSigner(suite, "auto", pqOnlyMode);
  const check = await verifyDerivedSuiteOnChain(server, {
    vaultId,
    network,
    pq65Hash: suite.pq65Hash,
    edSovPk32: suite.edSovPk32,
    opPq44Id: suite.opPq44Id,
  });
  const receipts = [];
  if (!check.hasOperatorPq44) {
    const reg = await executeVaultAuthWalletOp(server, {
      wallet,
      walletAddress: suite.walletAddress,
      network,
      vaultId,
      method: "set_operator",
      args: [scU32(OPERATOR_SCHEME_ML_DSA_44), scBytes(suite.pq44.publicKey)],
      signPayload: signer.signPayload,
      seqMap,
      onStage,
    });
    receipts.push({ label: "Register OperatorMlDsa44", ...reg });
  }
  const sacs = getCanonicalSacs(network);
  const nowSec = BigInt(Math.floor(Date.now() / 1000));
  const validUntil = nowSec + 365n * 86_400n;
  for (const [symbol, sacId, perTx, daily] of [
    ["XLM", sacs.XLM, xlmPerTx, xlmDaily],
    ["USDC", sacs.USDC, usdcPerTx, usdcDaily],
  ]) {
    const pol = await executeVaultAuthWalletOp(server, {
      wallet,
      walletAddress: suite.walletAddress,
      network,
      vaultId,
      method: "set_operator_policy",
      args: [scBytes(suite.opPq44Id), scAddr(sacId), scI128(perTx), scI128(daily), scU64(validUntil)],
      signPayload: signer.signPayload,
      seqMap,
      onStage,
    });
    receipts.push({ label: `Set Operator Policy (${symbol})`, ...pol });
  }
  return receipts;
}

export async function walletDepositToW(
  server,
  { wallet, walletAddress, network, vaultId, muxId, assetSymbol, amountStroops, seqMap, onStage },
) {
  const sacs = getCanonicalSacs(network);
  const sacId = assetSymbol === "USDC" ? sacs.USDC : sacs.XLM;
  const wAddress = encodeMuxedContractAddress(vaultId, BigInt(muxId));
  const op = new Contract(sacId).call(
    "transfer",
    scAddr(walletAddress),
    scAddr(wAddress),
    scI128(amountStroops),
  );
  const res = await executeStandardWalletOp(server, {
    wallet,
    walletAddress,
    network,
    op,
    seqMap,
    onStage,
  });
  return { ...res, wAddress, sacId };
}

function hasMoreEventPages(res, seenCursors, fallbackLatestLedger) {
  const nextCursor = res?.cursor;
  if (!nextCursor || seenCursors.has(nextCursor)) return false;
  const pageEvents = res?.events ?? [];
  if (pageEvents.length >= 100) return true;
  if (/^\d+-/.test(String(nextCursor))) {
    const cursorLedger = BigInt(String(nextCursor).split("-")[0]) >> 32n;
    const rawLatest = res?.latestLedger ?? fallbackLatestLedger;
    const numLatest = Number(rawLatest);
    const targetLatest = Number.isSafeInteger(numLatest) && numLatest > 0 ? BigInt(numLatest) : 0n;
    return targetLatest > 0n && cursorLedger < targetLatest;
  }
  return false;
}

export async function walletScanUnattributedDeposits(
  server,
  { vaultId, network, lookbackLedgers = 1_500, chunkSize = 1_500 },
) {
  const networkPassphrase = getNetworkPassphrase(network);
  const sacs = getCanonicalSacs(network);
  const allowedSacIds = [sacs.XLM, sacs.USDC];
  const sacToSymbol = new Map([
    [sacs.XLM, "XLM"],
    [sacs.USDC, "USDC"],
  ]);
  const filters = buildCap67DepositFilters({ vaultContractId: vaultId, allowedSacIds });
  const health = await server.getHealth();
  const latest = Number(health.latestLedger);
  const oldest = Number(health.oldestLedger ?? Math.max(1, latest - 10_000));
  const clampedLookback = Math.max(1, Math.floor(Number(lookbackLedgers) || 1_500));
  const clampedChunk = Math.min(2_000, Math.max(100, Math.floor(Number(chunkSize) || 1_500)));
  const targetStart = Math.max(oldest, latest - clampedLookback + 1);

  const rawEvents = [];
  let truncated = false;
  const MAX_PAGES_PER_CHUNK = 10;

  let chunkEndExclusive = null;
  let nextEndInclusive = latest;
  while (nextEndInclusive >= targetStart) {
    const chunkStart = Math.max(targetStart, nextEndInclusive - clampedChunk + 1);
    const seenCursors = new Set();
    let cursor = null;

    for (let page = 0; page < MAX_PAGES_PER_CHUNK; page++) {
      const req = cursor
        ? { filters, limit: 100, cursor }
        : chunkEndExclusive != null
          ? { filters, limit: 100, startLedger: chunkStart, endLedger: chunkEndExclusive }
          : { filters, limit: 100, startLedger: chunkStart };
      const res = await server.getEvents(req);
      const pageEvents = res?.events ?? [];
      if (pageEvents.length) rawEvents.push(...pageEvents);
      const upperLedger = chunkEndExclusive != null ? chunkEndExclusive - 1 : latest;
      if (!hasMoreEventPages(res, seenCursors, upperLedger)) {
        break;
      }
      seenCursors.add(res.cursor);
      cursor = res.cursor;
      if (page === MAX_PAGES_PER_CHUNK - 1) {
        truncated = true;
      }
    }

    if (chunkStart <= targetStart) break;
    chunkEndExclusive = chunkStart;
    nextEndInclusive = chunkStart - 1;
  }

  const parsed = await parseCap67DepositEvents(rawEvents, {
    vaultContractId: vaultId,
    allowedSacIds,
  });
  const pending = [];
  const seenRefs = new Set();
  for (const evt of parsed) {
    const refHashHex = bytesToHex(evt.refHash);
    if (seenRefs.has(refHashHex)) continue;
    seenRefs.add(refHashHex);
    const attributed = Boolean(
      await queryReadOnly(server, vaultId, "is_attributed", [scBytes(evt.refHash)], networkPassphrase),
    );
    if (!attributed) {
      pending.push({
        symbol: sacToSymbol.get(evt.sacContractId) || "SAC",
        sacContractId: evt.sacContractId,
        muxId: evt.muxId,
        amount: evt.amount,
        txHash: evt.txHash,
        refHash: evt.refHash,
        refHashHex,
      });
    }
  }
  pending.truncated = truncated;
  pending.scannedLedgers = Math.max(0, latest - targetStart + 1);
  return pending;
}

export async function walletLookupPendingDepositByTxHash(
  server,
  { vaultId, network, txHash },
) {
  const cleanHash = String(txHash ?? "").trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(cleanHash)) {
    throw new Error("Enter a valid 64-character hex Stellar transaction hash.");
  }
  const txRes = await server.getTransaction(cleanHash);
  if (!txRes || txRes.status === rpc.Api.GetTransactionStatus.NOT_FOUND) {
    throw new Error(
      `Transaction ${cleanHash.slice(0, 12)}… was not found on Stellar ${network} RPC (may be outside retention window).`,
    );
  }
  if (txRes.status !== rpc.Api.GetTransactionStatus.SUCCESS) {
    throw new Error(`Transaction ${cleanHash.slice(0, 12)}… did not succeed (status: ${txRes.status}).`);
  }
  const ledger = Number(txRes.ledger);
  if (!Number.isSafeInteger(ledger) || ledger <= 0) {
    throw new Error("RPC response did not include a valid ledger number for this transaction.");
  }

  const networkPassphrase = getNetworkPassphrase(network);
  const sacs = getCanonicalSacs(network);
  const allowedSacIds = [sacs.XLM, sacs.USDC];
  const sacToSymbol = new Map([
    [sacs.XLM, "XLM"],
    [sacs.USDC, "USDC"],
  ]);
  const filters = buildCap67DepositFilters({ vaultContractId: vaultId, allowedSacIds });
  const rawEvents = [];
  const seenCursors = new Set();
  let cursor = null;
  for (let page = 0; page < 5; page++) {
    const req = cursor
      ? { filters, limit: 100, cursor }
      : { filters, limit: 100, startLedger: ledger, endLedger: ledger + 1 };
    const res = await server.getEvents(req);
    const pageEvents = res?.events ?? [];
    if (pageEvents.length) rawEvents.push(...pageEvents);
    if (!hasMoreEventPages(res, seenCursors, ledger)) break;
    seenCursors.add(res.cursor);
    cursor = res.cursor;
  }

  const matchingEvents = rawEvents.filter((evt) => String(evt?.txHash || "").toLowerCase() === cleanHash);
  const parsed = await parseCap67DepositEvents(matchingEvents, {
    vaultContractId: vaultId,
    allowedSacIds,
  });

  const pending = [];
  const seenRefs = new Set();
  let alreadyAttributedCount = 0;
  for (const evt of parsed) {
    const refHashHex = bytesToHex(evt.refHash);
    if (seenRefs.has(refHashHex)) continue;
    seenRefs.add(refHashHex);
    const attributed = Boolean(
      await queryReadOnly(server, vaultId, "is_attributed", [scBytes(evt.refHash)], networkPassphrase),
    );
    if (attributed) {
      alreadyAttributedCount += 1;
      continue;
    }
    pending.push({
      symbol: sacToSymbol.get(evt.sacContractId) || "SAC",
      sacContractId: evt.sacContractId,
      muxId: evt.muxId,
      amount: evt.amount,
      txHash: evt.txHash,
      refHash: evt.refHash,
      refHashHex,
    });
  }
  return { pending, alreadyAttributedCount, ledger };
}

export async function walletReconcileDeposit(
  server,
  { wallet, suite, network, vaultId, pqOnlyMode, deposit, seqMap, onStage },
) {
  const signer = makeSuiteSigner(suite, "auto", pqOnlyMode);
  return {
    scheme: signer.scheme,
    ...(await executeVaultAuthWalletOp(server, {
      wallet,
      walletAddress: suite.walletAddress,
      network,
      vaultId,
      method: "attribute_unallocated",
      args: [
        scAddr(deposit.sacContractId),
        scU64(deposit.muxId),
        scI128(deposit.amount),
        scBytes(deposit.refHash),
      ],
      signPayload: signer.signPayload,
      seqMap,
      onStage,
    })),
  };
}

export async function walletTransferSub(
  server,
  { wallet, suite, network, vaultId, pqOnlyMode, fromMux, toMux, assetSymbol, amountStroops, seqMap, onStage },
) {
  const sacs = getCanonicalSacs(network);
  const sacId = assetSymbol === "USDC" ? sacs.USDC : sacs.XLM;
  const signer = makeSuiteSigner(suite, "auto", pqOnlyMode);
  return {
    scheme: signer.scheme,
    ...(await executeVaultAuthWalletOp(server, {
      wallet,
      walletAddress: suite.walletAddress,
      network,
      vaultId,
      method: "transfer_sub",
      args: [scU64(fromMux), scU64(toMux), scAddr(sacId), scI128(amountStroops)],
      signPayload: signer.signPayload,
      seqMap,
      onStage,
    })),
  };
}

export async function walletWithdraw(
  server,
  { wallet, suite, network, vaultId, pqOnlyMode, muxId, assetSymbol, toAddress, amountStroops, signerMode, seqMap, onStage },
) {
  if (!isValidWithdrawDestination(toAddress)) {
    throw new Error("Destination must be a valid Stellar G..., M..., C..., or W... address.");
  }
  const sacs = getCanonicalSacs(network);
  const sacId = assetSymbol === "USDC" ? sacs.USDC : sacs.XLM;
  const signer = makeSuiteSigner(suite, signerMode || "auto", pqOnlyMode);
  return {
    scheme: signer.scheme,
    ...(await executeVaultAuthWalletOp(server, {
      wallet,
      walletAddress: suite.walletAddress,
      network,
      vaultId,
      method: "withdraw_from_sub",
      args: [scU64(muxId), scAddr(sacId), scAddr(toAddress), scI128(amountStroops)],
      signPayload: signer.signPayload,
      seqMap,
      onStage,
    })),
  };
}

export async function walletActivatePqOnlyMode(
  server,
  { wallet, suite, network, vaultId, pqOnlyMode, seqMap, onStage },
) {
  const signer = makeSuiteSigner(suite, "auto", pqOnlyMode);
  return {
    scheme: signer.scheme,
    ...(await executeVaultAuthWalletOp(server, {
      wallet,
      walletAddress: suite.walletAddress,
      network,
      vaultId,
      method: "activate_pq_only_mode",
      args: [],
      signPayload: signer.signPayload,
      seqMap,
      onStage,
    })),
  };
}

export async function walletExecuteColdRecovery(
  server,
  { wallet, suite, network, vaultId, pqOnlyMode, seqMap, onStage },
) {
  if (!suite.cold87) {
    throw new Error(
      "This vault uses an external ColdRecoveryPkHash — run execute_cold_recovery with your offline cold recovery keystore.",
    );
  }
  const lockPqOnly = Boolean(pqOnlyMode);
  const newEdArg = lockPqOnly
    ? xdr.ScVal.scvVoid()
    : scBytes(suite.edSovPk32);
  const coldSign = (payload32) => {
    const pqSig = signMlDsa(
      PQ_SCHEME.MlDsa87,
      payload32,
      suite.cold87.secretKey,
      CTX_COLD_RECOVERY,
    );
    return encodeColdRecoveryWitnessSig(PQ_SCHEME.MlDsa87, suite.cold87.publicKey, pqSig);
  };
  const res = await executeVaultAuthWalletOp(server, {
    wallet,
    walletAddress: suite.walletAddress,
    network,
    vaultId,
    method: "execute_cold_recovery",
    args: [
      newEdArg,
      scU32(PQ_SCHEME.MlDsa65),
      scBytes(suite.pq65.publicKey),
      scBytes(suite.cold87Hash),
      scBool(lockPqOnly),
    ],
    signPayload: coldSign,
    seqMap,
    onStage,
  });
  const decodedRet = res.returnValue ? scValToNative(res.returnValue) : null;
  return {
    scheme: "ColdRecoveryWitness (ML-DSA-87)",
    newPq65HashHex:
      decodedRet instanceof Uint8Array
        ? bytesToHex(decodedRet)
        : bytesToHex(await sha256Bytes(suite.pq65.publicKey)),
    ...res,
  };
}
