import {
  Address,
  Operation,
  Transaction,
  TransactionBuilder,
  authorizeEntry,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import { bytesToHex } from "./utils.js";

const MAX_UINT32_FEE = 0xffff_ffffn;

/**
 * Deterministic `Mux204` contract error code table (`crates/mux204/src/types.rs`).
 */
export const MUX204_ERROR_NAMES = Object.freeze({
  1: "AlreadyInitialized",
  2: "NotInitialized",
  3: "UnauthorizedContext",
  4: "DirectExternalCallForbidden",
  5: "MultiContextForbiddenForOperator",
  6: "InvalidSigner",
  7: "InvalidSignature",
  8: "PqOnlyModeActive",
  9: "HybridRequired",
  10: "SovereignRequired",
  11: "OperatorExpired",
  12: "OperatorTokenNotAllowed",
  13: "PerTxCapExceeded",
  14: "DailyCapExceeded",
  15: "InvalidAmount",
  16: "InvalidDeposit",
  17: "InvalidMuxTarget",
  18: "MissingMuxId",
  19: "UnsupportedToken",
  20: "FeeOnTransferNotSupported",
  21: "InsufficientSubBalance",
  22: "InsolventPool",
  23: "SelfTransferNotAllowed",
  24: "AlreadyAttributed",
  25: "ColdRotationNotPending",
  26: "ColdRotationTimelocked",
  27: "CannotRemoveLastSovereign",
  28: "InvalidKeyLength",
  29: "InvalidSigLength",
  30: "InvalidContextLength",
  31: "InvalidColdHash",
  32: "Overflow",
  33: "InvalidClawbackReconcile",
  34: "ReconcilerBlockedInPqMode",
  35: "SameSubAccount",
  36: "UpgradeNotPending",
  37: "UpgradeTimelocked",
  38: "UpgradesFrozen",
  39: "ZeroKeyOrHashNotAllowed",
  40: "InvalidCapRange",
});

/**
 * Thrown when Soroban RPC reports archived ledger footprint entries requiring
 * `restoreFootprint` before transaction execution can succeed.
 */
export class RestoreRequiredError extends Error {
  constructor(message, restorePreamble) {
    super(message);
    this.name = "RestoreRequiredError";
    this.restorePreamble = restorePreamble;
  }
}

function getCredentialAddress(entry) {
  const creds = entry?.credentials;
  if (!creds || creds.type === "sorobanCredentialsSourceAccount") {
    return null;
  }
  if (creds.type === "sorobanCredentialsAddress" || creds.type === "sorobanCredentialsAddressV2") {
    return Address.fromScAddress(creds.value.address).toString();
  }
  if (creds.type === "sorobanCredentialsAddressWithDelegates") {
    return Address.fromScAddress(creds.value.addressCredentials.address).toString();
  }
  return null;
}

function getCredentialSignature(entry) {
  const creds = entry?.credentials;
  if (!creds) return null;
  if (creds.type === "sorobanCredentialsAddressWithDelegates") {
    return creds.value.addressCredentials.signature;
  }
  return creds.value?.signature ?? null;
}

function extractInvokeTargetContractId(invokeOp) {
  try {
    const fn = invokeOp?.func;
    if (!fn) return null;
    if (fn.type === "hostFunctionTypeInvokeContract") {
      const scAddr = fn.invokeContract?.contractAddress ?? fn.value?.contractAddress;
      return scAddr ? Address.fromScAddress(scAddr).toString() : null;
    }
    if (typeof fn.switch === "function" && fn.switch().name === "hostFunctionTypeInvokeContract") {
      const args = typeof fn.invokeContract === "function" ? fn.invokeContract() : fn.invokeContract;
      const scAddr =
        typeof args?.contractAddress === "function" ? args.contractAddress() : args?.contractAddress;
      return scAddr ? Address.fromScAddress(scAddr).toString() : null;
    }
  } catch {
    return null;
  }
  return null;
}

function buildDiagnosticDetail(sim) {
  const diag = sim?.events ?? [];
  return diag.length > 0 ? ` (${diag.length} diagnostic events)` : "";
}

function buildSimulationError(passLabel, sim, { isVaultTarget = true } = {}) {
  let code = extractContractErrorCode(sim?.events ?? []);
  if (code === null && typeof sim?.error === "string") {
    const match = /Error\(Contract,\s*#(\d+)\)/.exec(sim.error);
    if (match) {
      code = Number(match[1]);
    }
  }
  const codeName = code !== null && isVaultTarget ? (MUX204_ERROR_NAMES[code] ?? null) : null;
  const codeSuffix =
    code !== null ? ` [Error(Contract, #${code}${codeName ? ` ${codeName}` : ""})]` : "";
  const err = new Error(
    `${passLabel} rejected: ${sim?.error ?? "unknown error"}${codeSuffix}${buildDiagnosticDetail(sim)}`,
  );
  err.simulationPass = passLabel.startsWith("Pass 1") ? 1 : 2;
  err.rawHostError = sim?.error ?? "";
  err.diagnosticEventsCount = (sim?.events ?? []).length;
  if (code !== null) {
    err.contractErrorCode = code;
    err.contractErrorName = codeName;
  }
  return err;
}

function isRetryableTransportError(err) {
  if (err?.name === "AbortError" || err?.name === "TimeoutError") {
    return true;
  }
  const status = err?.status ?? err?.response?.status;
  if (status === 429 || (typeof status === "number" && status >= 500)) {
    return true;
  }
  const msg = String(err?.message ?? err ?? "");
  return /abort|timeout|load failed|fetch|network|ECONNRESET|ETIMEDOUT|ENOTFOUND|429|50[0234]/i.test(
    msg,
  );
}

/**
 * Wraps one or more Soroban RPC URLs behind a Proxy implementing `rpc.Server` methods
 * with default HTTP timeout + backoff retry/failover on transient 429, 5xx, or network errors.
 * @param {string[]} urls
 * @param {object} [opts]
 */
export function createFailoverRpcServer(urls, opts = {}) {
  if (!Array.isArray(urls) || urls.length === 0) {
    throw new TypeError("urls must contain at least one Soroban RPC URL");
  }
  const resolvedOpts = { timeout: 20_000, ...opts };
  const servers = urls.map((u) => new rpc.Server(u, resolvedOpts));
  const maxAttempts = Math.max(servers.length, 3);
  let activeIdx = 0;

  return new Proxy(servers[0], {
    get(_target, prop) {
      const sample = servers[activeIdx][prop];
      if (typeof sample !== "function") {
        return sample;
      }
      if (prop === "toString" || prop === "valueOf" || typeof prop === "symbol") {
        return sample.bind(servers[activeIdx]);
      }
      return async (...args) => {
        let lastErr;
        for (let attempt = 0; attempt < maxAttempts; attempt++) {
          const idx = (activeIdx + attempt) % servers.length;
          const srv = servers[idx];
          try {
            const res = await srv[prop](...args);
            activeIdx = idx;
            return res;
          } catch (err) {
            lastErr = err;
            if (!isRetryableTransportError(err) || attempt === maxAttempts - 1) {
              throw err;
            }
            const delayMs = 300 * 2 ** Math.min(attempt, 2);
            await new Promise((resolve) => setTimeout(resolve, delayMs));
          }
        }
        throw lastErr;
      };
    },
  });
}

/**
 * Decodes Soroban DiagnosticEvent entries to recover underlying `Error(Contract, #N)`
 * codes when `__check_auth` rejections surface as top-level `Error(Auth, InvalidAction)`.
 * @param {Array<string|import("@stellar/stellar-sdk").xdr.DiagnosticEvent>} [rawEvents]
 * @returns {number|null}
 */
export function extractContractErrorCode(rawEvents = []) {
  for (const item of rawEvents) {
    try {
      const decoded =
        typeof item === "string" ? xdr.DiagnosticEvent.fromXdr(item, "base64") : item;
      const topics = decoded?.event?.body?.value?.topics ?? [];
      if (topics.length < 2) continue;
      if (scValToNative(topics[0]) !== "error") continue;
      const err = scValToNative(topics[1]);
      if (err && err.type === "contract" && typeof err.code === "number") {
        return err.code;
      }
    } catch {
      // Ignore unrelated or malformed diagnostic entries while scanning for contract errors.
    }
  }
  return null;
}

/**
 * Assembles a Soroban transaction from simulation results, automatically wrapping
 * inside a CAP-0015 `FeeBumpTransaction` when `classicFee + resourceFee` exceeds
 * Stellar's `uint32` single-transaction fee ceiling (`4,294,967,295` stroops).
 */
export function assembleSorobanTxSafe(
  rawTx,
  sim,
  { networkPassphrase, feePayerKeypair, signers = [] } = {},
) {
  const netPass = networkPassphrase ?? rawTx.networkPassphrase;
  const dedupSigners = [];
  const seenKeys = new Set();
  for (const kp of [...(feePayerKeypair ? [feePayerKeypair] : []), ...signers]) {
    if (!kp) continue;
    const pk = kp.publicKey();
    if (!seenKeys.has(pk)) {
      seenKeys.add(pk);
      dedupSigners.push(kp);
    }
  }

  let classicFee = 0n;
  try {
    classicFee = BigInt(rawTx.fee);
  } catch {
    classicFee = 0n;
  }
  const rawEnv = rawTx.toEnvelope();
  if (rawEnv.type === "envelopeTypeTx" && rawEnv.value.tx.ext.type === "sorobanData") {
    const priorResourceFee = BigInt(rawEnv.value.tx.ext.value.resourceFee?.toString() ?? 0);
    if (classicFee >= priorResourceFee) {
      classicFee -= priorResourceFee;
    }
  }

  const builtSorobanData = sim.transactionData.build();
  const resourceFee = BigInt(
    sim.minResourceFee ?? builtSorobanData?.resourceFee?.toString() ?? 0,
  );

  if (classicFee + resourceFee <= MAX_UINT32_FEE) {
    const tx = rpc.assembleTransaction(rawTx, sim).build();
    for (const kp of dedupSigners) {
      tx.sign(kp);
    }
    return { tx, innerTx: tx, isFeeBump: false };
  }

  const feePayer = feePayerKeypair ?? signers[0];
  if (!feePayer) {
    throw new Error(
      `Soroban resourceFee (${resourceFee} stroops) exceeds Stellar's uint32 single-tx fee ceiling (4,294,967,295 stroops / 429.5 XLM) due to elevated network state rent; automatic int64 FeeBumpTransaction wrapping requires a local fee-payer Keypair.`,
    );
  }

  const innerBuilder = TransactionBuilder.cloneFrom(rawTx, {
    fee: "0",
    networkPassphrase: netPass,
  });
  const invokeOp = rawTx.operations[0];
  if (invokeOp?.type === "invokeHostFunction") {
    const existingAuth = invokeOp.auth ?? [];
    const authToUse = existingAuth.length > 0 ? existingAuth : (sim.result?.auth ?? []);
    innerBuilder.clearOperations();
    innerBuilder.addOperation(
      Operation.invokeHostFunction({
        source: invokeOp.source,
        func: invokeOp.func,
        auth: authToUse,
      }),
    );
  }
  const innerBase = innerBuilder.build();
  const innerEnv = innerBase.toEnvelope();
  innerEnv.value.tx.ext = xdr.TransactionExt.sorobanData(builtSorobanData);
  const innerTx = new Transaction(innerEnv, netPass);
  for (const kp of dedupSigners) {
    innerTx.sign(kp);
  }

  const inclusionFeePerOp = classicFee > 0n ? classicFee : 100n;
  const fb = TransactionBuilder.buildFeeBumpTransaction(
    feePayer.publicKey(),
    inclusionFeePerOp.toString(),
    innerTx,
    netPass,
  );
  fb.sign(feePayer);
  return { tx: fb, innerTx, isFeeBump: true };
}

/**
 * Executes Protocol 30 two-pass enforcing simulation for custom `__check_auth` smart accounts:
 *   Pass 1: public `simulateTransaction` (recording) discovers auth tree + `latestLedger`.
 *   Sign:   signs matching `vaultContractId` auth entries with positive expiration ledger.
 *   Pass 2: public `simulateTransaction(signedTx, undefined, "enforce")` executes real WASM
 *           `__check_auth` and ML-DSA host verification before metering final resources.
 *   Build:  assembles the final transaction without losing inclusion fees or signed `op.auth`.
 */
export async function prepareAndSignPqTransaction({
  server,
  tx,
  vaultContractId,
  signPayload,
  extraSigners = [],
  feePayerKeypair,
  networkPassphrase,
  expirationLeadLedgers = 100,
  onStage,
}) {
  if (!server || !tx || !vaultContractId || typeof signPayload !== "function") {
    throw new TypeError("server, tx, vaultContractId, and signPayload are required");
  }

  const invokeIdx = tx.operations.findIndex((op) => op.type === "invokeHostFunction");
  if (invokeIdx === -1 || tx.operations.length !== 1) {
    throw new TypeError("Transaction must contain exactly one invokeHostFunction operation");
  }

  const invokeTargetId = extractInvokeTargetContractId(tx.operations[invokeIdx]);
  const isVaultTarget = !invokeTargetId || invokeTargetId === vaultContractId;

  onStage?.("pass1_start");
  const sim1 = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim1)) {
    throw buildSimulationError("Pass 1 recording simulation", sim1, { isVaultTarget });
  }
  if (rpc.Api.isSimulationRestore(sim1)) {
    throw new RestoreRequiredError(
      "Contract or signer entries expired; restoreFootprint required before Pass 1",
      sim1.restorePreamble,
    );
  }

  if (!Number.isInteger(expirationLeadLedgers) || expirationLeadLedgers <= 0) {
    throw new RangeError("expirationLeadLedgers must be a positive integer");
  }
  const validUntilLedger = Number(sim1.latestLedger) + Number(expirationLeadLedgers);
  if (!Number.isFinite(validUntilLedger) || validUntilLedger <= 0 || validUntilLedger > 0xffff_ffff) {
    throw new Error(`Invalid signatureExpirationLedger computed: ${validUntilLedger}`);
  }

  const signerMap = new Map(extraSigners.map((s) => [s.address, s.signer]));
  const recordedAuth = sim1.result?.auth ?? [];
  onStage?.("pass1_done", { latestLedger: Number(sim1.latestLedger), authCount: recordedAuth.length });

  onStage?.("sign_start");
  const signStartMs = globalThis.performance?.now?.() ?? Date.now();
  const signedAuth = [];
  let matchedVaultEntries = 0;
  for (const entry of recordedAuth) {
    const credAddr = getCredentialAddress(entry);
    if (credAddr === null) {
      signedAuth.push(entry);
      continue;
    }
    if (credAddr === vaultContractId) {
      matchedVaultEntries += 1;
      signedAuth.push(
        await authorizeEntry(
          entry,
          async (preimage, payload32) => {
            const res = await signPayload(payload32, { entry, preimage });
            if (res && typeof res === "object" && "signatureScVal" in res) {
              return res;
            }
            return { signatureScVal: res };
          },
          validUntilLedger,
          networkPassphrase,
        ),
      );
      continue;
    }
    const extraSigner = signerMap.get(credAddr);
    if (extraSigner) {
      signedAuth.push(
        await authorizeEntry(entry, extraSigner, validUntilLedger, networkPassphrase),
      );
      continue;
    }
    signedAuth.push(entry);
  }
  if (matchedVaultEntries === 0) {
    throw new Error(`No Soroban authorization entries matched vaultContractId ${vaultContractId}`);
  }
  const signMs = Number(((globalThis.performance?.now?.() ?? Date.now()) - signStartMs).toFixed(2));
  onStage?.("sign_done", { signMs });

  // CRITICAL: Omit `sorobanData` when building `signedTx` so `assembleTransaction(signedTx, sim2)`
  // never subtracts prior `resourceFee` from caller inclusion fee.
  const invokeOp = tx.operations[invokeIdx];
  const signedTx = TransactionBuilder.cloneFrom(tx, {
    networkPassphrase,
  })
    .clearOperations()
    .addOperation(
      Operation.invokeHostFunction({
        source: invokeOp.source,
        func: invokeOp.func,
        auth: signedAuth,
      }),
    )
    .build();

  // Pass 2 uses public `simulateTransaction(..., undefined, "enforce")` so Soroban Host
  // runs the full WASM `__check_auth` & ML-DSA verify path and returns accurate resources.
  onStage?.("pass2_start");
  const sim2 = await server.simulateTransaction(signedTx, undefined, "enforce");
  if (rpc.Api.isSimulationError(sim2)) {
    throw buildSimulationError("Pass 2 enforcing simulation", sim2);
  }
  if (rpc.Api.isSimulationRestore(sim2)) {
    throw new RestoreRequiredError(
      "Entries archived during Pass 2 enforcing simulation; restoreFootprint required",
      sim2.restorePreamble,
    );
  }

  const assembled = assembleSorobanTxSafe(signedTx, sim2, {
    networkPassphrase,
    feePayerKeypair,
  });
  const finalTx = assembled.tx;

  // Verify signed `op.auth` preservation across `assembleSorobanTxSafe`.
  const finalAuth = assembled.innerTx.operations[0]?.auth ?? [];
  if (finalAuth.length !== signedAuth.length) {
    throw new Error(
      `Final transaction auth count mismatch: expected ${signedAuth.length}, got ${finalAuth.length}`,
    );
  }
  for (const entry of finalAuth) {
    if (getCredentialAddress(entry) === vaultContractId) {
      const sig = getCredentialSignature(entry);
      if (!sig || sig.type === "scvVoid") {
        throw new Error("assembleTransaction dropped vault signatureScVal");
      }
    }
  }

  const builtSorobanData = sim2.transactionData.build();
  const resources = builtSorobanData.resources;
  const rawXdrBytes = finalTx.toEnvelope().toXdr();
  const cpuInstructions = Number(resources.instructions);
  const minResourceFee = Number(sim2.minResourceFee);
  onStage?.("pass2_done", {
    cpuInstructions,
    txBytes: rawXdrBytes.length,
    minResourceFee,
  });

  return {
    tx: finalTx,
    txHash: bytesToHex(finalTx.hash()),
    xdrBase64: finalTx.toXDR("base64"),
    cpuInstructions,
    diskReadBytes: Number(resources.diskReadBytes),
    writeBytes: Number(resources.writeBytes),
    minResourceFee,
    totalFeeStroops: Number(finalTx.fee),
    txBytes: rawXdrBytes.length,
    validUntilLedger,
    signMs,
    sim1,
    sim2,
  };
}
