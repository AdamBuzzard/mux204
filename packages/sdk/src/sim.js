import {
  Address,
  Operation,
  TransactionBuilder,
  authorizeEntry,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import { bytesToHex } from "./utils.js";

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

function buildDiagnosticDetail(sim) {
  const diag = sim?.events ?? [];
  return diag.length > 0 ? ` (${diag.length} diagnostic events)` : "";
}

function isRetryableTransportError(err) {
  const status = err?.status ?? err?.response?.status;
  if (status === 429 || (typeof status === "number" && status >= 500)) {
    return true;
  }
  const msg = String(err?.message ?? err ?? "");
  return /fetch|network|timeout|ECONNRESET|ETIMEDOUT|ENOTFOUND|429|50[234]/i.test(msg);
}

/**
 * Wraps multiple Soroban RPC URLs behind a Proxy implementing `rpc.Server` methods
 * with sequential failover on transient network, timeout, 429, or 5xx failures.
 * @param {string[]} urls
 * @param {object} [opts]
 */
export function createFailoverRpcServer(urls, opts = {}) {
  if (!Array.isArray(urls) || urls.length === 0) {
    throw new TypeError("urls must contain at least one Soroban RPC URL");
  }
  const servers = urls.map((u) => new rpc.Server(u, opts));
  let activeIdx = 0;

  return new Proxy(servers[0], {
    get(_target, prop) {
      const sample = servers[activeIdx][prop];
      if (typeof sample !== "function") {
        return sample;
      }
      return async (...args) => {
        let lastErr;
        for (let offset = 0; offset < servers.length; offset++) {
          const idx = (activeIdx + offset) % servers.length;
          const srv = servers[idx];
          try {
            const res = await srv[prop](...args);
            activeIdx = idx;
            return res;
          } catch (err) {
            lastErr = err;
            if (!isRetryableTransportError(err) || offset === servers.length - 1) {
              throw err;
            }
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
}) {
  if (!server || !tx || !vaultContractId || typeof signPayload !== "function") {
    throw new TypeError("server, tx, vaultContractId, and signPayload are required");
  }

  const invokeIdx = tx.operations.findIndex((op) => op.type === "invokeHostFunction");
  if (invokeIdx === -1 || tx.operations.length !== 1) {
    throw new TypeError("Transaction must contain exactly one invokeHostFunction operation");
  }

  const sim1 = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim1)) {
    throw new Error(`Pass 1 recording simulation failed: ${sim1.error}`);
  }
  if (rpc.Api.isSimulationRestore(sim1)) {
    throw new RestoreRequiredError(
      "Contract or signer entries expired; restoreFootprint required before Pass 1",
      sim1.restorePreamble,
    );
  }

  const validUntilLedger = Number(sim1.latestLedger) + Number(expirationLeadLedgers);
  if (!Number.isFinite(validUntilLedger) || validUntilLedger <= 0) {
    throw new Error(`Invalid signatureExpirationLedger computed: ${validUntilLedger}`);
  }

  const signerMap = new Map(extraSigners.map((s) => [s.address, s.signer]));
  const recordedAuth = sim1.result?.auth ?? [];

  const signedAuth = await Promise.all(
    recordedAuth.map(async (entry) => {
      const credAddr = getCredentialAddress(entry);
      if (credAddr === null) {
        return entry;
      }
      if (credAddr === vaultContractId) {
        return authorizeEntry(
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
        );
      }
      const extraSigner = signerMap.get(credAddr);
      if (extraSigner) {
        return authorizeEntry(entry, extraSigner, validUntilLedger, networkPassphrase);
      }
      return entry;
    }),
  );

  // CRITICAL: Omit `sorobanData` when building `signedTx` so `assembleTransaction(signedTx, sim2)`
  // never subtracts `sim1.resourceFee` from the caller's inclusion fee (`[CRIT-01]`).
  const invokeOp = tx.operations[invokeIdx];
  const signedTx = TransactionBuilder.cloneFrom(tx, {
    fee: tx.fee,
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
  const sim2 = await server.simulateTransaction(signedTx, undefined, "enforce");
  if (rpc.Api.isSimulationError(sim2)) {
    const code = extractContractErrorCode(sim2.events);
    const codeSuffix = code !== null ? ` [Error(Contract, #${code})]` : "";
    const err = new Error(
      `Pass 2 enforcing simulation rejected signature/auth: ${sim2.error}${codeSuffix}${buildDiagnosticDetail(sim2)}`,
    );
    if (code !== null) {
      err.contractErrorCode = code;
    }
    throw err;
  }
  if (rpc.Api.isSimulationRestore(sim2)) {
    throw new RestoreRequiredError(
      "Entries archived during Pass 2 enforcing simulation; restoreFootprint required",
      sim2.restorePreamble,
    );
  }

  const finalTx = rpc.assembleTransaction(signedTx, sim2).build();

  // Verify signed `op.auth` preservation across `assembleTransaction`.
  const finalAuth = finalTx.operations[0]?.auth ?? [];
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

  if (feePayerKeypair) {
    finalTx.sign(feePayerKeypair);
  }

  const builtSorobanData = sim2.transactionData.build();
  const resources = builtSorobanData.resources;
  const rawXdrBytes = finalTx.toEnvelope().toXdr();

  return {
    tx: finalTx,
    txHash: bytesToHex(finalTx.hash()),
    xdrBase64: finalTx.toXDR("base64"),
    cpuInstructions: Number(resources.instructions),
    diskReadBytes: Number(resources.diskReadBytes),
    writeBytes: Number(resources.writeBytes),
    minResourceFee: Number(sim2.minResourceFee),
    totalFeeStroops: Number(finalTx.fee),
    txBytes: rawXdrBytes.length,
    validUntilLedger,
    sim1,
    sim2,
  };
}
