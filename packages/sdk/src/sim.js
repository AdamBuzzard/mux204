import {
  Address,
  Operation,
  TransactionBuilder,
  authorizeEntry,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";
import { bytesToHex } from "./mldsa.js";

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

function buildDiagnosticDetail(rawSim) {
  const diag = rawSim.events ?? [];
  return diag.length > 0 ? ` (${diag.length} diagnostic events)` : "";
}

/**
 * Decodes Soroban DiagnosticEvent entries to recover underlying `Error(Contract, #N)`
 * codes when `__check_auth` rejections surface as top-level `Error(Auth, InvalidAction)`.
 * @param {Array<string|xdr.DiagnosticEvent>} [rawEvents]
 * @returns {number|null}
 */
export function extractContractErrorCode(rawEvents = []) {
  for (const item of rawEvents) {
    try {
      const diag =
        typeof item === "string" ? xdr.DiagnosticEvent.fromXdr(item, "base64") : item;
      const topics = diag?.event?.body?.value?.topics ?? [];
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
 *   Pass 1: recording simulation discovers exact invocation auth trees + latestLedger.
 *   Sign:   signs each vault auth entry via `authorizeEntry(..., { signatureScVal })`
 *           with a positive `signatureExpirationLedger`.
 *   Pass 2: `simulateTransaction(..., undefined, "enforce")` executes the real WASM
 *           `__check_auth` and ML-DSA host verification before metering final resources.
 *   Build:  assembles the final transaction without overwriting signed `op.auth`.
 */
export async function prepareAndSignPqTransaction({
  server,
  tx,
  vaultContractId,
  signPayload,
  extraSigners = [],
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

  const invokeOp = tx.operations[invokeIdx];
  const signedTx = TransactionBuilder.cloneFrom(tx, {
    fee: tx.fee,
    sorobanData: sim1.transactionData.build(),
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

  // Pass 2 MUST run in "enforce" mode so Soroban Host actually executes `__check_auth`
  // and sizes CPU/RAM/bandwidth footprint for real ML-DSA verification.
  const rawSim2 = await server._simulateTransaction(signedTx, undefined, "enforce");
  if (typeof rawSim2.error === "string") {
    const code = extractContractErrorCode(rawSim2.events);
    const codeSuffix = code !== null ? ` [Error(Contract, #${code})]` : "";
    const err = new Error(
      `Pass 2 enforcing simulation rejected signature/auth: ${rawSim2.error}${codeSuffix}${buildDiagnosticDetail(rawSim2)}`,
    );
    if (code !== null) {
      err.contractErrorCode = code;
    }
    throw err;
  }

  const finalTx = rpc.assembleTransaction(signedTx, rawSim2).build();

  // Defensive parity check: `assembleTransaction` must preserve every signed `op.auth` entry.
  const finalAuth = finalTx.operations[0]?.auth ?? [];
  if (finalAuth.length !== signedAuth.length) {
    throw new Error(
      `Final transaction auth count mismatch: expected ${signedAuth.length}, got ${finalAuth.length}`,
    );
  }
  for (const entry of finalAuth) {
    if (getCredentialAddress(entry) === vaultContractId) {
      const sig = entry.credentials.value.signature;
      if (!sig || sig.type === "scvVoid") {
        throw new Error("assembleTransaction dropped vault signatureScVal");
      }
    }
  }

  const sorobanData = xdr.SorobanTransactionData.fromXdr(rawSim2.transactionData, "base64");
  const resources = sorobanData.resources;
  const rawXdrBytes = finalTx.toEnvelope().toXdr();

  return {
    tx: finalTx,
    txHash: bytesToHex(finalTx.hash()),
    xdrBase64: finalTx.toXDR("base64"),
    cpuInstructions: Number(resources.instructions),
    diskReadBytes: Number(resources.diskReadBytes),
    writeBytes: Number(resources.writeBytes),
    minResourceFee: Number(rawSim2.minResourceFee),
    totalFeeStroops: Number(finalTx.fee),
    txBytes: rawXdrBytes.length,
    validUntilLedger,
    sim1,
    rawSim2,
  };
}
