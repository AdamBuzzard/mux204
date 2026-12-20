import { Account, BASE_FEE, TransactionBuilder, rpc, xdr } from "@stellar/stellar-sdk";
import { prepareAndSignPqTransaction } from "./sim.js";
import { bytesToHex } from "./utils.js";

function decodeOperationInput(op) {
  if (typeof op === "string") {
    return xdr.Operation.fromXdr(op, "base64");
  }
  return op;
}

/**
 * Minimal Draft SEP-43 `submitOperations` adapter (`stellar-protocol#1928` shape).
 *
 * Computes and returns `txHash` BEFORE broadcast so callers never double-spend
 * on ambiguous network timeouts (`status: "unknown"`), while routing Soroban ops
 * through `mux204`'s two-pass enforcing ML-DSA pipeline.
 */
export async function submitOperations(
  operations,
  {
    server,
    sourceAccount,
    vaultContractId,
    signPayload,
    extraSigners = [],
    feePayerKeypair,
    signFeePayerTx,
    networkPassphrase,
    baseFee = BASE_FEE,
    timeoutSeconds = 60,
    pollIntervalMs = 1500,
    pollTimeoutMs = 30000,
    expirationLeadLedgers = 100,
    onStage,
  },
) {
  if (!Array.isArray(operations) || operations.length === 0) {
    throw new TypeError("operations must be a non-empty array of Operations or base64 XDR strings");
  }
  if (feePayerKeypair && typeof signFeePayerTx === "function") {
    throw new TypeError("Provide either feePayerKeypair or signFeePayerTx, not both");
  }

  // Clone sourceAccount so retries/failures never advance caller's sequence counter out-of-band.
  const clonedSource = new Account(sourceAccount.accountId(), sourceAccount.sequenceNumber());
  const builder = new TransactionBuilder(clonedSource, {
    fee: String(baseFee),
    networkPassphrase,
  });
  for (const op of operations) {
    builder.addOperation(decodeOperationInput(op));
  }
  const rawTx = builder.setTimeout(timeoutSeconds).build();

  let prepared;
  let txToSubmit = rawTx;
  if (vaultContractId && typeof signPayload === "function") {
    prepared = await prepareAndSignPqTransaction({
      server,
      tx: rawTx,
      vaultContractId,
      signPayload,
      extraSigners,
      feePayerKeypair,
      networkPassphrase,
      expirationLeadLedgers,
      onStage,
    });
    txToSubmit = prepared.tx;
  } else if (feePayerKeypair) {
    txToSubmit.sign(feePayerKeypair);
  }

  // Compute deterministic txHash BEFORE network I/O so ambiguous failures never double-spend.
  const txHash = prepared?.txHash ?? bytesToHex(txToSubmit.hash());

  if (typeof signFeePayerTx === "function") {
    const unsignedXdr = prepared?.xdrBase64 ?? txToSubmit.toXDR("base64");
    const signedXdr = await signFeePayerTx(unsignedXdr, {
      networkPassphrase,
      sourceAddress: clonedSource.accountId(),
      txHash,
    });
    if (typeof signedXdr !== "string" || signedXdr.trim().length === 0) {
      throw new Error("signFeePayerTx did not return a signed base64 transaction XDR");
    }
    const signedTx = TransactionBuilder.fromXDR(signedXdr.trim(), networkPassphrase);
    if (bytesToHex(signedTx.hash()) !== txHash) {
      throw new Error("External wallet mutated transaction hash; broadcast aborted");
    }
    if (!Array.isArray(signedTx.signatures) || signedTx.signatures.length === 0) {
      throw new Error("External wallet returned an unsigned transaction envelope");
    }
    txToSubmit = signedTx;
  }

  let sendRes;
  try {
    sendRes = await server.sendTransaction(txToSubmit);
  } catch (error) {
    return {
      status: "unknown",
      txHash,
      prepared,
      error: error instanceof Error ? error.message : String(error),
    };
  }

  if (sendRes.status === "TRY_AGAIN_LATER") {
    return {
      status: "retryable",
      txHash,
      prepared,
      sendResult: sendRes,
    };
  }

  if (sendRes.status === "ERROR") {
    return {
      status: "failed",
      txHash,
      prepared,
      sendResult: sendRes,
    };
  }

  const deadline = Date.now() + pollTimeoutMs;
  while (Date.now() < deadline) {
    try {
      const txRes = await server.getTransaction(txHash);
      if (txRes.status === rpc.Api.GetTransactionStatus.SUCCESS) {
        return {
          status: "confirmed",
          txHash,
          ledger: txRes.ledger,
          result: txRes,
          prepared,
        };
      }
      if (txRes.status === rpc.Api.GetTransactionStatus.FAILED) {
        return {
          status: "failed",
          txHash,
          ledger: txRes.ledger,
          result: txRes,
          prepared,
        };
      }
    } catch {
      // Preserve txHash and retry polling until pollTimeoutMs elapses.
    }
    await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
  }

  return {
    status: "unknown",
    txHash,
    prepared,
  };
}
