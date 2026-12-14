import { xdr } from "@stellar/stellar-sdk";

function decodeHeaderScpValue(input) {
  if (typeof input === "string") {
    try {
      const header = xdr.LedgerHeader.fromXdr(input, "base64");
      return header.scpValue;
    } catch {
      const hist = xdr.LedgerHeaderHistoryEntry.fromXdr(input, "base64");
      return hist.header.scpValue;
    }
  }
  if (input && typeof input === "object") {
    if ("headerXdr" in input) {
      return decodeHeaderScpValue(input.headerXdr);
    }
    if ("header" in input && input.header?.scpValue) {
      return input.header.scpValue;
    }
    if ("scpValue" in input && input.scpValue) {
      return input.scpValue;
    }
  }
  throw new TypeError("Expected LedgerHeader, LedgerHeaderHistoryEntry, or base64 XDR string");
}

/**
 * Extracts Protocol 30 CAP-0088 millisecond closeTime from a Stellar LedgerHeader
 * (handling both `stellarValueSignedMs` and `stellarValueEmptyTxSetMs`), falling back
 * to `closeTime * 1000n` when reading pre-CAP-0088 headers.
 */
export function extractCloseTimeMs(headerInput) {
  const scpValue = decodeHeaderScpValue(headerInput);
  const rawCloseTimeSec = BigInt(scpValue.closeTime);
  const ext = scpValue.ext;

  if (ext?.type === "stellarValueSignedMs" && ext.signedMsValue?.closeTimeMs !== undefined) {
    return {
      closeTimeMs: BigInt(ext.signedMsValue.closeTimeMs),
      hasMillisecondPrecision: true,
      rawCloseTimeSec,
    };
  }

  if (
    ext?.type === "stellarValueEmptyTxSetMs" &&
    ext.proposedMsValue?.closeTimeMs !== undefined
  ) {
    return {
      closeTimeMs: BigInt(ext.proposedMsValue.closeTimeMs),
      hasMillisecondPrecision: true,
      rawCloseTimeSec,
    };
  }

  return {
    closeTimeMs: rawCloseTimeSec * 1000n,
    hasMillisecondPrecision: false,
    rawCloseTimeSec,
  };
}
