export function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function formatStroops(stroops) {
  const val = typeof stroops === "bigint" ? stroops : BigInt(stroops ?? 0);
  const neg = val < 0n;
  const abs = neg ? -val : val;
  const whole = abs / 10_000_000n;
  const frac = (abs % 10_000_000n).toString().padStart(7, "0");
  return `${neg ? "-" : ""}${whole.toLocaleString("en-US")}.${frac}`;
}

export function formatStroopsPlain(stroops) {
  const val = typeof stroops === "bigint" ? stroops : BigInt(stroops ?? 0);
  const neg = val < 0n;
  const abs = neg ? -val : val;
  const whole = abs / 10_000_000n;
  const frac = (abs % 10_000_000n).toString().padStart(7, "0");
  return `${neg ? "-" : ""}${whole.toString()}.${frac}`;
}

function safeStringifyError(value) {
  try {
    const json = JSON.stringify(value, (_k, v) => (typeof v === "bigint" ? v.toString() : v));
    return json && json !== "{}" ? json : "";
  } catch {
    return "";
  }
}

export function extractReadableErrorMessage(err) {
  if (err == null) return "Unexpected empty error";
  if (typeof err === "string") {
    const trimmed = err.trim();
    if (!trimmed || trimmed === "[object Object]") return "Unexpected non-Error rejection";
    return trimmed;
  }
  if (err instanceof Error) {
    const msg = typeof err.message === "string" ? err.message.trim() : "";
    if (msg && msg !== "[object Object]") return msg;
    if (err.cause != null) return extractReadableErrorMessage(err.cause);
    const serialized = safeStringifyError({
      name: err.name,
      code: err.code,
      detail: err.detail,
      reason: err.reason,
      extMessage: err.extMessage,
    });
    return serialized || err.name || "Unexpected error";
  }
  if (typeof err === "object") {
    const status = err.response?.status ?? err.status;
    const statusText = typeof err.response?.statusText === "string" ? err.response.statusText.trim() : "";
    const respData = err.response?.data;
    const rpcCode = err.code ?? err.error?.code;
    const nestedMsg =
      (typeof err.extMessage === "string" && err.extMessage.trim()) ||
      (typeof err.error?.message === "string" && err.error.message.trim()) ||
      (typeof err.error === "string" && err.error.trim()) ||
      (typeof err.message === "string" && err.message.trim()) ||
      (typeof err.detail === "string" && err.detail.trim()) ||
      (typeof err.reason === "string" && err.reason.trim()) ||
      (typeof respData === "string" && respData.trim()) ||
      (typeof respData?.message === "string" && respData.message.trim()) ||
      (typeof respData?.error === "string" && respData.error.trim()) ||
      (typeof respData?.error?.message === "string" && respData.error.message.trim()) ||
      (typeof err.title === "string" && err.title.trim()) ||
      "";
    if (nestedMsg && nestedMsg !== "[object Object]") {
      if (status != null && !nestedMsg.includes(String(status))) {
        return `HTTP ${status}${statusText ? ` ${statusText}` : ""}: ${nestedMsg}`;
      }
      if (rpcCode != null && !nestedMsg.includes(String(rpcCode))) {
        return `RPC ${rpcCode}: ${nestedMsg}`;
      }
      return nestedMsg;
    }
    if (err.cause != null) {
      return extractReadableErrorMessage(err.cause);
    }
    if (rpcCode === -4) return "User declined access";
    if (status != null) {
      return `HTTP ${status}${statusText ? ` ${statusText}` : ""}`;
    }
    if (rpcCode != null) {
      return `RPC error ${rpcCode}`;
    }
    const serialized = safeStringifyError(err);
    if (serialized) return serialized;
    return "Unexpected non-Error rejection (empty error object)";
  }
  const text = String(err);
  return text === "[object Object]" ? "Unexpected non-Error rejection" : text;
}

export function formatWalletError(err) {
  const readable = extractReadableErrorMessage(err);
  if (/exceeds the maximum uint32 value|uint32 single-tx fee ceiling/i.test(readable)) {
    return "Stellar Testnet Soroban state rent is temporarily above the 429.5 XLM uint32 single-tx fee cap (Mainnet deploys for ~0.54 XLM). Use Live Demo (auto Fee-Bump) or inspect Pinned Proofs.";
  }
  if (err?.contractErrorCode != null) {
    return `Error(Contract, #${err.contractErrorCode}): ${readable || "Contract rejected transaction."}`;
  }
  return readable;
}

export function formatInt(num) {
  return Number(num ?? 0).toLocaleString("en-US");
}

export function formatPct(part, total) {
  if (!total) return "0.00%";
  return `${((Number(part) / Number(total)) * 100).toFixed(2)}%`;
}

export function shortStr(str, head = 8, tail = 8) {
  if (!str || str.length <= head + tail + 3) return String(str ?? "");
  return `${str.slice(0, head)}…${str.slice(-tail)}`;
}
