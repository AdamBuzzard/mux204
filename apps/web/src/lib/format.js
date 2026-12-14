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
