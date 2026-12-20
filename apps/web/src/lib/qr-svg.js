import QRCode from "qrcode";

/**
 * Renders a deterministic, pure-SVG QR code with zero inline `style` attributes
 * so it complies cleanly with strict `style-src 'self'` CSP headers.
 */
export function renderQrSvg(text, { ariaLabel = "CAP-0084 W address QR code", quietZone = 2 } = {}) {
  const value = String(text ?? "").trim();
  if (!value) return "";
  const qr = QRCode.create(value, { errorCorrectionLevel: "M" });
  const size = qr.modules.size;
  const total = size + quietZone * 2;
  const parts = [];
  for (let row = 0; row < size; row++) {
    for (let col = 0; col < size; col++) {
      if (qr.modules.get(row, col)) {
        const x = col + quietZone;
        const y = row + quietZone;
        parts.push(`M${x},${y}h1v1h-1z`);
      }
    }
  }
  const safeLabel = String(ariaLabel)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
  return `<svg class="w-qr-svg" viewBox="0 0 ${total} ${total}" role="img" aria-label="${safeLabel}" shape-rendering="crispEdges"><rect class="w-qr-bg" x="0" y="0" width="${total}" height="${total}"/><path class="w-qr-fg" d="${parts.join("")}"/></svg>`;
}
