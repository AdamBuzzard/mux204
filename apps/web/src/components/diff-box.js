import { escapeHtml } from "../lib/format.js";

export function renderSplitDiffBoxHtml({
  title,
  rawHostError,
  contractErrorCode,
  contractErrorName,
  diagnosticEventsCount,
  simulationPass = 2,
  isLive = false,
}) {
  const statusBadge = isLive
    ? `<span class="badge badge-crimson">✕ ${
        simulationPass === 1 ? "LIVE PASS-1 GUARD REJECTION" : "LIVE PASS-2 ENFORCE REJECTION"
      }</span>`
    : `<span class="badge badge-neutral">READY — CLICK AN ATTACK ABOVE</span>`;

  const decodedLine =
    contractErrorCode !== null && contractErrorCode !== undefined
      ? `Error(Contract, #${contractErrorCode})${contractErrorName ? ` -> mux204::Error::${contractErrorName}` : ""}`
      : "No contract error frame decoded";

  const rawNote =
    simulationPass === 1
      ? "Contract entrypoint logic ran during Pass-1 recording simulation and returned an explicit error."
      : "Custom <code>__check_auth</code> host rejections collapse to generic <code>InvalidAction</code> unless events are inspected.";

  const decodedNote =
    simulationPass === 1
      ? "Mapped from Soroban simulation error via <code>MUX204_ERROR_NAMES</code>."
      : "Decoded directly from XDR frames by <code>extractContractErrorCode()</code>.";

  return `
    <div class="w-ribbon-wrap" aria-live="polite">
      <div class="w-ribbon-top">
        <strong>${escapeHtml(title)}</strong>
        ${statusBadge}
      </div>
      <div class="diff-box">
        <div class="diff-pane diff-pane-raw">
          <div class="diff-title">Raw Soroban Host Error</div>
          <pre class="diff-pre">${escapeHtml(rawHostError)}</pre>
          <span class="muted-text">${rawNote}</span>
        </div>
        <div class="diff-pane diff-pane-decoded">
          <div class="diff-title">@mux204/sdk Diagnostic Error Unwrap</div>
          <pre class="diff-pre">${escapeHtml(decodedLine)}\nDiagnostic events inspected: ${escapeHtml(
            diagnosticEventsCount ?? 0,
          )}</pre>
          <span class="muted-text">${decodedNote}</span>
        </div>
      </div>
    </div>
  `;
}
