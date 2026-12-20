import { escapeHtml } from "../lib/format.js";

/**
 * Side-by-side comparison of the generic Soroban host auth error and the
 * specific contract error decoded from DiagnosticEvent XDR by @mux204/sdk.
 */
export function renderSplitDiffBoxHtml({
  title,
  rawHostError,
  contractErrorCode,
  contractErrorName,
  diagnosticEventsCount,
  simulationPass = 2,
  isLive = false,
}) {
  const passLabel = simulationPass === 1 ? "Pass-1 Guard" : "Pass-2 Enforce";
  const statusBadge = isLive
    ? `<span class="badge badge-defense" data-mux204-verified-block="true">✓ Rejected as expected (${passLabel})</span>`
    : `<span class="badge badge-neutral">Not run yet</span>`;

  const rawText = isLive ? rawHostError : `[Expected on live run] ${rawHostError}`;
  const decodedCore =
    contractErrorCode !== null && contractErrorCode !== undefined
      ? `Error(Contract, #${contractErrorCode})${contractErrorName ? ` → mux204::Error::${contractErrorName}` : ""}`
      : "No contract error frame decoded";
  const decodedLine = isLive ? decodedCore : `[Expected on live run] ${decodedCore}`;

  const rawNote =
    simulationPass === 1
      ? "Contract entrypoint returned an explicit error during Pass-1 recording simulation."
      : "Custom __check_auth rejections collapse to generic InvalidAction unless events are decoded.";

  const decodedNote =
    simulationPass === 1
      ? "Mapped from Soroban simulation error via MUX204_ERROR_NAMES."
      : "Recovered from DiagnosticEvent XDR frames via extractContractErrorCode().";

  return `
    <div class="diff-lens-wrap" data-diff-state="${isLive ? "live" : "preview"}"${isLive ? ' data-mux204-verified-block="true"' : ""}>
      <div class="diff-lens-header">
        <strong class="diff-lens-title">${escapeHtml(title)}</strong>
        ${statusBadge}
      </div>
      <div class="diff-lens" data-diff-state="${isLive ? "live" : "preview"}">
        <div class="diff-chamber diff-chamber-raw">
          <span class="placard-label">Soroban Host Error</span>
          <pre class="diff-code">${escapeHtml(rawText)}</pre>
          <p class="diff-caption">${escapeHtml(rawNote)}</p>
        </div>
        <div class="diff-divider" aria-hidden="true">
          <span class="diff-lens-node">→</span>
        </div>
        <div class="diff-chamber diff-chamber-decoded">
          <span class="placard-label">Decoded Contract Error (@mux204/sdk)</span>
          <pre class="diff-code">${escapeHtml(decodedLine)}\nDiagnostic events inspected: ${escapeHtml(
            diagnosticEventsCount ?? 0,
          )}</pre>
          <p class="diff-caption">${escapeHtml(decodedNote)}</p>
        </div>
      </div>
    </div>
  `;
}
