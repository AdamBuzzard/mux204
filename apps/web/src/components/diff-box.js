import { escapeHtml } from "../lib/format.js";

/**
 * Museum Split-Diff Optical Lens: contrasts the collapsed generic Soroban host
 * error against @mux204/sdk's DiagnosticEvent XDR unwrap as a verified defense.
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
    ? `<span class="badge badge-defense" data-mux204-verified-block="true">✓ VERIFIED — ATTACK BLOCKED (${passLabel})</span>`
    : `<span class="badge badge-neutral">Awaiting adversarial test</span>`;

  const decodedLine =
    contractErrorCode !== null && contractErrorCode !== undefined
      ? `Error(Contract, #${contractErrorCode})${contractErrorName ? ` → mux204::Error::${contractErrorName}` : ""}`
      : "No contract error frame decoded";

  const rawNote =
    simulationPass === 1
      ? "Contract entrypoint logic returned an explicit error during Pass-1 recording simulation."
      : "Custom __check_auth rejections collapse to generic InvalidAction unless events are decoded.";

  const decodedNote =
    simulationPass === 1
      ? "Mapped from Soroban simulation error via MUX204_ERROR_NAMES."
      : "Recovered directly from DiagnosticEvent XDR frames via extractContractErrorCode().";

  return `
    <div class="diff-lens-wrap" aria-live="polite"${isLive ? ' data-mux204-verified-block="true"' : ""}>
      <div class="diff-lens-header">
        <strong class="diff-lens-title">${escapeHtml(title)}</strong>
        ${statusBadge}
      </div>
      <div class="diff-lens">
        <div class="diff-chamber diff-chamber-raw">
          <span class="placard-label">RAW SOROBAN HOST TRAP</span>
          <pre class="diff-code">${escapeHtml(rawHostError)}</pre>
          <p class="diff-caption">${escapeHtml(rawNote)}</p>
        </div>
        <div class="diff-divider" aria-hidden="true">
          <span class="diff-lens-node">→</span>
        </div>
        <div class="diff-chamber diff-chamber-decoded">
          <span class="placard-label">@mux204/sdk XDR UNWRAP</span>
          <pre class="diff-code">${escapeHtml(decodedLine)}\nDiagnostic events inspected: ${escapeHtml(
            diagnosticEventsCount ?? 0,
          )}</pre>
          <p class="diff-caption">${escapeHtml(decodedNote)}</p>
        </div>
      </div>
    </div>
  `;
}
