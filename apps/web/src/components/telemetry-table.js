import {
  PINNED_DEPLOY_TX,
  PINNED_VAULT_ID,
  PINNED_WASM_BYTES,
  PINNED_WASM_SHA256,
  VERIFIED_SPIKE_ROWS,
  explorerContractUrl,
  explorerTxUrl,
} from "../lib/constants.js";
import { escapeHtml, formatStroops, shortStr } from "../lib/format.js";

export function renderProofMatrixTableHtml(rows, { caption, network = "testnet" } = {}) {
  const networkLabel = network === "mainnet" ? "Mainnet" : "Testnet";
  const rowsHtml = rows
    .map((row) => {
      const badgeClass =
        row.outcomeTone === "crimson"
          ? "badge-defense"
          : row.outcomeTone === "amber"
            ? "badge-amber"
            : "badge-emerald";
      const symbol = row.outcomeTone === "crimson" ? "✓" : row.outcomeTone === "amber" ? "◆" : "✓";
      const proofLink = row.txHash
        ? `<a href="${explorerTxUrl(row.txHash, network)}" target="_blank" rel="noopener noreferrer" class="num">${escapeHtml(
            shortStr(row.txHash, 8, 8),
          )}</a>${row.note ? `<div class="muted-text">${escapeHtml(row.note)}</div>` : ""}`
        : `<span class="num">${escapeHtml(row.errorText ?? "")}</span>${
            row.note ? `<div class="muted-text">${escapeHtml(row.note)}</div>` : ""
          }`;

      return `
        <tr class="${row.highlight ? "highlight-row" : ""}">
          <th scope="row" class="num">#${escapeHtml(row.proof)} — ${escapeHtml(row.action)}</th>
          <td><span class="badge ${badgeClass}">${symbol} ${escapeHtml(row.outcome)}</span></td>
          <td class="num">${escapeHtml(row.cpu)}</td>
          <td class="num">${escapeHtml(row.bytes)}</td>
          <td class="num">${escapeHtml(row.fee)}</td>
          <td>${proofLink}</td>
        </tr>
      `;
    })
    .join("");

  return `
    <div tabindex="0" role="region" aria-labelledby="telemetry-caption" class="table-wrapper">
      <table class="telemetry-table">
        <caption id="telemetry-caption">${escapeHtml(caption)}</caption>
        <thead>
          <tr>
            <th scope="col">Proof &amp; Cryptographic Path</th>
            <th scope="col">Outcome</th>
            <th scope="col">Full-Tx CPU</th>
            <th scope="col">Envelope Bytes</th>
            <th scope="col">Fee Charged</th>
            <th scope="col">${networkLabel} Tx / Error Proof</th>
          </tr>
        </thead>
        <tbody>
          ${rowsHtml}
        </tbody>
      </table>
    </div>
  `;
}

export function renderPinnedProofHtml(snapshot, { embedded = false } = {}) {
  const pqBadge =
    snapshot?.pqOnlyMode === true
      ? `<span class="badge badge-crimson">LOCKED (PQ-Only)</span>`
      : snapshot?.pqOnlyMode === false
        ? `<span class="badge badge-amber">HYBRID MODE</span>`
        : `<span class="badge badge-neutral">Loading RPC…</span>`;

  const subXlm =
    snapshot && snapshot.subXlm1042 !== undefined
      ? `${formatStroops(snapshot.subXlm1042)} XLM`
      : "syncing…";
  const subTusd =
    snapshot && snapshot.subTusd1042 !== undefined
      ? `${formatStroops(snapshot.subTusd1042)} TUSD`
      : "syncing…";
  const epochLabel =
    snapshot && snapshot.signerEpoch !== undefined
      ? `Epoch ${snapshot.signerEpoch} • pq_only_mode = ${String(snapshot.pqOnlyMode)}`
      : "syncing…";
  const solvencyOk = snapshot && snapshot.xlmDelta === 0n && snapshot.tusdDelta === 0n;
  const solvencyLabel = snapshot
    ? solvencyOk
      ? "✓ 1:1 EXACT"
      : `Delta XLM ${formatStroops(snapshot.xlmDelta)}`
    : "syncing…";
  const solvencyMeta = snapshot
    ? solvencyOk
      ? "delta = 0 • sac - alloc"
      : `TUSD delta: ${formatStroops(snapshot.tusdDelta)}`
    : "sac.balance(self) - total_allocated";

  const wasmTtlDays =
    snapshot?.ttlLedgers != null ? Math.floor((snapshot.ttlLedgers * 5) / 86_400) : null;
  const wasmMetaSuffix =
    snapshot?.matchesPinnedWasm === true
      ? ` • ✓ On-Chain Verified${wasmTtlDays != null ? ` (~${wasmTtlDays}d TTL)` : ""}`
      : snapshot?.matchesPinnedWasm === false
        ? " • ✕ Hash Mismatch"
        : "";

  const headingHtml = embedded
    ? `<p class="muted-text">
        Queried directly on Stellar Testnet with zero wallet extension &amp; zero Friendbot calls.
        Vault:
        <a href="${explorerContractUrl(PINNED_VAULT_ID, "testnet")}" target="_blank" rel="noopener noreferrer" class="num">${escapeHtml(
          PINNED_VAULT_ID,
        )}</a>
        • Deploy TX:
        <a href="${explorerTxUrl(PINNED_DEPLOY_TX, "testnet")}" target="_blank" rel="noopener noreferrer" class="num">${escapeHtml(
          shortStr(PINNED_DEPLOY_TX, 8, 8),
        )}</a>
      </p>`
    : `<div>
        <h2 id="pinned-heading">Instant &lt;1s Read-Only Proof &amp; Live Protocol 30 Metering</h2>
        <p class="muted-text">
          Queried directly on Stellar Testnet with zero wallet extension &amp; zero Friendbot calls.
          Vault:
          <a href="${explorerContractUrl(PINNED_VAULT_ID, "testnet")}" target="_blank" rel="noopener noreferrer" class="num">${escapeHtml(
            PINNED_VAULT_ID,
          )}</a>
          • Deploy TX:
          <a href="${explorerTxUrl(PINNED_DEPLOY_TX, "testnet")}" target="_blank" rel="noopener noreferrer" class="num">${escapeHtml(
            shortStr(PINNED_DEPLOY_TX, 8, 8),
          )}</a>
        </p>
      </div>`;

  const tableHtml = renderProofMatrixTableHtml(VERIFIED_SPIKE_ROWS, {
    caption: "Hardened Testnet Proof Matrix (CBCEB6UU…QEXTS • Max Cap: 400,000,000 CPU / 132,096 B)",
    network: "testnet",
  });

  return `
    <div class="panel-head-row">
      ${headingHtml}
      <div class="btn-cluster">
        <button id="btn-refresh-pinned" type="button" class="btn btn-secondary btn-compact">
          Refresh On-Chain State
        </button>
      </div>
    </div>

    <div class="kpi-grid">
      <div class="kpi-card">
        <span class="kpi-label">Pinned Vault Posture</span>
        <div class="kpi-value">${pqBadge}</div>
        <span class="mono-meta">${escapeHtml(epochLabel)}</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Sub-Account #1042 Live Balance</span>
        <div class="kpi-value">${escapeHtml(subXlm)}</div>
        <span class="mono-meta">${escapeHtml(subTusd)}</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">On-Chain Solvency Invariant</span>
        <div class="kpi-value">${escapeHtml(solvencyLabel)}</div>
        <span class="mono-meta">${escapeHtml(solvencyMeta)}</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">PQ Operator Delta vs Ed25519</span>
        <div class="kpi-value">+0.0005434 XLM</div>
        <span class="mono-meta">+991,938 CPU (+0.25% of 400M cap)</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Hardened WASM Artifact</span>
        <div class="kpi-value">${PINNED_WASM_BYTES.toLocaleString("en-US")} bytes</div>
        <span class="mono-meta" title="SHA-256 ${PINNED_WASM_SHA256}">sha256: ${shortStr(
          PINNED_WASM_SHA256,
          10,
          8,
        )}${escapeHtml(wasmMetaSuffix)}</span>
      </div>
    </div>

    <div class="callout">
      <strong>Isolated Host Verify vs. Full End-to-End Transaction Cost:</strong>
      Isolated Protocol 30 <code>ml_dsa_65_verify</code> executes in <strong>~2.54M CPU</strong>
      (~2.72M with host <code>Val</code> deserialization, vs. <strong>3.00M CPU</strong> for
      <code>secp256r1</code> passkeys). The live table below reports <strong>full end-to-end
      Pass-2 enforcing transaction CPU</strong> (including WASM instantiation, <code>__check_auth</code>,
      persistent storage I/O, and SAC <code>transfer</code>), post-sign bytes, and actual stroops
      charged on Testnet.
    </div>

    ${tableHtml}
  `;
}
