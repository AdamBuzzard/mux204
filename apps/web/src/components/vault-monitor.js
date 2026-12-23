import {
  MAINNET_USDC_SAC_ID,
  MAINNET_XLM_SAC_ID,
  PINNED_MAINNET_CANARY,
  PINNED_WASM_BYTES,
  PINNED_WASM_SHA256,
  explorerContractUrl,
  explorerTxUrl,
} from "../lib/constants.js";
import { escapeHtml, formatInt, formatStroops, shortStr } from "../lib/format.js";
import { renderPinnedProofHtml, renderProofMatrixTableHtml } from "./telemetry-table.js";

const MAX_U64 = 18_446_744_073_709_551_615n;

export function parseMuxIdList(raw) {
  const cleaned = String(raw ?? "").trim();
  if (!cleaned) {
    throw new Error("Enter at least one unsigned 64-bit mux_id (e.g. 1042, 2001).");
  }
  const tokens = cleaned
    .split(/[\s,]+/)
    .map((t) => t.trim())
    .filter(Boolean);
  const seen = new Set();
  const result = [];
  for (const token of tokens) {
    if (!/^\d+$/.test(token)) {
      throw new Error(`Invalid mux_id "${token}" — expected an unsigned integer.`);
    }
    const val = BigInt(token);
    if (val > MAX_U64) {
      throw new Error(`mux_id "${token}" exceeds unsigned 64-bit maximum (${MAX_U64}).`);
    }
    const key = val.toString();
    if (!seen.has(key)) {
      seen.add(key);
      result.push(val);
    }
    if (result.length > 16) {
      throw new Error("Inspect up to 16 mux_id buckets at a time.");
    }
  }
  return result;
}

function renderMainnetCanaryModeHtml(state) {
  const health = state.mainnetHealth;
  const canary = PINNED_MAINNET_CANARY;
  const snap = state.mainnetCanarySnapshot;

  if (canary.vaultId) {
    const pqBadge =
      snap?.pqOnlyMode === true
        ? `<span class="badge badge-steel">✓ PQ-Only</span>`
        : snap?.pqOnlyMode === false
          ? `<span class="badge badge-amber">Hybrid Mode</span>`
          : `<span class="badge badge-neutral">Syncing Mainnet…</span>`;
    const ttlDays =
      snap?.ttlLedgers != null ? Math.floor((snap.ttlLedgers * 5) / 86_400) : null;
    const wasmStatus =
      snap?.matchesPinnedWasm === true
        ? `✓ Pinned Match`
        : snap?.wasmHashHex
          ? `Custom WASM`
          : "syncing…";
    const wasmMeta =
      snap?.matchesPinnedWasm === true
        ? `${PINNED_WASM_BYTES.toLocaleString("en-US")} B${ttlDays != null ? ` • ~${ttlDays}d TTL` : ""}`
        : ttlDays != null
          ? `~${ttlDays}d TTL (${formatInt(snap.ttlLedgers)} ledgers)`
          : "checking TTL…";
    const validAssets = (snap?.assets ?? []).filter((a) => !a.error);
    const hasDeficit = validAssets.some((a) => a.delta < 0n);
    const allExactZeroDelta = validAssets.length > 0 && validAssets.every((a) => a.delta === 0n);
    const solvencyBadge = !snap
      ? `<span class="badge badge-neutral">Syncing…</span>`
      : hasDeficit
        ? `<span class="badge badge-crimson">✕ DEFICIT</span>`
        : allExactZeroDelta
          ? `<span class="badge badge-emerald">✓ 1:1 EXACT</span>`
          : `<span class="badge badge-amber">● UNALLOCATED</span>`;
    const tvlSummary =
      validAssets.length > 0
        ? validAssets.map((a) => `${formatStroops(a.sacBalance)} ${a.symbol}`).join(" / ")
        : "syncing SAC balances…";
    const tableHtml =
      canary.rows.length > 0
        ? renderProofMatrixTableHtml(canary.rows, {
            caption: `Mainnet Canary Proof Matrix (${shortStr(canary.vaultId, 8, 8)})`,
            network: "mainnet",
          })
        : "";

    return `
      <div class="panel-head-row">
        <p class="muted-text">
          Read-only Mainnet canary state via public RPC. Vault:
          <a href="${explorerContractUrl(canary.vaultId, "mainnet")}" target="_blank" rel="noopener noreferrer" class="num">${escapeHtml(
            canary.vaultId,
          )}</a>
          ${
            canary.deployTx
              ? ` • Deploy TX: <a href="${explorerTxUrl(canary.deployTx, "mainnet")}" target="_blank" rel="noopener noreferrer" class="num">${escapeHtml(
                  shortStr(canary.deployTx, 8, 8),
                )}</a>`
              : ""
          }
          ${
            canary.uploadTx
              ? ` • WASM Upload: <a href="${explorerTxUrl(canary.uploadTx, "mainnet")}" target="_blank" rel="noopener noreferrer" class="num">${escapeHtml(
                  shortStr(canary.uploadTx, 8, 8),
                )}</a>`
              : ""
          }
        </p>
        <div class="btn-cluster">
          <button id="btn-refresh-mainnet" type="button" class="btn btn-secondary btn-compact" ${
            state.mainnetRefreshInFlight ? "disabled" : ""
          }>
            ${state.mainnetRefreshInFlight ? "Refreshing…" : "Refresh Mainnet State"}
          </button>
          <button id="btn-jump-inspect-mainnet" type="button" class="btn btn-secondary btn-compact">
            Open Live Mainnet Vault Inspector →
          </button>
        </div>
      </div>

      <div class="kpi-grid">
        <div class="kpi-card">
          <span class="kpi-label">Canary Auth Mode</span>
          <div class="kpi-value">${pqBadge}</div>
          <span class="mono-meta">${
            snap ? `Epoch ${snap.signerEpoch} • pq_only_mode = ${String(snap.pqOnlyMode)}` : "syncing…"
          }</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">On-Chain WASM Verification</span>
          <div class="kpi-value">${escapeHtml(wasmStatus)}</div>
          <span class="mono-meta">${escapeHtml(wasmMeta)}</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Final TVL &amp; Solvency</span>
          <div class="kpi-value">${solvencyBadge}</div>
          <span class="mono-meta">${escapeHtml(tvlSummary)}</span>
        </div>
        <div class="kpi-card">
          <span class="kpi-label">Mainnet Ledger &amp; Clock</span>
          <div class="kpi-value">${
            snap ? `#${formatInt(snap.latestLedgerSeq)}` : health ? `#${formatInt(health.latestLedgerSeq)}` : "syncing…"
          }</div>
          <span class="mono-meta">${
            snap?.closeTimeMs
              ? `CAP-0088 ms: ${escapeHtml(snap.closeTimeMs)}`
              : health?.closeTimeMs
                ? `CAP-0088 ms: ${escapeHtml(health.closeTimeMs)}`
                : "syncing…"
          }</span>
        </div>
      </div>

      ${tableHtml}
    `;
  }

  return `
    <div class="panel-head-row">
      <div>
        <p class="muted-text">
          Read-only Mainnet Protocol 30 check via public RPC (no wallet or private keys required).
          To pin a canary deployment, run <code>scripts/mainnet-canary.mjs</code> and record its
          contract ID in <code>apps/web/src/lib/constants.js</code>.
        </p>
      </div>
      <div class="btn-cluster">
        <button id="btn-refresh-mainnet" type="button" class="btn btn-secondary btn-compact" ${
          state.mainnetRefreshInFlight ? "disabled" : ""
        }>
          ${state.mainnetRefreshInFlight ? "Refreshing…" : "Refresh Mainnet Clock"}
        </button>
        <button id="btn-jump-inspect-mainnet" type="button" class="btn btn-secondary btn-compact">
          Open Live Mainnet Vault Inspector →
        </button>
      </div>
    </div>

    <div class="kpi-grid">
      <div class="kpi-card">
        <span class="kpi-label">Network</span>
        <div class="kpi-value">Stellar Mainnet</div>
        <span class="mono-meta">Networks.PUBLIC</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Protocol Version</span>
        <div class="kpi-value">${
          health ? `Protocol ${escapeHtml(health.protocolVersion)}` : "syncing…"
        }</div>
        <span class="mono-meta">${
          health
            ? health.protocolVersion >= 30
              ? "✓ Bell / FIPS 204 ready"
              : "Awaiting Protocol 30"
            : "Checking RPC…"
        }</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Live Mainnet Ledger</span>
        <div class="kpi-value">${
          health ? `#${formatInt(health.latestLedgerSeq)}` : "syncing…"
        }</div>
        <span class="mono-meta">${
          health?.closeTimeMs
            ? `CAP-0088 closeMs: ${escapeHtml(health.closeTimeMs)}`
            : "Reading headerXdr…"
        }</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Canonical Mainnet SACs</span>
        <div class="kpi-value">XLM &amp; USDC</div>
        <span class="mono-meta">
          <a href="${explorerContractUrl(MAINNET_XLM_SAC_ID, "mainnet")}" target="_blank" rel="noopener noreferrer">XLM ${escapeHtml(shortStr(MAINNET_XLM_SAC_ID, 6, 4))}</a>
          •
          <a href="${explorerContractUrl(MAINNET_USDC_SAC_ID, "mainnet")}" target="_blank" rel="noopener noreferrer">USDC ${escapeHtml(shortStr(MAINNET_USDC_SAC_ID, 6, 4))}</a>
        </span>
      </div>
    </div>

    <div class="callout">
      <strong>Disposable Zero-TVL Mainnet Canary CLI:</strong>
      No Mainnet canary contract is pinned in this build yet. Run the automated zero-TVL canary
      locally (never load Mainnet secret keys in a browser):
      <div class="monitor-code-line">
        <code>node scripts/mainnet-canary.mjs --network mainnet --mode canary</code>
      </div>
    </div>
  `;
}

function renderInspectResultsHtml(snap) {
  const networkLabel = snap.network === "mainnet" ? "Mainnet" : "Testnet";
  const postureBadge = snap.pqOnlyMode
    ? `<span class="badge badge-steel">✓ PQ-Only</span>`
    : `<span class="badge badge-amber">Hybrid Mode</span>`;

  const wasmLabel =
    snap.matchesPinnedWasm === true
      ? `✓ Pinned Match`
      : snap.wasmHashHex
        ? `Custom WASM`
        : "Unavailable";
  const wasmMeta = snap.wasmHashHex
    ? `${
        snap.matchesPinnedWasm === true ? `${PINNED_WASM_BYTES.toLocaleString("en-US")} B • ` : ""
      }sha256: ${shortStr(snap.wasmHashHex, 10, 8)}`
    : "Instance ledger entry unavailable";

  const ttlDays =
    snap.ttlLedgers != null ? Math.floor((snap.ttlLedgers * 5) / 86_400) : null;
  const ttlIsLow = snap.ttlLedgers != null && snap.ttlLedgers < 172_800;
  const ttlBadge =
    snap.ttlLedgers == null
      ? `<span class="badge badge-neutral">Unknown</span>`
      : ttlIsLow
        ? `<span class="badge badge-amber">~${ttlDays}d remaining</span>`
        : `<span class="badge badge-emerald">~${ttlDays}d remaining</span>`;

  const validAssets = snap.assets.filter((a) => !a.error);
  const hasDeficit = validAssets.some((a) => a.delta < 0n);
  const hasUnallocated = validAssets.some((a) => a.unallocated > 0n || a.delta > 0n);
  const solvencyBadge = hasDeficit
    ? `<span class="badge badge-crimson">✕ DEFICIT</span>`
    : hasUnallocated
      ? `<span class="badge badge-amber">● UNALLOCATED PENDING</span>`
      : validAssets.length > 0
        ? `<span class="badge badge-emerald">✓ 1:1 EXACT</span>`
        : `<span class="badge badge-neutral">No SAC Loaded</span>`;

  const assetRowsHtml = snap.assets
    .map((a) => {
      if (a.error) {
        return `
          <tr>
            <th scope="row">${escapeHtml(a.symbol)} <div class="muted-text num">${escapeHtml(shortStr(a.sacId, 8, 6))}</div></th>
            <td colspan="4" data-label="Error"><span class="badge badge-crimson">Error</span> ${escapeHtml(a.error)}</td>
          </tr>
        `;
      }
      const deltaClass = a.delta < 0n ? "badge-crimson" : a.delta > 0n ? "badge-amber" : "badge-emerald";
      const deltaText =
        a.delta === 0n ? `✓ 0.0000000` : formatStroops(a.delta);
      return `
        <tr>
          <th scope="row">
            ${escapeHtml(a.symbol)}
            <div class="muted-text num">
              <a href="${explorerContractUrl(a.sacId, snap.network)}" target="_blank" rel="noopener noreferrer">${escapeHtml(shortStr(a.sacId, 8, 6))}</a>
            </div>
          </th>
          <td data-label="SAC Balance" class="num">${escapeHtml(formatStroops(a.sacBalance))}</td>
          <td data-label="Total Allocated" class="num">${escapeHtml(formatStroops(a.totalAllocated))}</td>
          <td data-label="Unallocated (Pending)" class="num">${escapeHtml(formatStroops(a.unallocated))}</td>
          <td data-label="Invariant Delta" class="num"><span class="badge ${deltaClass}">${escapeHtml(deltaText)}</span></td>
        </tr>
      `;
    })
    .join("");

  const isUnverifiedWasm = snap.matchesPinnedWasm !== true;
  const copyWLabel = isUnverifiedWasm ? "Copy Unverified W-address" : "Copy W-address";
  const unverifiedBannerHtml = isUnverifiedWasm
    ? `
      <div class="callout callout-crimson" role="alert">
        <strong>Unverified bytecode (not pinned <code>mux204</code>):</strong>
        This contract's on-chain bytecode hash does not match the pinned <code>mux204</code>
        release (<code>${escapeHtml(shortStr(PINNED_WASM_SHA256, 10, 8))}</code>). Do not send
        funds unless you have independently verified its source and bytecode.
      </div>
    `
    : "";

  const bucketHeadersHtml = validAssets
    .map((a) => `<th scope="col">${escapeHtml(a.symbol)} Balance</th>`)
    .join("");
  const bucketRowsHtml = snap.buckets
    .map((b) => {
      const cells = validAssets
        .map((a) => {
          const val = b.balances[a.sacId];
          const text = val != null ? formatStroops(val) : "error";
          return `<td data-label="${escapeHtml(a.symbol)} Balance" class="num">${escapeHtml(text)}</td>`;
        })
        .join("");
      return `
        <tr>
          <th scope="row" class="num">#${escapeHtml(b.muxId.toString())}</th>
          <td data-label="W-address Deposit" class="num">
            <div class="monitor-w-cell">
              <span title="${escapeHtml(b.wAddress)}">${escapeHtml(shortStr(b.wAddress, 12, 10))}</span>
              <button
                type="button"
                class="btn btn-secondary btn-compact"
                data-copy-value="${escapeHtml(b.wAddress)}"
                aria-label="Copy W address for sub-account ${escapeHtml(b.muxId.toString())}"
              >
                ${copyWLabel}
              </button>
            </div>
          </td>
          ${cells}
        </tr>
      `;
    })
    .join("");

  return `
    ${unverifiedBannerHtml}
    <div class="kpi-grid">
      <div class="kpi-card">
        <span class="kpi-label">Vault Auth Mode &amp; Epoch</span>
        <div class="kpi-value">${postureBadge}</div>
        <span class="mono-meta">Epoch ${snap.signerEpoch} • ${snap.sovereignCount} sovereign(s) • upgrades ${
          snap.upgradesFrozen ? "frozen" : "timelocked"
        }</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">On-Chain WASM</span>
        <div class="kpi-value">${escapeHtml(wasmLabel)}</div>
        <span class="mono-meta" title="${escapeHtml(snap.wasmHashHex ?? PINNED_WASM_SHA256)}">
          <a href="${explorerContractUrl(snap.vaultId, snap.network)}" target="_blank" rel="noopener noreferrer">${escapeHtml(wasmMeta)}</a>
        </span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Instance TTL</span>
        <div class="kpi-value">${ttlBadge}</div>
        <span class="mono-meta">${
          snap.ttlLedgers != null
            ? `${formatInt(snap.ttlLedgers)} ledgers (until #${formatInt(snap.liveUntilLedgerSeq)})`
            : "TTL unavailable"
        }</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Solvency Invariant</span>
        <div class="kpi-value">${solvencyBadge}</div>
        <span class="mono-meta">sac.balance(vault) - total_allocated</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">${networkLabel} &amp; CAP-0088 Clock</span>
        <div class="kpi-value">#${formatInt(snap.latestLedgerSeq)}</div>
        <span class="mono-meta">${
          snap.closeTimeMs
            ? `Protocol ${snap.protocolVersion} • ms: ${escapeHtml(snap.closeTimeMs)}`
            : `Protocol ${snap.protocolVersion}`
        }</span>
      </div>
    </div>

    <div tabindex="0" role="region" aria-labelledby="monitor-assets-caption" class="table-wrapper">
      <table class="monitor-table">
        <caption id="monitor-assets-caption">
          Asset Solvency &amp; Unallocated Balances (${escapeHtml(shortStr(snap.vaultId, 8, 8))})
        </caption>
        <thead>
          <tr>
            <th scope="col">Asset &amp; SAC</th>
            <th scope="col">SAC Balance</th>
            <th scope="col">Total Allocated</th>
            <th scope="col">Unallocated (Pending Reconcile)</th>
            <th scope="col">Invariant Delta</th>
          </tr>
        </thead>
        <tbody>
          ${assetRowsHtml}
        </tbody>
      </table>
    </div>

    <div tabindex="0" role="region" aria-labelledby="monitor-buckets-caption" class="table-wrapper">
      <table class="monitor-table">
        <caption id="monitor-buckets-caption">
          Sub-Account Buckets &amp; CAP-0084 <code>W-address</code> Deposits
        </caption>
        <thead>
          <tr>
            <th scope="col">mux_id</th>
            <th scope="col">Deterministic W-address Deposit</th>
            ${bucketHeadersHtml}
          </tr>
        </thead>
        <tbody>
          ${bucketRowsHtml}
        </tbody>
      </table>
    </div>
  `;
}

function renderInspectModeHtml(state) {
  const f = state.inspectForm;
  const errHtml = state.inspectError
    ? `<div class="monitor-error" role="alert"><strong>Inspection failed:</strong> ${escapeHtml(state.inspectError)}</div>`
    : "";
  const resultsHtml = state.inspectSnapshot
    ? renderInspectResultsHtml(state.inspectSnapshot)
    : `<p class="muted-text">Enter any deployed <code>mux204</code> contract ID (<code>C-address</code>) on Stellar Mainnet or Testnet to inspect live solvency, unallocated deposits, WASM hash, TTL, and <code>W-address</code> bucket balances.</p>`;

  return `
    <div class="panel-head-row">
      <span class="badge badge-steel">Read-only RPC query (no wallet or private keys required)</span>
    </div>

    <form id="vault-inspect-form" class="monitor-form" novalidate>
      <div class="field-row">
        <div class="field-group monitor-field-narrow">
          <label class="field-label" for="inspect-network">Network</label>
          <select id="inspect-network" class="select-input">
            <option value="mainnet" ${f.network === "mainnet" ? "selected" : ""}>Stellar Mainnet</option>
            <option value="testnet" ${f.network === "testnet" ? "selected" : ""}>Stellar Testnet</option>
          </select>
        </div>

        <div class="field-group monitor-field-wide">
          <label class="field-label" for="inspect-vault-id">Vault Contract ID (C-address)</label>
          <input
            id="inspect-vault-id"
            class="text-input"
            type="text"
            spellcheck="false"
            autocomplete="off"
            placeholder="C-address (56-char StrKey)"
            value="${escapeHtml(f.vaultId)}"
          />
        </div>

        <div class="field-group">
          <label class="field-label" for="inspect-mux-ids">Sub-Account mux_id Buckets</label>
          <input
            id="inspect-mux-ids"
            class="text-input"
            type="text"
            spellcheck="false"
            autocomplete="off"
            placeholder="1042, 2001"
            value="${escapeHtml(f.muxIds)}"
          />
        </div>
      </div>

      <div class="field-row">
        <div class="field-group monitor-field-wide">
          <label class="field-label" for="inspect-extra-asset">Extra SAC Contract (optional C-address)</label>
          <input
            id="inspect-extra-asset"
            class="text-input"
            type="text"
            spellcheck="false"
            autocomplete="off"
            placeholder="Optional custom token SAC contract ID"
            value="${escapeHtml(f.extraAsset)}"
          />
        </div>

        <div class="field-group monitor-field-narrow">
          <label class="field-label" for="inspect-extra-symbol">Extra Asset Label (optional)</label>
          <input
            id="inspect-extra-symbol"
            class="text-input"
            type="text"
            maxlength="12"
            spellcheck="false"
            autocomplete="off"
            placeholder="e.g. TUSD"
            value="${escapeHtml(f.extraSymbol)}"
          />
        </div>
      </div>

      <div class="btn-cluster">
        <button id="btn-inspect-submit" type="submit" class="btn btn-primary" ${
          state.inspectLoading ? "disabled" : ""
        }>
          ${state.inspectLoading ? "Querying RPC…" : "Inspect Vault Live"}
        </button>
        <button id="btn-copy-monitor-link" type="button" class="btn btn-secondary">
          Copy Bookmark Link
        </button>
        <button id="btn-load-pinned-preset" type="button" class="btn btn-secondary">
          Load Pinned Testnet Vault
        </button>
      </div>
    </form>

    ${errHtml}
    ${resultsHtml}
  `;
}

export function renderVaultMonitorHtml(state) {
  const mode = state.monitorMode || "testnet";
  const modes = [
    { id: "testnet", label: "Testnet Proof" },
    { id: "mainnet", label: "Mainnet Canary" },
    { id: "inspect", label: "Inspect Vault" },
  ];

  const modeTabsHtml = modes
    .map((m) => {
      const selected = mode === m.id;
      return `
        <button
          type="button"
          role="tab"
          class="monitor-mode-tab"
          id="monitor-tab-${m.id}"
          data-monitor-mode="${m.id}"
          aria-controls="monitor-panel-${m.id}"
          aria-selected="${String(selected)}"
          tabindex="${selected ? "0" : "-1"}"
        >
          ${escapeHtml(m.label)}
        </button>
      `;
    })
    .join("");

  let bodyHtml;
  if (mode === "mainnet") {
    bodyHtml = renderMainnetCanaryModeHtml(state);
  } else if (mode === "inspect") {
    bodyHtml = renderInspectModeHtml(state);
  } else {
    bodyHtml = renderPinnedProofHtml(state.pinnedSnapshot, { embedded: true });
  }

  return `
    <div class="panel-head-row">
      <h1 id="pinned-heading" class="exhibit-title">On-Chain Proofs &amp; Vault Inspector</h1>
    </div>

    <div
      id="monitor-mode-tablist"
      class="monitor-mode-bar"
      role="tablist"
      aria-label="Vault monitor view"
    >
      ${modeTabsHtml}
    </div>

    <div
      id="monitor-panel-${mode}"
      role="tabpanel"
      aria-labelledby="monitor-tab-${mode}"
      class="monitor-mode-panel"
    >
      ${bodyHtml}
    </div>
  `;
}
