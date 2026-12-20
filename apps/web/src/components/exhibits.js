import { decodeMuxedContractAddress } from "@mux204/sdk";
import { MAX_TX_BYTES, MAX_TX_CPU, PINNED_WASM_BYTES, PINNED_WASM_SHA256 } from "../lib/constants.js";
import { escapeHtml, formatInt, formatPct, formatStroops, shortStr } from "../lib/format.js";
import { computeBaselineDelta } from "../lib/mission-steps.js";
import { renderSplitDiffBoxHtml } from "./diff-box.js";

/**
 * Formats signature hex into a museum-grade Sapphire-Caseback matrix with
 * 16-byte row offsets (0000:, 0010:, ...).
 */
function formatHexMatrix(hex) {
  const clean = String(hex ?? "").replace(/[^0-9a-f]/gi, "");
  if (!clean) return "";
  const lines = [];
  for (let i = 0; i < clean.length; i += 32) {
    const offset = (i / 2).toString(16).padStart(4, "0");
    const chunk = clean.slice(i, i + 32);
    const grouped = chunk.match(/.{1,4}/g)?.join(" ") ?? chunk;
    lines.push(`${offset}:  ${grouped}`);
  }
  return lines.join("\n");
}

/**
 * Deterministic 16x4 SVG lattice stamp derived strictly from nibbles of a
 * signature/payload hex digest — uses discrete CSS classes (lat-0..3) only.
 */
function renderWitnessLatticeSvg(seedHex) {
  const clean = String(seedHex ?? "0").replace(/[^0-9a-f]/gi, "") || "0";
  const rects = [];
  for (let row = 0; row < 4; row++) {
    for (let col = 0; col < 16; col++) {
      const idx = (row * 16 + col) % clean.length;
      const nibble = parseInt(clean[idx], 16);
      const level = Number.isNaN(nibble) ? 0 : nibble % 4;
      const x = col * 8;
      const y = row * 8;
      rects.push(`<rect x="${x}" y="${y}" width="6" height="6" rx="1" class="lat-${level}" />`);
    }
  }
  return `<svg class="witness-lattice" width="128" height="32" viewBox="0 0 128 32" aria-hidden="true">${rects.join("")}</svg>`;
}

/**
 * Exhibit A — Machined Titanium / Porcelain CAP-0084 W... Address Keycard.
 */
export function renderTitaniumKeycardHtml(wAddress, { label = "CAP-0084 · STRKEY 0xB0", copyId = "" } = {}) {
  try {
    const dec = decodeMuxedContractAddress(wAddress);
    const segVer = wAddress.slice(0, 2);
    const segContract = wAddress.slice(2, 53);
    const segMux = wAddress.slice(53, 66);
    const segCrc = wAddress.slice(66);

    return `
      <figure class="artifact-keycard" aria-label="CAP-0084 Virtual Vault Keycard">
        <div class="keycard-top">
          <span class="placard-label">${escapeHtml(label)}</span>
          <div class="keycard-top-right">
            <svg class="keycard-chip" width="28" height="20" viewBox="0 0 28 20" aria-hidden="true">
              <rect x="1" y="1" width="26" height="18" rx="3" class="chip-frame" />
              <path d="M9 1v18M19 1v18M1 10h8M19 10h8M9 6h10M9 14h10" class="chip-trace" />
            </svg>
            ${
              copyId
                ? `<button type="button" class="btn-detent" data-copy-value="${escapeHtml(wAddress)}" id="${escapeHtml(copyId)}">Copy W...</button>`
                : ""
            }
          </div>
        </div>

        <div class="keycard-strkey-well" aria-label="Segmented 69-character W StrKey">
          <span class="w-caliper w-caliper-ver" title="Version byte 0xB0 (1 byte)">${escapeHtml(segVer)}</span>
          <span class="w-caliper w-caliper-contract" title="Soroban C... Contract Hash (32 bytes)">${escapeHtml(segContract)}</span>
          <span class="w-caliper w-caliper-mux" title="Big-endian u64 mux_id (8 bytes)">${escapeHtml(segMux)}</span>
          <span class="w-caliper w-caliper-crc" title="CRC16-XMODEM Checksum (2 bytes)">${escapeHtml(segCrc)}</span>
        </div>

        <dl class="keycard-caliper-grid">
          <div class="caliper-cell caliper-ver">
            <dt>Version · 1 B</dt>
            <dd class="num">0x${dec.versionByte.toString(16).toUpperCase()} (${escapeHtml(dec.versionPrefix)}…)</dd>
          </div>
          <div class="caliper-cell caliper-contract">
            <dt>Vault Hash · 32 B</dt>
            <dd class="num" title="${escapeHtml(dec.contractId)}">${escapeHtml(shortStr(dec.contractId, 6, 6))}</dd>
          </div>
          <div class="caliper-cell caliper-mux">
            <dt>mux_id · 8 B</dt>
            <dd class="num">#${escapeHtml(dec.muxId.toString())}</dd>
          </div>
          <div class="caliper-cell caliper-crc">
            <dt>CRC16 · 2 B</dt>
            <dd class="num">0x${escapeHtml(dec.crc16Hex.toUpperCase())}</dd>
          </div>
        </dl>
      </figure>
    `;
  } catch (err) {
    return `
      <div class="callout callout-crimson" role="alert">
        <strong>Invalid CAP-0084 W... Address:</strong> ${escapeHtml(err instanceof Error ? err.message : String(err))}
      </div>
    `;
  }
}

/**
 * Exhibit B — Chronograph Solvency Precision Dial.
 */
export function renderSolvencyDialHtml(state, { hasSession = false } = {}) {
  const xlmSac = state?.sacXlm ?? 0n;
  const xlmAlloc = state?.allocXlm ?? 0n;
  const tusdSac = state?.sacTusd ?? 0n;
  const tusdAlloc = state?.allocTusd ?? 0n;
  const xlmDelta = state?.xlmDelta ?? 0n;
  const tusdDelta = state?.tusdDelta ?? 0n;

  let mode = "idle";
  let ratioText = "—";
  let deltaText = "Awaiting";
  let tagXlm = "IDLE";
  let tagTusd = "IDLE";

  if (hasSession && state) {
    if (xlmDelta < 0n || tusdDelta < 0n) {
      mode = "deficit";
      ratioText = "DEFICIT";
      deltaText = xlmDelta < 0n ? `${formatStroops(xlmDelta)} XLM` : `${formatStroops(tusdDelta)} TUSD`;
      tagXlm = xlmDelta < 0n ? "DEFICIT" : xlmDelta === 0n ? "EXACT" : "UNALLOC";
      tagTusd = tusdDelta < 0n ? "DEFICIT" : tusdDelta === 0n ? "EXACT" : "UNALLOC";
    } else if (xlmDelta === 0n && tusdDelta === 0n) {
      mode = "exact";
      ratioText = "1:1";
      deltaText = "Δ 0";
      tagXlm = "EXACT";
      tagTusd = "EXACT";
    } else {
      mode = "surplus";
      ratioText = "SURPLUS";
      deltaText = `+${formatStroops(xlmDelta > 0n ? xlmDelta : tusdDelta)}`;
      tagXlm = xlmDelta === 0n ? "EXACT" : "UNALLOC";
      tagTusd = tusdDelta === 0n ? "EXACT" : "UNALLOC";
    }
  }

  return `
    <div class="artifact-solvency" data-solvency="${mode}">
      <div class="solvency-dial-stage">
        <svg class="solvency-svg" width="136" height="136" viewBox="0 0 136 136" aria-hidden="true">
          <circle cx="68" cy="68" r="60" class="dial-ticks" />
          <circle cx="68" cy="68" r="48" class="dial-track" />
          <circle cx="68" cy="68" r="48" class="dial-arc" />
        </svg>
        <div class="dial-center">
          <span class="dial-ratio num">${escapeHtml(ratioText)}</span>
          <span class="dial-delta num">${escapeHtml(deltaText)}</span>
        </div>
      </div>

      <div class="solvency-ledger">
        <div class="solvency-row">
          <span class="placard-label">XLM SAC / ALLOCATED</span>
          <span class="num solvency-val">${escapeHtml(formatStroops(xlmSac))} / ${escapeHtml(formatStroops(xlmAlloc))}</span>
          <span class="solvency-tag">${escapeHtml(tagXlm)}</span>
        </div>
        <div class="solvency-row">
          <span class="placard-label">TUSD SAC / ALLOCATED</span>
          <span class="num solvency-val">${escapeHtml(formatStroops(tusdSac))} / ${escapeHtml(formatStroops(tusdAlloc))}</span>
          <span class="solvency-tag">${escapeHtml(tagTusd)}</span>
        </div>
        <div class="solvency-row">
          <span class="placard-label">SUB #1042 / #2001 (XLM)</span>
          <span class="num solvency-val">${escapeHtml(formatStroops(state?.subXlm1042 ?? 0n))} / ${escapeHtml(formatStroops(state?.subXlm2001 ?? 0n))}</span>
          <span class="solvency-tag">0 RENT</span>
        </div>
      </div>
    </div>
  `;
}

/**
 * Exhibit C — Rotary Monotonic Q-Day Hardware Vault Seal.
 */
export function renderVaultSealHtml({ pqOnlyMode = false, epoch = 0 } = {}) {
  const posture = pqOnlyMode ? "pq-only" : "hybrid";
  const title = pqOnlyMode
    ? "Post-Quantum Only — Classical Keys Sealed"
    : "Hybrid Dual-Key Armed (Ed25519 + ML-DSA-65)";
  const copy = pqOnlyMode
    ? "Classical Ed25519 keys are irreversibly disabled inside __check_auth. Only FIPS 204 ML-DSA verifies."
    : "Both classical Ed25519 and post-quantum ML-DSA-65 signatures are required until Q-Day Lockdown seals Ed25519.";

  return `
    <div class="artifact-lockdown" data-posture="${posture}">
      <div class="seal-header">
        <svg class="vault-seal-svg" width="96" height="96" viewBox="0 0 96 96" aria-hidden="true">
          <path d="M44 10 A38 38 0 0 0 44 86" class="seal-arc-classical" />
          <path d="M52 10 A38 38 0 0 1 52 86" class="seal-arc-pq" />
          <polygon points="48,22 66,30 74,48 66,66 48,74 30,66 22,48 30,30" class="seal-core" />
          <circle cx="48" cy="48" r="6" class="seal-pin" />
        </svg>
        <div class="seal-readout">
          <span class="placard-label">MONOTONIC AUTH POSTURE · EPOCH ${escapeHtml(epoch)}</span>
          <strong class="seal-state-title">${escapeHtml(title)}</strong>
          <p class="seal-state-copy">${escapeHtml(copy)}</p>
        </div>
      </div>
    </div>
  `;
}

/**
 * Exhibit D — Engraved FIPS 204 Cryptographic Witness Block + Sapphire-Caseback Hex Drawer.
 */
export function renderWitnessMonolithHtml(result, { fallbackLabel = "FIPS 204 ML-DSA-65" } = {}) {
  const sig = result?.sigCapture ?? null;
  const sigBytesText = sig?.sigBytes ? `${formatInt(sig.sigBytes)} B` : "3,309 B";
  const signMsText = sig?.signMs != null ? `${sig.signMs} ms` : "—";
  const cpuPctText = result?.cpuInstructions != null ? formatPct(result.cpuInstructions, MAX_TX_CPU) : "—";
  const feeXlmText = result?.feeChargedStroops != null ? `${formatStroops(BigInt(result.feeChargedStroops))} XLM` : "—";
  const schemeText = sig?.schemeLabel ?? fallbackLabel;
  const contextText = sig?.contextLabel ?? "mux204:v1:sovereign";
  const seedHex = sig?.payloadHex ?? result?.txHash ?? "0e1d36894303d89a";

  const drawerHtml = sig?.sigHex
    ? `
      <details class="witness-drawer">
        <summary class="witness-summary">
          <span>Inspect ${escapeHtml(sigBytesText)} FIPS 204 Witness Hex (signed in ${escapeHtml(signMsText)})</span>
          <span class="placard-label witness-toggle-label"></span>
        </summary>
        <div class="witness-hex-well">
          <div class="witness-meta-line num">
            <span>Domain: <code>${escapeHtml(contextText)}</code></span>
            <span>PK: ${formatInt(sig.pkBytes)} B • Sig: ${formatInt(sig.sigBytes)} B</span>
            <span>SHA-256: <code>${escapeHtml(shortStr(sig.payloadHex, 10, 10))}</code></span>
          </div>
          <pre class="diff-code hex-matrix">${escapeHtml(formatHexMatrix(sig.sigHex))}</pre>
        </div>
      </details>
    `
    : `
      <div class="witness-idle-row">
        <span class="placard-label">Execute this exhibit to sign a real FIPS 204 witness in browser RAM.</span>
      </div>
    `;

  return `
    <div class="artifact-witness">
      <dl class="witness-metrics">
        <div><dt>SIGNATURE SIZE</dt><dd class="num">${escapeHtml(sigBytesText)}</dd></div>
        <div><dt>RAM SIGN TIME</dt><dd class="num">${escapeHtml(signMsText)}</dd></div>
        <div><dt>FULL-TX CPU</dt><dd class="num">${escapeHtml(cpuPctText)}</dd></div>
        <div><dt>FEE CHARGED</dt><dd class="num">${escapeHtml(feeXlmText)}</dd></div>
      </dl>

      <div class="witness-stamp-bar">
        ${renderWitnessLatticeSvg(seedHex)}
        <span class="placard-label">${escapeHtml(schemeText)} · CAP-0087 NATIVE VERIFIER</span>
      </div>

      ${drawerHtml}
    </div>
  `;
}

/**
 * Exhibit E — Dieter Rams / Braun 81x Architectural Scale Monograph.
 */
export function renderScale81xHtml({ epoch = 0, wipedPendingUpgrade = false } = {}) {
  const isRecovered = Number(epoch) >= 1;
  return `
    <figure class="artifact-scale" aria-label="81x on-chain cold key storage compression diagram" data-epoch="${escapeHtml(epoch)}">
      <div class="scale-header">
        <div>
          <span class="placard-label">COLD RECOVERY STORAGE FOOTPRINT · ML-DSA-87</span>
          <div class="scale-headline">2,592 B Off-Chain Key → 32 B On-Chain Hash</div>
        </div>
        <div class="scale-ratio-callout">
          <span class="scale-ratio-num num">81×</span>
          <span class="placard-label">SMALLER</span>
        </div>
      </div>

      <svg class="scale-ruler-svg" viewBox="0 0 640 16" preserveAspectRatio="none" aria-hidden="true">
        <line x1="0" y1="15" x2="640" y2="15" class="ruler-axis" />
        <line x1="0" y1="4" x2="0" y2="15" class="ruler-tick-major" />
        <line x1="160" y1="7" x2="160" y2="15" class="ruler-tick" />
        <line x1="320" y1="4" x2="320" y2="15" class="ruler-tick-major" />
        <line x1="480" y1="7" x2="480" y2="15" class="ruler-tick" />
        <line x1="639" y1="4" x2="639" y2="15" class="ruler-tick-major" />
      </svg>
      <div class="scale-axis-labels num">
        <span>0 B</span><span>1,296 B</span><span>2,592 B</span>
      </div>

      <div class="scale-track-group">
        <div class="scale-row">
          <div class="scale-row-meta">
            <span>Full ML-DSA-87 Public Key (Off-Chain Cold Backup)</span>
            <span class="num">2,592 B · 100.00%</span>
          </div>
          <div class="scale-channel"><div class="scale-bar-full"></div></div>
        </div>
        <div class="scale-row">
          <div class="scale-row-meta">
            <span>On-Chain Vault Storage Commitment (SHA-256)</span>
            <span class="num scale-emerald-val">32 B · 1.23%</span>
          </div>
          <div class="scale-channel"><div class="scale-bar-hash"></div></div>
        </div>
      </div>

      <div class="epoch-horizon" data-recovered="${String(isRecovered)}">
        <div class="epoch-counter num">
          <span class="epoch-chip ${!isRecovered ? "epoch-chip-active" : "epoch-chip-retired"}">EPOCH 00</span>
          <span aria-hidden="true">→</span>
          <span class="epoch-chip ${isRecovered ? "epoch-chip-active" : ""}">EPOCH 01</span>
        </div>
        <ul class="epoch-wipe-list" aria-label="O(1) epoch revocation targets">
          <li class="${isRecovered ? "wiped-item" : ""}">Epoch-0 Hot Sovereigns</li>
          <li class="${isRecovered ? "wiped-item" : ""}">Epoch-0 Daily Operators</li>
          <li class="${isRecovered || wipedPendingUpgrade ? "wiped-item" : ""}">Pending Upgrade Proposal</li>
        </ul>
      </div>
    </figure>
  `;
}

/**
 * Genesis Blueprint Artifact (S01) — displays pinned 39,753 B WASM verification.
 */
export function renderGenesisArtifactHtml(session) {
  const verified = session?.state?.matchesPinnedWasm === true;
  return `
    <div class="artifact-well">
      <dl class="specimen-strip">
        <div>
          <dt class="placard-label">OPTIMIZED WASM</dt>
          <dd class="specimen-big num">${formatInt(PINNED_WASM_BYTES)} B</dd>
          <span class="specimen-sub num">30.3% of 131,072 B cap</span>
        </div>
        <div>
          <dt class="placard-label">PINNED SHA-256</dt>
          <dd class="specimen-big num">${verified ? "✓ MATCH" : escapeHtml(shortStr(PINNED_WASM_SHA256, 8, 6))}</dd>
          <span class="specimen-sub num">${escapeHtml(shortStr(PINNED_WASM_SHA256, 10, 8))}</span>
        </div>
        <div>
          <dt class="placard-label">VAULT ID</dt>
          <dd class="specimen-big num">${session ? escapeHtml(shortStr(session.vaultContractId, 6, 6)) : "Pending"}</dd>
          <span class="specimen-sub num">${session ? "Epoch " + session.state?.signerEpoch : "WebCrypto RAM Keys"}</span>
        </div>
      </dl>
    </div>
  `;
}

/**
 * Live Classical Ed25519 vs Post-Quantum ML-DSA-44 Cost Caliper (S04 / S10).
 */
export function renderCostCaliperHtml(baselineRes, pqRes) {
  const delta = computeBaselineDelta(baselineRes, pqRes);
  const edCpu = baselineRes?.cpuInstructions ?? 0;
  const pqCpu = pqRes?.cpuInstructions ?? 0;
  const edFee = baselineRes?.feeChargedStroops != null ? `${formatStroops(BigInt(baselineRes.feeChargedStroops))} XLM` : "—";
  const pqFee = pqRes?.feeChargedStroops != null ? `${formatStroops(BigInt(pqRes.feeChargedStroops))} XLM` : "—";

  return `
    <div class="artifact-well">
      <div class="caliper-bars">
        <div class="caliper-bar-row">
          <div class="scale-row-meta">
            <span>Classical OperatorEd25519 (Baseline S04)</span>
            <span class="num">${edCpu ? `${formatInt(edCpu)} CPU (${formatPct(edCpu, MAX_TX_CPU)}) · ${edFee}` : "Awaiting S04"}</span>
          </div>
          <progress class="caliper-progress" value="${edCpu}" max="10000000" aria-label="Classical Ed25519 CPU"></progress>
        </div>
        <div class="caliper-bar-row">
          <div class="scale-row-meta">
            <span>Post-Quantum OperatorMlDsa44 (S10 XLM)</span>
            <span class="num">${pqCpu ? `${formatInt(pqCpu)} CPU (${formatPct(pqCpu, MAX_TX_CPU)}) · ${pqFee}` : "Awaiting S10"}</span>
          </div>
          <progress class="caliper-progress caliper-progress-pq" value="${pqCpu}" max="10000000" aria-label="Post-Quantum ML-DSA-44 CPU"></progress>
        </div>
      </div>
      ${
        delta
          ? `
            <div class="delta-callout num">
              <strong>Live Measured Delta (PQ vs. Classical):</strong>
              <span>${delta.cpuDelta >= 0 ? "+" : ""}${formatInt(delta.cpuDelta)} CPU (${formatPct(Math.abs(delta.cpuDelta), MAX_TX_CPU)} of 400M)</span>
              ${delta.bytesDelta != null ? `<span>• ${delta.bytesDelta >= 0 ? "+" : ""}${formatInt(delta.bytesDelta)} B</span>` : ""}
              <span>• ${delta.feeStroopsDelta >= 0 ? "+" : ""}${formatStroops(BigInt(delta.feeStroopsDelta))} XLM</span>
            </div>
          `
          : `<p class="diff-caption">First-write persistent OperatorSpend allocations explain total fee (~0.089 XLM); steady-state updates run ~0.002 XLM.</p>`
      }
    </div>
  `;
}

/**
 * Spend-Cap Stop Gauge (S11).
 */
export function renderCapStopGaugeHtml(blockedResult) {
  return `
    <div class="artifact-well">
      <div class="cap-gauge-header">
        <span class="placard-label">PER-TX SPEND POLICY · XLM OPERATOR CAP</span>
        <span class="num">${blockedResult ? "✕ 6.0000001 XLM STOPPED" : "Cap: 6.0000000 XLM"}</span>
      </div>
      <svg class="cap-gauge-svg" viewBox="0 0 600 44" aria-hidden="true">
        <rect x="0" y="18" width="520" height="8" rx="4" class="cap-track-ok" />
        <rect x="520" y="18" width="80" height="8" rx="4" class="cap-track-over" />
        <line x1="520" y1="6" x2="520" y2="38" class="cap-stop-pin" />
        <circle cx="${blockedResult ? 528 : 420}" cy="22" r="7" class="${blockedResult ? "cap-marker-stop" : "cap-marker-ok"}" />
      </svg>
      <div class="scale-axis-labels num">
        <span>0.0 XLM</span><span>Authorized ≤ 6.0000000 XLM</span><span>+1 stroop → #13</span>
      </div>
    </div>
  `;
}

/**
 * Horological 7-Day Timelock Chronometer (S12).
 */
export function renderTimelockDialHtml(result) {
  const proposed = Boolean(result?.txHash);
  return `
    <div class="artifact-lockdown" data-posture="${proposed ? "pq-only" : "hybrid"}">
      <div class="seal-header">
        <svg class="vault-seal-svg" width="96" height="96" viewBox="0 0 96 96" aria-hidden="true">
          <circle cx="48" cy="48" r="40" class="dial-ticks" />
          <circle cx="48" cy="48" r="34" class="dial-track" />
          <path d="M48 14 A34 34 0 0 1 82 48" class="${proposed ? "seal-arc-pq" : "seal-arc-classical"}" />
          <line x1="48" y1="48" x2="48" y2="24" class="watch-hand" />
          <line x1="48" y1="48" x2="66" y2="54" class="watch-hand-short" />
          <circle cx="48" cy="48" r="4" class="seal-pin" />
        </svg>
        <div class="seal-readout">
          <span class="placard-label">GOVERNANCE TIMELOCK · 604,800 SECONDS</span>
          <strong class="seal-state-title">${proposed ? "Upgrade Proposed — 168h 00m Delay Locked" : "7-Day Mandatory Upgrade Notice Window"}</strong>
          <p class="seal-state-copy">Immediate execution cannot bypass the waiting window; Exhibit 14 Cold Recovery also wipes any pending upgrade in O(1).</p>
        </div>
      </div>
    </div>
  `;
}

/**
 * Regulated Asset Clawback 3-Stage Equilibrium Timeline (S13).
 */
export function renderClawbackTimelineHtml(result) {
  if (!result) {
    return renderSolvencyDialHtml(null, { hasSession: false });
  }
  return `
    <div class="artifact-well">
      <ol class="clawback-timeline">
        <li class="clawback-stage">
          <span class="placard-label">1. BEFORE</span>
          <strong class="num">Δ 0.0000000 TUSD</strong>
          <span class="diff-caption">1:1 exact collateral</span>
        </li>
        <li class="clawback-stage clawback-stage-deficit">
          <span class="placard-label">2. ISSUER CLAWBACK</span>
          <strong class="num">Δ ${escapeHtml(formatStroops(result.deficitDelta ?? -50_000_000n))} TUSD</strong>
          <span class="diff-caption">Real Testnet burn detected</span>
        </li>
        <li class="clawback-stage clawback-stage-restored">
          <span class="placard-label">3. RECONCILED</span>
          <strong class="num">Δ ${escapeHtml(formatStroops(result.finalDelta ?? 0n))} TUSD ✓</strong>
          <span class="diff-caption">Pool solvency restored</span>
        </li>
      </ol>
    </div>
  `;
}

/**
 * Spoof Filter Packet-Gate Diagram (S03).
 */
export function renderSpoofGateHtml(spoofResult) {
  const tested = Boolean(spoofResult);
  return `
    <div class="artifact-well">
      <div class="spoof-gate" data-tested="${String(tested)}">
        <div class="spoof-packet">
          <span class="placard-label">FORGED SAC EVENT</span>
          <code class="num">${escapeHtml(tested ? shortStr(spoofResult.fakeSacId, 10, 8) : "Untrusted C...5A5A")}</code>
        </div>
        <div class="spoof-barrier" aria-hidden="true">
          <span class="diff-lens-node">${tested ? "✕" : "│"}</span>
        </div>
        <div class="spoof-outcome">
          <span class="placard-label">CAP-0067 ALLOWLIST GATE</span>
          <code class="num">${tested ? `accepted: false (${escapeHtml(spoofResult.reason)})` : "Fail-closed allowlist ready"}</code>
        </div>
      </div>
    </div>
  `;
}

/**
 * Dispatches the right bespoke exhibit artifact for a given step.
 */
export function renderExhibitArtifactHtml(step, { session, stepResults }) {
  const st = session?.state ?? null;
  const res = stepResults?.[step.id] ?? null;

  switch (step.exhibitType) {
    case "genesis":
      return renderGenesisArtifactHtml(session);
    case "keycard-solvency":
      return `
        <div class="exhibit-stack">
          ${renderTitaniumKeycardHtml(session ? session.w1042 : "WBCEB6UUPGNKZ45XH7MGD5THC45ZFVR4IZE5OYBYK73PZXZ5WRCQEAAAAAAAAAAECKWYY", {
            label: session ? "LIVE EPHEMERAL VAULT · CAP-0084 mux_id = 1042" : "PINNED REFERENCE · CAP-0084 mux_id = 1042",
            copyId: "btn-copy-plinth-w",
          })}
          ${renderSolvencyDialHtml(st, { hasSession: Boolean(session) })}
        </div>
      `;
    case "spoof-filter":
      return renderSpoofGateHtml(res?.spoofResult ?? null);
    case "baseline":
      return renderCostCaliperHtml(res, stepResults?.S10 ?? null);
    case "internal-move":
      return renderSolvencyDialHtml(st, { hasSession: Boolean(session) });
    case "lockdown-seal":
      return renderVaultSealHtml({ pqOnlyMode: Boolean(st?.pqOnlyMode), epoch: st?.signerEpoch ?? 0 });
    case "lockdown-diff":
      return `
        <div class="exhibit-stack">
          ${renderVaultSealHtml({ pqOnlyMode: Boolean(st?.pqOnlyMode), epoch: st?.signerEpoch ?? 0 })}
          ${
            res?.diffData
              ? renderSplitDiffBoxHtml(res.diffData)
              : renderSplitDiffBoxHtml({
                  title: step.title,
                  rawHostError: "HostError: Error(Auth, InvalidAction) [awaiting live attack execution]",
                  contractErrorCode: step.expectedErrorCode,
                  contractErrorName: step.expectedErrorName,
                  diagnosticEventsCount: 0,
                  isLive: false,
                })
          }
        </div>
      `;
    case "witness-monolith":
      return renderWitnessMonolithHtml(res, { fallbackLabel: "SovereignMlDsa (ML-DSA-65)" });
    case "cost-caliper":
      return `
        <div class="exhibit-stack">
          ${renderCostCaliperHtml(stepResults?.S04 ?? null, res)}
          ${res?.sigCapture ? renderWitnessMonolithHtml(res, { fallbackLabel: "OperatorMlDsa44" }) : ""}
        </div>
      `;
    case "cap-stop":
      return `
        <div class="exhibit-stack">
          ${renderCapStopGaugeHtml(res)}
          ${
            res?.diffData
              ? renderSplitDiffBoxHtml(res.diffData)
              : ""
          }
        </div>
      `;
    case "timelock-dial":
      return `
        <div class="exhibit-stack">
          ${renderTimelockDialHtml(res)}
          ${res?.diffData ? renderSplitDiffBoxHtml(res.diffData) : ""}
        </div>
      `;
    case "clawback-dial":
      return renderClawbackTimelineHtml(res);
    case "scale-81x":
      return `
        <div class="exhibit-stack">
          ${renderScale81xHtml({
            epoch: st?.signerEpoch ?? 0,
            wipedPendingUpgrade: Boolean(res?.txHash),
          })}
          ${res?.diffData ? renderSplitDiffBoxHtml(res.diffData) : ""}
          ${res?.sigCapture ? renderWitnessMonolithHtml(res, { fallbackLabel: "ColdRecovery (ML-DSA-87)" }) : ""}
        </div>
      `;
    default:
      return "";
  }
}

export { MAX_TX_BYTES, MAX_TX_CPU };
