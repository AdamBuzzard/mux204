import { encodeMuxedContractAddress } from "@mux204/sdk";
import {
  MAX_TX_BYTES,
  MAX_TX_CPU,
  PINNED_VAULT_ID,
  PINNED_WASM_BYTES,
  PINNED_WASM_SHA256,
  explorerContractUrl,
  explorerTxUrl,
} from "../lib/constants.js";
import { escapeHtml, formatInt, formatPct, formatStroops, shortStr } from "../lib/format.js";
import {
  MISSION_CHAPTERS,
  MISSION_STEPS,
  MISSION_STEP_MAP,
  getActiveRecommendedStepId,
  getCompletedCount,
  getStepLockReason,
  getStepStatus,
  isStepCompleted,
} from "../lib/mission-steps.js";
import { renderSplitDiffBoxHtml } from "./diff-box.js";
import { renderExhibitArtifactHtml, renderSpoofGateHtml, renderTitaniumKeycardHtml } from "./exhibits.js";

function statusGlyph(status) {
  if (status === "passed") return "✓";
  if (status === "verified-blocked") return "✓";
  if (status === "running") return "◆";
  if (status === "failed") return "!";
  if (status === "ready") return "●";
  return "○";
}

function statusAccessibleLabel(status) {
  if (status === "passed") return "Verified on-chain";
  if (status === "verified-blocked") return "Rejected as expected (passing defense)";
  if (status === "running") return "Running";
  if (status === "failed") return "Failed — retry needed";
  if (status === "ready") return "Ready";
  return "Locked — complete prior step";
}

function statusBadgeHtml(status) {
  if (status === "passed") return `<span class="badge badge-emerald">✓ Verified On-Chain</span>`;
  if (status === "verified-blocked") return `<span class="badge badge-defense">✓ Rejected as expected</span>`;
  if (status === "running") return `<span class="badge badge-amber">◆ Running…</span>`;
  if (status === "failed") return `<span class="badge badge-crimson">! Retry Needed</span>`;
  if (status === "ready") return `<span class="badge badge-neutral">● Ready</span>`;
  return `<span class="badge badge-neutral">○ Locked</span>`;
}

function formatUtcTimeMs(msRaw) {
  const n = Number(msRaw);
  if (!Number.isFinite(n) || n <= 0) return `ms ${msRaw}`;
  const d = new Date(n);
  return `${d.toISOString().slice(11, 23)} UTC`;
}

function renderInlineCodecHtml(state) {
  const wVal = state.inspectorWInput || "";
  let encodedPreview = "";
  let encodeErr = "";
  try {
    encodedPreview = encodeMuxedContractAddress(
      (state.inspectorContractInput || "").trim(),
      (state.inspectorMuxIdInput || "0").trim() || "0",
    );
  } catch (err) {
    encodeErr = err instanceof Error ? err.message : String(err);
  }

  return `
    <div class="exhibit-stack">
      <div class="field-row">
        <div class="field-group">
          <label for="input-w-decode" class="field-label">Decode Existing W... Address</label>
          <input id="input-w-decode" type="text" class="text-input" spellcheck="false" autocomplete="off" value="${escapeHtml(wVal)}" />
        </div>
      </div>
      <div id="w-inspector-decoded">
        ${renderTitaniumKeycardHtml(wVal.trim(), { label: "Decoded CAP-0084 Address" })}
      </div>
      <div class="field-row">
        <div class="field-group">
          <label for="input-c-encode" class="field-label">Contract ID (C...)</label>
          <input id="input-c-encode" type="text" class="text-input" spellcheck="false" autocomplete="off" value="${escapeHtml(state.inspectorContractInput || "")}" />
        </div>
      </div>
      <div class="field-row">
        <div class="field-group field-group-compact">
          <label for="input-mux-encode" class="field-label">Sub-Account u64 mux_id</label>
          <input id="input-mux-encode" type="text" class="text-input" inputmode="numeric" autocomplete="off" value="${escapeHtml(state.inspectorMuxIdInput || "1042")}" />
        </div>
      </div>
      <div class="artifact-well" id="w-inspector-encoded">
        ${
          encodedPreview
            ? `<div class="diff-lens-header">
                 <span class="placard-label">Encoded W... Address</span>
                 <button type="button" class="btn-detent" data-copy-value="${escapeHtml(encodedPreview)}">Copy W...</button>
               </div>
               <div class="num w-full-code">${escapeHtml(encodedPreview)}</div>`
            : `<div class="callout callout-crimson" role="alert">${escapeHtml(encodeErr)}</div>`
        }
      </div>
    </div>
  `;
}

function renderProofStripHtml(step, result) {
  if (!result) return "";
  const metrics = [];
  if (result.cpuInstructions != null) {
    metrics.push(`CPU ${formatInt(result.cpuInstructions)} (${formatPct(result.cpuInstructions, MAX_TX_CPU)})`);
  }
  if (result.txBytes != null) {
    metrics.push(`Bytes ${formatInt(result.txBytes)} (${formatPct(result.txBytes, MAX_TX_BYTES)})`);
  }
  if (result.feeChargedStroops != null) {
    metrics.push(`Fee ${formatStroops(BigInt(result.feeChargedStroops))} XLM`);
  }
  if (result.ledger != null) {
    metrics.push(`Ledger #${formatInt(result.ledger)}`);
  }
  if (result.closeTimeMs != null) {
    metrics.push(formatUtcTimeMs(result.closeTimeMs));
  }

  let noTxLabel = "";
  if (!result.txHash && result.status === "verified-blocked") {
    if (step.id === "S03") {
      noTxLabel = "Rejected locally by CAP-0067 allowlist (0 RPC calls)";
    } else if (result.diffData?.simulationPass === 1) {
      noTxLabel = "Rejected in Pass-1 simulation (0 XLM fee spent)";
    } else {
      noTxLabel = "Rejected in Pass-2 enforce simulation (0 XLM fee spent)";
    }
  }

  return `
    <div class="plinth-proof-strip" data-step-proof="${escapeHtml(step.id)}"${result.closeTimeMs != null ? ` data-close-time-ms="${escapeHtml(String(result.closeTimeMs))}"` : ""}>
      <div class="proof-links-row">
        ${
          result.txHash
            ? `<a href="${explorerTxUrl(result.txHash, "testnet")}" target="_blank" rel="noopener noreferrer" class="proof-link num" aria-label="View transaction on StellarExpert">StellarExpert ↗ ${escapeHtml(shortStr(result.txHash, 8, 8))}</a>`
            : noTxLabel
              ? `<span class="num proof-meta">${escapeHtml(noTxLabel)}</span>`
              : ""
        }
        ${
          result.secondaryTxHash
            ? `<a href="${explorerTxUrl(result.secondaryTxHash, "testnet")}" target="_blank" rel="noopener noreferrer" class="proof-link num">Second Tx ↗ ${escapeHtml(shortStr(result.secondaryTxHash, 8, 8))}</a>`
            : ""
        }
      </div>
      ${
        metrics.length > 0
          ? `<div class="proof-metrics-line num">${escapeHtml(metrics.join("  ·  "))}</div>`
          : ""
      }
      ${result.summary ? `<p class="diff-caption">${escapeHtml(result.summary)}</p>` : ""}
    </div>
  `;
}

function renderPinnedAnchorStripHtml() {
  return `
    <div class="arrival-anchor-strip">
      <span class="num">
        Pinned Testnet Vault:
        <a href="${explorerContractUrl(PINNED_VAULT_ID, "testnet")}" target="_blank" rel="noopener noreferrer">${escapeHtml(shortStr(PINNED_VAULT_ID, 8, 6))} ↗</a>
      </span>
      <span class="num">${PINNED_WASM_BYTES.toLocaleString("en-US")} B wasm32v1-none</span>
      <span class="num">SHA-256 ${escapeHtml(shortStr(PINNED_WASM_SHA256, 8, 6))}</span>
      <span>12 proofs verified on-chain</span>
    </div>
  `;
}

function renderPlinthTelemetryFooterHtml(session) {
  const st = session?.state ?? null;
  const vaultText = session ? shortStr(session.vaultContractId, 6, 6) : "Not deployed";
  const postureText = st ? (st.pqOnlyMode ? `PQ-only (Epoch ${st.signerEpoch})` : `Hybrid (Epoch ${st.signerEpoch})`) : "Not deployed";
  const subText = st ? `${formatStroops(st.subXlm1042)} XLM / ${formatStroops(st.subTusd1042)} TUSD` : "0 XLM / 0 TUSD";
  const solvencyText = st
    ? st.xlmDelta === 0n && st.tusdDelta === 0n
      ? "1:1 balanced"
      : `Δ ${formatStroops(st.xlmDelta)}`
    : "—";

  return `
    <dl class="plinth-telemetry" aria-label="Session vault status">
      <div>
        <dt class="placard-label">Vault</dt>
        <dd class="num">${
          session
            ? `<a href="${explorerContractUrl(session.vaultContractId, "testnet")}" target="_blank" rel="noopener noreferrer">${escapeHtml(vaultText)} ↗</a>`
            : escapeHtml(vaultText)
        }</dd>
      </div>
      <div>
        <dt class="placard-label">Auth Mode</dt>
        <dd class="num">${escapeHtml(postureText)}</dd>
      </div>
      <div>
        <dt class="placard-label">Sub #1042</dt>
        <dd class="num">${escapeHtml(subText)}</dd>
      </div>
      <div>
        <dt class="placard-label">Solvency</dt>
        <dd class="num ${st && st.xlmDelta === 0n && st.tusdDelta === 0n ? "text-emerald" : ""}">${escapeHtml(solvencyText)}</dd>
      </div>
    </dl>
  `;
}

function renderPipelineBeatsHtml(stageTrace) {
  if (!stageTrace || stageTrace.length === 0) return "";
  return `
    <div class="pipeline-beats">
      ${stageTrace
        .map((item, idx) => {
          const label = typeof item === "string" ? item : item?.label ?? "";
          const tone = typeof item === "object" ? item?.tone : null;
          const cls =
            tone === "error"
              ? "beat-pill beat-pill-error"
              : tone === "blocked"
                ? "beat-pill beat-pill-defense"
                : idx === stageTrace.length - 1
                  ? "beat-pill beat-pill-active"
                  : "beat-pill";
          return `<span class="${cls}"${tone === "error" ? ' data-stage-outcome="runtime-error"' : tone === "blocked" ? ' data-stage-outcome="expected-defense"' : ""}>${escapeHtml(label)}</span>`;
        })
        .join("")}
    </div>
  `;
}

function renderAutoTourControlsHtml(state, slot = "rail", { isPrimarySlot = false } = {}) {
  const status = state.autoTourStatus;
  const pauseTestId = isPrimarySlot ? ` data-testid="btn-pause-suite"` : ` data-testid="btn-pause-suite-${slot}"`;
  const runTestId = isPrimarySlot ? ` data-testid="btn-run-all"` : ` data-testid="btn-run-all-${slot}"`;
  if (status === "running") {
    return `
      <button type="button" id="btn-pause-tour-${slot}" class="btn btn-secondary btn-compact" data-pause-tour="true"${pauseTestId}>
        Pause
      </button>
      <button type="button" id="btn-stop-tour-${slot}" class="btn btn-secondary btn-compact" data-stop-tour="true">
        Stop
      </button>
    `;
  }
  if (status === "paused") {
    return `
      <button type="button" id="btn-resume-tour-${slot}" class="btn btn-secondary btn-compact" data-run-all-tour="true"${runTestId}>
        Resume Run
      </button>
      <button type="button" id="btn-stop-tour-${slot}" class="btn btn-secondary btn-compact" data-stop-tour="true">
        Stop
      </button>
    `;
  }
  const completed = getCompletedCount(state.stepResults);
  const label = completed === MISSION_STEPS.length ? "All 15 Complete ✓" : completed > 0 ? "Continue Run" : "Run All 15";
  return `
    <button type="button" id="btn-run-all-${slot}" class="btn btn-secondary btn-compact" data-run-all-tour="true"${runTestId} ${
      state.busyAction && state.autoTourStatus !== "running" ? "disabled" : completed === MISSION_STEPS.length ? "disabled" : ""
    }>
      ${escapeHtml(label)}
    </button>
  `;
}

function renderGalleryIndexItemsHtml(state, activeId, { prefix = "rail" } = {}) {
  return MISSION_CHAPTERS.map((ch) => {
    const steps = MISSION_STEPS.filter((s) => s.chapterId === ch.id);
    const itemsHtml = steps
      .map((step) => {
        const st = getStepStatus(step, state.stepResults, state.session);
        const res = state.stepResults?.[step.id] ?? null;
        const isCurrent = activeId === step.id;
        const glyph = statusGlyph(st);
        const a11yStatus = statusAccessibleLabel(st);
        const verified = isStepCompleted(state.stepResults, step.id);
        const num = String(step.number).padStart(2, "0");
        return `
          <li>
            <button
              type="button"
              class="rail-item"
              data-select-exhibit="${step.id}"
              data-testid="${prefix}-step-${step.id}"
              data-step-id="${step.id}"
              data-step-kind="${escapeHtml(step.kind)}"
              data-step-status="${st}"
              data-step-verified="${String(verified)}"
              ${res?.txHash ? `data-tx-hash="${escapeHtml(res.txHash)}"` : ""}
              ${res?.observedErrorCode != null ? `data-observed-error="${escapeHtml(String(res.observedErrorCode))}"` : ""}
              ${isCurrent ? 'aria-current="step"' : ""}
            >
              <span class="rail-num num">${num}</span>
              <span class="rail-label">${escapeHtml(step.railLabel)}<span class="visually-hidden"> — ${escapeHtml(a11yStatus)}</span></span>
              <span class="rail-glyph rail-glyph-${st}" aria-hidden="true">${glyph}</span>
            </button>
          </li>
        `;
      })
      .join("");
    return `
      <div class="rail-act">
        <div class="rail-act-label">${escapeHtml(`${ch.phase}. ${ch.shortLabel}`)}</div>
        <ul class="rail-list">${itemsHtml}</ul>
      </div>
    `;
  }).join("");
}

function renderArrivalPlinthHtml(state) {
  const isBooting = state.busyAction === "launch" || state.autoTourStatus === "running";
  return `
    <section class="showroom-plinth arrival-plinth" aria-labelledby="arrival-heading">
      <div class="arrival-eyebrow-row">
        <span class="placard-label">Stellar Protocol 30</span>
        <button type="button" class="inline-jump-link" data-jump-mode="proofs">
          Pinned proofs ↗
        </button>
      </div>

      <div class="arrival-copy">
        <h1 id="arrival-heading" tabindex="-1" class="display-title">
          Post-quantum omnibus treasury on Stellar Protocol 30
        </h1>
        <p class="editorial-lead">
          Classic Stellar accounts lock XLM reserves for every user. <code>mux204</code> is a
          39,753-byte Soroban contract that receives deposits across unlimited zero-rent
          <code>W...</code> sub-accounts and authorizes payouts with native NIST FIPS 204
          <code>ML-DSA</code> inside <code>__check_auth</code>.
        </p>
      </div>

      ${
        isBooting && state.launchMessage
          ? `
            <div class="artifact-well calibration-readout">
              <span class="placard-label">Deploying Testnet Vault</span>
              <p class="calibration-line num">${escapeHtml(state.launchMessage)}</p>
              ${renderPipelineBeatsHtml(state.stageTrace)}
            </div>
          `
          : `
            <dl class="arrival-specs" aria-label="Verified Protocol 30 metrics">
              <div>
                <dt class="placard-label">ML-DSA-65 host verify</dt>
                <dd class="spec-figure num">2.54M CPU</dd>
                <span class="specimen-sub">vs. 3.00M for secp256r1 (~5.19M full tx)</span>
              </div>
              <div>
                <dt class="placard-label">ML-DSA-44 fee delta</dt>
                <dd class="spec-figure num">+0.00054 XLM</dd>
                <span class="specimen-sub">over classical Ed25519 operator</span>
              </div>
              <div>
                <dt class="placard-label">Cold key storage</dt>
                <dd class="spec-figure num">81× smaller</dd>
                <span class="specimen-sub">2,592 B ML-DSA-87 key hashed to 32 B</span>
              </div>
            </dl>
          `
      }

      <div class="arrival-actions">
        <button
          type="button"
          id="btn-arrival-run-all"
          class="btn btn-primary btn-flagship"
          data-run-all-tour="true"
          data-testid="btn-run-all"
          ${isBooting ? "disabled" : ""}
        >
          ${isBooting ? "Running Testnet Verification…" : "Run All 15 Tests"}
        </button>
        <button
          type="button"
          id="btn-arrival-manual"
          class="btn btn-secondary"
        >
          Run Step by Step
        </button>
        <button
          type="button"
          class="btn btn-secondary"
          data-jump-mode="proofs"
        >
          Inspect Pinned Proofs
        </button>
      </div>

      <p class="arrival-footnote">
        Runs 15 live Testnet transactions and security checks (~2 minutes). Temporary keys stay in browser RAM; no wallet extension is required.
      </p>

      <details class="spec-details arrival-glossary">
        <summary>New to Stellar Protocol 30? Four concepts explained</summary>
        <dl class="spec-grid">
          <div>
            <dt>W... Address (CAP-0084)</dt>
            <dd>Virtual deposit address encoding a vault contract ID plus a 64-bit customer ID (<code>mux_id</code>) with 0 XLM per-user reserve.</dd>
          </div>
          <div>
            <dt>Token Contract (SAC) &amp; CAP-0067</dt>
            <dd>Stellar's standardized token contract wrapper for XLM, USDC, and issued assets, emitting deposit events filtered by an allowlist.</dd>
          </div>
          <div>
            <dt>ML-DSA &amp; __check_auth (CAP-0087)</dt>
            <dd>NIST FIPS 204 post-quantum signatures verified natively in Soroban: <code>ML-DSA-44</code> (capped operator), <code>ML-DSA-65</code> (sovereign), and <code>ML-DSA-87</code> (cold recovery).</dd>
          </div>
          <div>
            <dt>Enforcing Simulation &amp; CAP-0088</dt>
            <dd>Two-pass simulation runs real on-chain signature checks before spending XLM fees, paired with millisecond ledger close timestamps.</dd>
          </div>
        </dl>
      </details>

      ${state.session ? renderPlinthTelemetryFooterHtml(state.session) : renderPinnedAnchorStripHtml()}
    </section>
  `;
}

function renderFocusedExhibitPlinthHtml(state, step) {
  const chapter = MISSION_CHAPTERS.find((c) => c.id === step.chapterId);
  const res = state.stepResults?.[step.id] ?? null;
  const st = getStepStatus(step, state.stepResults, state.session);
  const lockReason = getStepLockReason(step, state.stepResults, state.session);
  const completed = isStepCompleted(state.stepResults, step.id);
  const busyHere = state.busyAction === `mission-${step.id}` || (step.id === "S01" && state.busyAction === "launch");
  const isDisabled = Boolean(state.busyAction) || (Boolean(lockReason) && !completed);
  const idx = MISSION_STEPS.findIndex((s) => s.id === step.id);
  const prevStep = idx > 0 ? MISSION_STEPS[idx - 1] : null;
  const nextStep = idx < MISSION_STEPS.length - 1 ? MISSION_STEPS[idx + 1] : null;
  const doneCount = getCompletedCount(state.stepResults);
  const isChapterStart = !prevStep || prevStep.chapterId !== step.chapterId;

  const btnClass = step.dangerCta && !completed ? "btn btn-danger btn-flagship" : completed ? "btn btn-secondary" : "btn btn-primary btn-flagship";
  const actionLabel = busyHere
    ? `Running Step ${String(step.number).padStart(2, "0")}…`
    : completed
      ? step.irreversible
        ? "Verified On-Chain ✓"
        : `Re-Verify: ${step.ctaLabel}`
      : step.ctaLabel;
  const disableBtn = isDisabled || (completed && step.irreversible && step.id !== "S01");

  const artifactHtml =
    step.exhibitType === "w-codec"
      ? renderInlineCodecHtml(state)
      : renderExhibitArtifactHtml(step, { session: state.session, stepResults: state.stepResults });

  const finaleBanner =
    doneCount === MISSION_STEPS.length
      ? `
        <div class="finale-seal" role="status">
          <div>
            <span class="placard-label">Verification Complete</span>
            <strong>All 15 Protocol 30 checks passed on Testnet</strong>
          </div>
          <button type="button" class="btn btn-primary" data-open-report="true">
            Download Report (.json)
          </button>
        </div>
      `
      : "";

  const chapterBanner =
    isChapterStart && chapter
      ? `
        <div class="chapter-context-strip">
          <span class="placard-label">${escapeHtml(`Section ${chapter.phase}: ${chapter.title}`)}</span>
          <p class="diff-caption">${escapeHtml(chapter.why)}</p>
        </div>
      `
      : "";

  const inlinePauseBtn =
    state.autoTourStatus === "running"
      ? `<button type="button" id="btn-pause-tour-plinth" class="btn btn-secondary btn-compact" data-pause-tour="true" data-testid="btn-pause-suite">Pause</button>`
      : "";

  return `
    <section
      class="showroom-plinth"
      id="mission-step-${step.id}"
      aria-labelledby="plinth-heading"
      data-testid="step-${step.id}"
      data-step-id="${step.id}"
      data-step-phase="${step.phase}"
      data-step-kind="${escapeHtml(step.kind)}"
      data-step-status="${st}"
      ${step.expectedErrorCode != null ? `data-expected-error="${step.expectedErrorCode}"` : ""}
      ${res?.txHash ? `data-tx-hash="${escapeHtml(res.txHash)}"` : ""}
      ${res?.observedErrorCode != null ? `data-observed-error="${escapeHtml(String(res.observedErrorCode))}"` : ""}
    >
      ${finaleBanner}
      ${chapterBanner}

      <div class="plinth-top-row">
        <span class="placard-label">
          Step ${String(step.number).padStart(2, "0")} of 15 (${escapeHtml(step.spec.cap)})
        </span>
        <div class="btn-cluster">
          ${inlinePauseBtn}
          ${statusBadgeHtml(st)}
        </div>
      </div>

      <div class="plinth-placard">
        <h1 id="plinth-heading" tabindex="-1" class="exhibit-title">${escapeHtml(step.title)}</h1>
        <p class="editorial-lead">${escapeHtml(step.why)}</p>
        ${step.verifyCue ? `<p class="verify-cue-line"><strong>How to verify:</strong> ${escapeHtml(step.verifyCue)}</p>` : ""}
        <details class="spec-details">
          <summary>Contract Call Details</summary>
          <dl class="spec-grid">
            <div><dt>Method</dt><dd><code>${escapeHtml(step.spec.method)}</code></dd></div>
            <div><dt>Authorization</dt><dd>${escapeHtml(step.spec.auth)}</dd></div>
            <div><dt>Expected Result</dt><dd>${escapeHtml(step.spec.expected)}</dd></div>
          </dl>
        </details>
      </div>

      ${artifactHtml}

      ${
        state.autoTourStatus === "running" || state.autoTourStatus === "paused" || (busyHere && state.stageTrace.length > 0)
          ? renderPipelineBeatsHtml(state.stageTrace)
          : ""
      }

      ${
        step.id === "S01" && state.busyAction === "launch" && state.launchMessage
          ? `<div class="artifact-well calibration-readout"><span class="placard-label">Deployment Progress</span><p class="calibration-line num">${escapeHtml(state.launchMessage)}</p></div>`
          : ""
      }

      <div class="plinth-action-stage">
        <div class="btn-cluster">
          <button
            type="button"
            class="${btnClass}"
            data-run-step="${step.id}"
            data-testid="btn-run-step-${step.id}"
            ${disableBtn ? "disabled" : ""}
            ${lockReason ? `aria-describedby="step-${step.id}-prereq"` : ""}
          >
            ${escapeHtml(actionLabel)}
          </button>
          ${
            step.id === "S01" && state.session && !state.busyAction
              ? `<button type="button" class="btn btn-secondary" data-run-step="S01">Deploy Fresh Vault</button>`
              : ""
          }
          ${
            completed && nextStep
              ? `<button type="button" class="btn btn-secondary" data-select-exhibit="${nextStep.id}">Next: Step ${String(nextStep.number).padStart(2, "0")} →</button>`
              : ""
          }
        </div>
        ${
          lockReason && !completed
            ? `<p id="step-${step.id}-prereq" class="prereq-note">${escapeHtml(lockReason)}</p>`
            : ""
        }
      </div>

      ${renderProofStripHtml(step, res)}

      <nav class="plinth-nav" aria-label="Step navigation">
        <button type="button" class="btn-detent" ${prevStep ? `data-select-exhibit="${prevStep.id}"` : `data-select-exhibit="welcome"`}>
          ← ${prevStep ? `Step ${String(prevStep.number).padStart(2, "0")}` : "Overview"}
        </button>
        <span class="placard-label num">${String(step.number).padStart(2, "0")} / 15</span>
        <button type="button" class="btn-detent" ${nextStep ? `data-select-exhibit="${nextStep.id}"` : "disabled"}>
          ${nextStep ? `Step ${String(nextStep.number).padStart(2, "0")} →` : "Last Step"}
        </button>
      </nav>

      ${renderPlinthTelemetryFooterHtml(state.session)}
    </section>
  `;
}

function renderAuditSheetHtml(state) {
  const doneCount = getCompletedCount(state.stepResults);
  const rowsHtml = MISSION_STEPS.map((step) => {
    const res = state.stepResults?.[step.id] ?? null;
    const st = getStepStatus(step, state.stepResults, state.session);
    const lockReason = getStepLockReason(step, state.stepResults, state.session);
    const completed = isStepCompleted(state.stepResults, step.id);
    const busyHere = state.busyAction === `mission-${step.id}` || (step.id === "S01" && state.busyAction === "launch");
    const disableBtn = Boolean(state.busyAction) || (Boolean(lockReason) && !completed) || (completed && step.irreversible && step.id !== "S01");

    const inlineProofParts = [];
    if (step.id === "S15") {
      inlineProofParts.push(renderInlineCodecHtml(state));
    }
    if (step.id === "S03" && res?.spoofResult) {
      inlineProofParts.push(renderSpoofGateHtml(res.spoofResult));
    }
    if (res) {
      inlineProofParts.push(renderProofStripHtml(step, res));
    }
    if (res?.diffData) {
      inlineProofParts.push(renderSplitDiffBoxHtml(res.diffData));
    }
    const inlineProof = inlineProofParts.join("");

    return `
      <article
        id="audit-step-${step.id}"
        class="audit-row"
        data-testid="step-${step.id}"
        data-step-id="${step.id}"
        data-step-phase="${step.phase}"
        data-step-kind="${escapeHtml(step.kind)}"
        data-step-status="${st}"
        ${step.expectedErrorCode != null ? `data-expected-error="${step.expectedErrorCode}"` : ""}
        ${res?.txHash ? `data-tx-hash="${escapeHtml(res.txHash)}"` : ""}
        ${res?.observedErrorCode != null ? `data-observed-error="${escapeHtml(String(res.observedErrorCode))}"` : ""}
      >
        <div class="audit-row-top">
          <div class="audit-row-head">
            <span class="placard-label num">Step ${String(step.number).padStart(2, "0")}</span>
            <h2 class="audit-title">${escapeHtml(step.title)}</h2>
          </div>
          <div class="audit-row-actions">
            ${statusBadgeHtml(st)}
            <button
              type="button"
              class="btn ${st === "ready" && step.id === getActiveRecommendedStepId(state.stepResults, state.session) ? "btn-primary" : "btn-secondary"} btn-compact"
              data-run-step="${step.id}"
              data-testid="btn-run-step-${step.id}"
              ${disableBtn ? "disabled" : ""}
              ${lockReason ? `aria-describedby="audit-${step.id}-prereq"` : ""}
            >
              ${busyHere ? "Running…" : completed ? (step.irreversible && step.id !== "S01" ? "Done ✓" : "Re-Verify") : "Run"}
            </button>
          </div>
        </div>
        <p class="diff-caption">${escapeHtml(step.why)}</p>
        ${step.verifyCue ? `<p class="verify-cue-line"><strong>How to verify:</strong> ${escapeHtml(step.verifyCue)}</p>` : ""}
        ${lockReason && !completed ? `<p id="audit-${step.id}-prereq" class="prereq-note">${escapeHtml(lockReason)}</p>` : ""}
        ${inlineProof}
      </article>
    `;
  }).join("");

  return `
    <section class="audit-sheet-surface" aria-labelledby="audit-sheet-heading">
      <div class="plinth-top-row">
        <div>
          <span class="placard-label">Protocol 30 Testnet Suite</span>
          <h1 id="audit-sheet-heading" class="exhibit-title">Verification Checklist (${doneCount} / 15)</h1>
        </div>
        <div class="btn-cluster">
          ${renderAutoTourControlsHtml(state, "audit", { isPrimarySlot: true })}
          <button type="button" class="btn btn-secondary btn-compact" data-open-report="true">Export JSON</button>
        </div>
      </div>

      <div class="audit-list">
        ${rowsHtml}
      </div>

      ${renderPlinthTelemetryFooterHtml(state.session)}
    </section>
  `;
}

export function renderShowroomHtml(state, safeReportJson) {
  const doneCount = getCompletedCount(state.stepResults);
  const allDone = doneCount === MISSION_STEPS.length;
  const activeStep =
    state.activeExhibitId && state.activeExhibitId !== "welcome"
      ? MISSION_STEP_MAP.get(state.activeExhibitId) ?? MISSION_STEPS[0]
      : null;
  const mobileLabel = activeStep
    ? `Step ${String(activeStep.number).padStart(2, "0")} / 15 · ${activeStep.railLabel}`
    : "Overview (15 Protocol 30 Steps)";

  const stageHtml =
    state.demoView === "audit"
      ? renderAuditSheetHtml(state)
      : activeStep
        ? renderFocusedExhibitPlinthHtml(state, activeStep)
        : renderArrivalPlinthHtml(state);

  const railPrimarySlot = false;

  return `
    <div class="mobile-scrubber" aria-label="Mobile step navigation">
      <button type="button" class="btn-detent mobile-scrubber-btn" id="btn-open-mobile-index">
        <span>${escapeHtml(mobileLabel)}</span>
        <span class="num">${doneCount}/15 ▾</span>
      </button>
      <progress
        class="rail-progress"
        value="${doneCount}"
        max="${MISSION_STEPS.length}"
        data-complete="${String(allDone)}"
        aria-label="Verification progress"
      ></progress>
    </div>

    <div class="showroom-grid">
      <aside class="exhibit-rail" aria-label="Test steps">
        <div class="rail-scorecard" data-testid="judge-scorecard" data-verified="${doneCount}" data-total="${MISSION_STEPS.length}">
          <div class="rail-score-top">
            <span class="placard-label">Test Steps</span>
            <span class="num rail-score-val">${doneCount} / ${MISSION_STEPS.length}</span>
          </div>
          <progress
            class="rail-progress"
            value="${doneCount}"
            max="${MISSION_STEPS.length}"
            data-complete="${String(allDone)}"
            aria-label="Completed checks count"
          ></progress>
          <div class="rail-view-switch" role="group" aria-label="Display layout">
            <button
              type="button"
              class="rail-view-btn"
              data-set-demo-view="focus"
              aria-pressed="${String(state.demoView !== "audit")}"
            >
              Step View
            </button>
            <button
              type="button"
              class="rail-view-btn"
              data-set-demo-view="audit"
              data-testid="toggle-audit-sheet"
              aria-pressed="${String(state.demoView === "audit")}"
            >
              Checklist (15)
            </button>
          </div>
        </div>

        <nav class="rail-nav" aria-label="Protocol 30 verification steps">
          ${renderGalleryIndexItemsHtml(state, activeStep?.id ?? "welcome", { prefix: "rail" })}
        </nav>

        <div class="rail-footer-actions">
          ${renderAutoTourControlsHtml(state, "rail", {
            isPrimarySlot: railPrimarySlot || (state.demoView !== "audit" && Boolean(activeStep) && state.autoTourStatus !== "running"),
          })}
          <button type="button" class="btn btn-secondary btn-compact" data-testid="btn-export-report" data-open-report="true">
            JSON Report
          </button>
        </div>
      </aside>

      <div class="showroom-stage">
        ${stageHtml}
        <pre id="mux204-verification-json-inline" data-mux204-report hidden>${escapeHtml(safeReportJson)}</pre>
      </div>
    </div>
  `;
}

export function renderMobileIndexDrawerContentHtml(state) {
  const activeStepId = state.activeExhibitId || "welcome";
  return `
    <div class="mobile-drawer-body">
      <div class="rail-view-switch" role="group" aria-label="Display layout">
        <button type="button" class="rail-view-btn" data-set-demo-view="focus" aria-pressed="${String(state.demoView !== "audit")}">Step View</button>
        <button type="button" class="rail-view-btn" data-set-demo-view="audit" aria-pressed="${String(state.demoView === "audit")}">Checklist (15)</button>
      </div>
      <div class="btn-cluster">
        ${renderAutoTourControlsHtml(state, "drawer", { isPrimarySlot: false })}
        <button type="button" class="btn btn-secondary btn-compact" data-open-report="true">Report JSON</button>
      </div>
      ${renderGalleryIndexItemsHtml(state, activeStepId, { prefix: "drawer" })}
    </div>
  `;
}

export { PINNED_WASM_BYTES };
