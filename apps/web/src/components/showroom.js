import { encodeMuxedContractAddress } from "@mux204/sdk";
import { MAX_TX_BYTES, MAX_TX_CPU, PINNED_WASM_BYTES, explorerContractUrl, explorerTxUrl } from "../lib/constants.js";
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
import { renderExhibitArtifactHtml, renderTitaniumKeycardHtml } from "./exhibits.js";

function statusGlyph(status) {
  if (status === "passed") return "✓";
  if (status === "verified-blocked") return "✓";
  if (status === "running") return "◆";
  if (status === "failed") return "!";
  if (status === "ready") return "●";
  return "○";
}

function statusBadgeHtml(status) {
  if (status === "passed") return `<span class="badge badge-emerald">✓ Verified On-Chain</span>`;
  if (status === "verified-blocked") return `<span class="badge badge-defense">✓ Blocked (Verified)</span>`;
  if (status === "running") return `<span class="badge badge-amber">◆ Executing…</span>`;
  if (status === "failed") return `<span class="badge badge-crimson">! Retry Needed</span>`;
  if (status === "ready") return `<span class="badge badge-neutral">● Ready</span>`;
  return `<span class="badge badge-neutral">○ Locked</span>`;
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
        ${renderTitaniumKeycardHtml(wVal.trim(), { label: "DECODED CAP-0084 ANATOMY" })}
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
                 <span class="placard-label">ENCODED W... ADDRESS</span>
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
    metrics.push(`ms ${result.closeTimeMs}`);
  }

  return `
    <div class="plinth-proof-strip" data-step-proof="${escapeHtml(step.id)}">
      <div class="proof-links-row">
        ${
          result.txHash
            ? `<a href="${explorerTxUrl(result.txHash, "testnet")}" target="_blank" rel="noopener noreferrer" class="proof-link num" aria-label="View transaction on StellarExpert">StellarExpert ↗ ${escapeHtml(shortStr(result.txHash, 8, 8))}</a>`
            : result.status === "verified-blocked"
              ? `<span class="num proof-meta">Simulated in Pass-2 enforce (0 gas spent)</span>`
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

function renderPlinthTelemetryFooterHtml(session) {
  const st = session?.state ?? null;
  const vaultText = session ? shortStr(session.vaultContractId, 6, 6) : "Not deployed";
  const postureText = st ? (st.pqOnlyMode ? `PQ-ONLY · E${st.signerEpoch}` : `HYBRID · E${st.signerEpoch}`) : "Awaiting boot";
  const subText = st ? `${formatStroops(st.subXlm1042)} XLM · ${formatStroops(st.subTusd1042)} TUSD` : "0 XLM · 0 TUSD";
  const solvencyText = st
    ? st.xlmDelta === 0n && st.tusdDelta === 0n
      ? "✓ 1:1 EXACT"
      : `Δ ${formatStroops(st.xlmDelta)}`
    : "—";

  return `
    <dl class="plinth-telemetry" aria-label="Live vault telemetry">
      <div>
        <dt class="placard-label">VAULT</dt>
        <dd class="num">${
          session
            ? `<a href="${explorerContractUrl(session.vaultContractId, "testnet")}" target="_blank" rel="noopener noreferrer">${escapeHtml(vaultText)} ↗</a>`
            : escapeHtml(vaultText)
        }</dd>
      </div>
      <div>
        <dt class="placard-label">POSTURE</dt>
        <dd class="num">${escapeHtml(postureText)}</dd>
      </div>
      <div>
        <dt class="placard-label">SUB #1042</dt>
        <dd class="num">${escapeHtml(subText)}</dd>
      </div>
      <div>
        <dt class="placard-label">SOLVENCY</dt>
        <dd class="num ${st && st.xlmDelta === 0n && st.tusdDelta === 0n ? "text-emerald" : ""}">${escapeHtml(solvencyText)}</dd>
      </div>
    </dl>
  `;
}

function renderPipelineBeatsHtml(stageTrace) {
  if (!stageTrace || stageTrace.length === 0) return "";
  return `
    <div class="pipeline-beats" aria-live="polite">
      ${stageTrace
        .map((item, idx) => {
          const label = typeof item === "string" ? item : item?.label ?? "";
          const tone = typeof item === "object" ? item?.tone : null;
          const cls =
            tone === "blocked"
              ? "beat-pill beat-pill-defense"
              : idx === stageTrace.length - 1
                ? "beat-pill beat-pill-active"
                : "beat-pill";
          return `<span class="${cls}">${escapeHtml(label)}</span>`;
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
        Pause Tour
      </button>
      <button type="button" id="btn-stop-tour-${slot}" class="btn btn-secondary btn-compact" data-stop-tour="true">
        Stop
      </button>
    `;
  }
  if (status === "paused") {
    return `
      <button type="button" id="btn-resume-tour-${slot}" class="btn btn-secondary btn-compact" data-run-all-tour="true"${runTestId}>
        Resume Tour
      </button>
      <button type="button" id="btn-stop-tour-${slot}" class="btn btn-secondary btn-compact" data-stop-tour="true">
        Stop
      </button>
    `;
  }
  const completed = getCompletedCount(state.stepResults);
  const label = completed === MISSION_STEPS.length ? "Tour Complete ✓" : completed > 0 ? "Continue Auto-Tour" : "Run All 15";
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
        const num = String(step.number).padStart(2, "0");
        return `
          <li>
            <button
              type="button"
              class="rail-item"
              data-select-exhibit="${step.id}"
              data-testid="${prefix}-step-${step.id}"
              data-step-id="${step.id}"
              data-step-status="${st}"
              ${res?.txHash ? `data-tx-hash="${escapeHtml(res.txHash)}"` : ""}
              ${res?.observedErrorCode != null ? `data-observed-error="${escapeHtml(String(res.observedErrorCode))}"` : ""}
              ${isCurrent ? 'aria-current="step"' : ""}
            >
              <span class="rail-num num">${num}</span>
              <span class="rail-label">${escapeHtml(step.railLabel)}</span>
              <span class="rail-glyph rail-glyph-${st}" aria-hidden="true">${glyph}</span>
            </button>
          </li>
        `;
      })
      .join("");
    return `
      <div class="rail-act">
        <div class="rail-act-label">${escapeHtml(ch.roman)} · ${escapeHtml(ch.shortLabel)}</div>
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
        <span class="placard-label">STELLAR PROTOCOL 30 · NIST FIPS 204</span>
        <button type="button" class="inline-jump-link" data-jump-mode="proofs">
          Pinned proofs ↗
        </button>
      </div>

      <div class="arrival-copy">
        <h1 id="arrival-heading" tabindex="-1" class="display-title">
          Post-quantum treasury.<br />Zero-rent sub-accounts.
        </h1>
        <p class="editorial-lead">
          One 39.7 KB Soroban vault. Unlimited <code>W...</code> addresses in. Native <code>ML-DSA</code> out.
        </p>
      </div>

      ${
        isBooting && state.launchMessage
          ? `
            <div class="artifact-well calibration-readout" aria-live="polite">
              <span class="placard-label">CALIBRATING EPHEMERAL TESTNET VAULT</span>
              <p class="calibration-line num">${escapeHtml(state.launchMessage)}</p>
              ${renderPipelineBeatsHtml(state.stageTrace)}
            </div>
          `
          : `
            <dl class="arrival-specs" aria-label="Protocol 30 verified metrics">
              <div>
                <dt class="placard-label">ISOLATED ML-DSA-65 HOST VERIFY</dt>
                <dd class="spec-figure num">2.54M</dd>
                <span class="specimen-sub">vs. 3.00M secp256r1 (~5.19M full tx)</span>
              </div>
              <div>
                <dt class="placard-label">PQ OPERATOR DELTA</dt>
                <dd class="spec-figure num">+0.00054</dd>
                <span class="specimen-sub">XLM vs. classical Ed25519</span>
              </div>
              <div>
                <dt class="placard-label">COLD KEY COMPRESSION</dt>
                <dd class="spec-figure num">81×</dd>
                <span class="specimen-sub">2,592 B → 32 B SHA-256 hash</span>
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
          ${isBooting ? "Calibrating Live Testnet Tour…" : "Begin Live Proof Tour"}
        </button>
        <button
          type="button"
          id="btn-arrival-manual"
          class="btn btn-secondary"
        >
          Step through manually
        </button>
      </div>

      <p class="arrival-footnote">
        15 live Protocol 30 Testnet proofs · ~90 seconds · keys held strictly in browser RAM · zero wallet required
      </p>

      ${renderPlinthTelemetryFooterHtml(state.session)}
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

  const btnClass = step.dangerCta && !completed ? "btn btn-danger btn-flagship" : completed ? "btn btn-secondary" : "btn btn-primary btn-flagship";
  const actionLabel = busyHere
    ? `Executing Exhibit ${String(step.number).padStart(2, "0")}…`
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
            <span class="placard-label">SHOWROOM SEAL COMPLETE</span>
            <strong>15 / 15 Proofs Verified on Stellar Protocol 30</strong>
          </div>
          <button type="button" class="btn btn-primary" data-open-report="true">
            Download Proof Bundle (.json)
          </button>
        </div>
      `
      : "";

  return `
    <section
      class="showroom-plinth"
      id="mission-step-${step.id}"
      aria-labelledby="plinth-heading"
      data-testid="step-${step.id}"
      data-step-id="${step.id}"
      data-step-phase="${step.phase}"
      data-step-status="${st}"
      ${step.expectedErrorCode != null ? `data-expected-error="${step.expectedErrorCode}"` : ""}
      ${res?.txHash ? `data-tx-hash="${escapeHtml(res.txHash)}"` : ""}
      ${res?.observedErrorCode != null ? `data-observed-error="${escapeHtml(String(res.observedErrorCode))}"` : ""}
    >
      ${finaleBanner}

      <div class="plinth-top-row">
        <span class="placard-label">
          ACT ${escapeHtml(chapter?.roman ?? "")} · EXHIBIT ${String(step.number).padStart(2, "0")} OF 15 · ${escapeHtml(step.spec.cap)}
        </span>
        ${statusBadgeHtml(st)}
      </div>

      <div class="plinth-placard">
        <h1 id="plinth-heading" tabindex="-1" class="exhibit-title">${escapeHtml(step.title)}</h1>
        <p class="editorial-lead">${escapeHtml(step.why)}</p>
        <details class="spec-details">
          <summary>Technical Specification &amp; On-Chain Method</summary>
          <dl class="spec-grid">
            <div><dt>Method</dt><dd><code>${escapeHtml(step.spec.method)}</code></dd></div>
            <div><dt>Authorization</dt><dd>${escapeHtml(step.spec.auth)}</dd></div>
            <div><dt>Expected Proof</dt><dd>${escapeHtml(step.spec.expected)}</dd></div>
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
          ? `<div class="artifact-well calibration-readout" aria-live="polite"><span class="placard-label">LIVE BOOT TRACE</span><p class="calibration-line num">${escapeHtml(state.launchMessage)}</p></div>`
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
              ? `<button type="button" class="btn btn-secondary" data-select-exhibit="${nextStep.id}">Next: Exhibit ${String(nextStep.number).padStart(2, "0")} →</button>`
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

      <nav class="plinth-nav" aria-label="Exhibit navigation">
        <button type="button" class="btn-detent" ${prevStep ? `data-select-exhibit="${prevStep.id}"` : `data-select-exhibit="welcome"`}>
          ← ${prevStep ? `Exhibit ${String(prevStep.number).padStart(2, "0")}` : "Overview"}
        </button>
        <span class="placard-label num">${String(step.number).padStart(2, "0")} / 15</span>
        <button type="button" class="btn-detent" ${nextStep ? `data-select-exhibit="${nextStep.id}"` : "disabled"}>
          ${nextStep ? `Exhibit ${String(nextStep.number).padStart(2, "0")} →` : "End of Tour"}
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

    const inlineProof = res?.diffData
      ? renderSplitDiffBoxHtml(res.diffData)
      : step.id === "S15"
        ? renderInlineCodecHtml(state)
        : renderProofStripHtml(step, res);

    return `
      <article
        id="audit-step-${step.id}"
        class="audit-row"
        data-testid="step-${step.id}"
        data-step-id="${step.id}"
        data-step-phase="${step.phase}"
        data-step-status="${st}"
        ${step.expectedErrorCode != null ? `data-expected-error="${step.expectedErrorCode}"` : ""}
        ${res?.txHash ? `data-tx-hash="${escapeHtml(res.txHash)}"` : ""}
        ${res?.observedErrorCode != null ? `data-observed-error="${escapeHtml(String(res.observedErrorCode))}"` : ""}
      >
        <div class="audit-row-top">
          <div class="audit-row-head">
            <span class="placard-label num">EX ${String(step.number).padStart(2, "0")}</span>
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
        ${lockReason && !completed ? `<p id="audit-${step.id}-prereq" class="prereq-note">${escapeHtml(lockReason)}</p>` : ""}
        ${inlineProof}
      </article>
    `;
  }).join("");

  return `
    <section class="audit-sheet-surface" aria-labelledby="audit-sheet-heading">
      <div class="plinth-top-row">
        <div>
          <span class="placard-label">FULL VERIFICATION CHECKLIST · ALL 15 PROTOCOL 30 EXHIBITS</span>
          <h1 id="audit-sheet-heading" class="exhibit-title">Deterministic Verification Ledger (${doneCount} / 15)</h1>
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
    ? `Exhibit ${String(activeStep.number).padStart(2, "0")} / 15 · ${activeStep.railLabel}`
    : "Overview · 15 Protocol 30 Exhibits";

  const stageHtml =
    state.demoView === "audit"
      ? renderAuditSheetHtml(state)
      : activeStep
        ? renderFocusedExhibitPlinthHtml(state, activeStep)
        : renderArrivalPlinthHtml(state);

  return `
    <div class="mobile-scrubber" aria-label="Mobile exhibit navigation">
      <button type="button" class="btn-detent mobile-scrubber-btn" id="btn-open-mobile-index">
        <span>${escapeHtml(mobileLabel)}</span>
        <span class="num">${doneCount}/15 ▾</span>
      </button>
      <progress
        class="rail-progress"
        value="${doneCount}"
        max="${MISSION_STEPS.length}"
        data-complete="${String(allDone)}"
        aria-label="Mission verification progress"
      ></progress>
    </div>

    <div class="showroom-grid">
      <aside class="exhibit-rail" aria-label="Exhibit index">
        <div class="rail-scorecard" data-testid="judge-scorecard" data-verified="${doneCount}" data-total="${MISSION_STEPS.length}">
          <div class="rail-score-top">
            <span class="placard-label">EXHIBIT INDEX</span>
            <span class="num rail-score-val">${doneCount} / ${MISSION_STEPS.length}</span>
          </div>
          <progress
            class="rail-progress"
            value="${doneCount}"
            max="${MISSION_STEPS.length}"
            data-complete="${String(allDone)}"
            aria-label="Verified proofs count"
          ></progress>
          <div class="rail-view-switch" role="group" aria-label="Display layout">
            <button
              type="button"
              class="rail-view-btn"
              data-set-demo-view="focus"
              aria-pressed="${String(state.demoView !== "audit")}"
            >
              Showroom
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

        <nav class="rail-nav" aria-label="Protocol 30 exhibits">
          ${renderGalleryIndexItemsHtml(state, activeStep?.id ?? "welcome", { prefix: "rail" })}
        </nav>

        <div class="rail-footer-actions">
          ${renderAutoTourControlsHtml(state, "rail", {
            isPrimarySlot: state.demoView !== "audit" && Boolean(activeStep),
          })}
          <button type="button" class="btn btn-secondary btn-compact" data-testid="btn-export-report" data-open-report="true">
            JSON Report
          </button>
        </div>
      </aside>

      <div class="showroom-stage">
        ${stageHtml}

        <details id="verification-report-details" class="witness-drawer inline-report-drawer">
          <summary class="witness-summary">
            <span>Machine-Readable Verification Report (<code>mux204.verification-report.v1</code>)</span>
            <span class="placard-label">${doneCount}/15 RECORDED ▾</span>
          </summary>
          <div class="witness-hex-well">
            <div class="btn-cluster report-inline-actions">
              <button type="button" class="btn btn-secondary btn-compact" data-copy-report="true">Copy JSON</button>
              <button type="button" class="btn btn-secondary btn-compact" data-download-report="true">Download .json</button>
            </div>
            <pre id="mux204-verification-json-inline" class="diff-code hex-matrix" data-mux204-report>${escapeHtml(safeReportJson)}</pre>
          </div>
        </details>
      </div>
    </div>
  `;
}

export function renderMobileIndexDrawerContentHtml(state) {
  const activeStepId = state.activeExhibitId || "welcome";
  return `
    <div class="mobile-drawer-body">
      <div class="rail-view-switch" role="group" aria-label="Display layout">
        <button type="button" class="rail-view-btn" data-set-demo-view="focus" aria-pressed="${String(state.demoView !== "audit")}">Showroom</button>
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
