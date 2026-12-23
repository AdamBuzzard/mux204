import "@fontsource-variable/inter/standard.css";
import "@fontsource-variable/jetbrains-mono/wght.css";
import "./styles/main.css";

import { Networks, StrKey } from "@stellar/stellar-sdk";
import {
  decodeMuxedContractAddress,
  encodeMuxedContractAddress,
  predictVaultContractId,
} from "@mux204/sdk";
import { renderTitaniumKeycardHtml } from "./components/exhibits.js";
import {
  renderMobileIndexDrawerContentHtml,
  renderShowroomHtml,
} from "./components/showroom.js";
import { parseMuxIdList, renderVaultMonitorHtml } from "./components/vault-monitor.js";
import { renderWalletVaultHtml } from "./components/wallet-vault.js";
import {
  MAINNET_USDC_SAC_ID,
  MAINNET_XLM_SAC_ID,
  MAX_TX_BYTES,
  MAX_TX_CPU,
  PINNED_MAINNET_CANARY,
  PINNED_TUSD_SAC_ID,
  PINNED_VAULT_ID,
  PINNED_WASM_SHA256,
  PINNED_W_1042,
  TESTNET_USDC_SAC_ID,
  TESTNET_XLM_SAC_ID,
  explorerTxUrl,
} from "./lib/constants.js";
import {
  escapeHtml,
  formatInt,
  formatPct,
  formatStroops,
  formatStroopsPlain,
  formatWalletError,
  shortStr,
} from "./lib/format.js";
import {
  MISSION_STEPS,
  MISSION_STEP_MAP,
  getCompletedCount,
  getFailedCount,
  getStepLockReason,
  isStepCompleted,
  serializeSafeVerificationReport,
} from "./lib/mission-steps.js";
import {
  createMainnetServer,
  createTestnetServer,
  inspectAnyVaultSnapshot,
  launchEphemeralTreasury,
  readMainnetHealthSnapshot,
  readVaultMetricsSnapshot,
  refreshSessionState,
  resyncDeployerSequence,
  runClassicalEd25519OperatorPayout,
  runClawbackAndReconcile,
  runColdRecoveryMlDsa87,
  runDirectSacBypassAttack,
  runFakeSacSpoofCheck,
  runInternalSubTransfer,
  runOldEpochKeyAttack,
  runOperatorMlDsa44Payout,
  runSovereignMlDsa65Payout,
  runStep1DepositAndReconcile,
  runTimelockedUpgradeTest,
  runTriggerQDayLockdown,
  zeroizeSessionKeys,
} from "./lib/stellar-client.js";
import { transitionView } from "./lib/view-transition.js";
import { getWalletAdapter, isFramedUnsafe } from "./lib/wallet-adapters.js";
import {
  clearSavedPrfCredentialId,
  getSavedPrfCredentialId,
  isIpLiteralHost,
  registerPrfPasskey,
  unlockWithPrfPasskey,
} from "./lib/webauthn-prf.js";
import {
  checkVaultDeployedOnChain,
  getCanonicalSacs,
  getNetworkPassphrase,
  getWalletRpcServer,
  parseAmountToStroops,
  parseU64MuxId,
  verifyDerivedSuiteOnChain,
  walletActivatePqOnlyMode,
  walletDeployVault,
  walletDepositToW,
  walletExecuteColdRecovery,
  walletLookupPendingDepositByTxHash,
  walletReconcileDeposit,
  walletRegisterOperatorAndCaps,
  walletScanUnattributedDeposits,
  walletTransferSub,
  walletWithdraw,
} from "./lib/wallet-vault-ops.js";

const server = createTestnetServer();
const mainnetServer = createMainnetServer();
const WALLET_IDLE_MS = 5 * 60 * 1000;

let _walletSeqMap = new Map();
let _walletIdleTimer = null;
let _walletCountdownInterval = null;
let _autoTourPauseRequested = false;
let _autoTourStopRequested = false;

const appState = {
  topMode: "demo", // "demo" | "wallet" | "proofs"
  demoView: "focus", // "focus" | "audit"
  activeExhibitId: "welcome", // "welcome" | "S01".."S15"
  autoTourStatus: "idle", // "idle" | "running" | "paused" | "complete" | "error"
  stepResults: {},
  monitorMode: "testnet",
  pinnedSnapshot: null,
  mainnetHealth: null,
  mainnetCanarySnapshot: null,
  mainnetRefreshInFlight: false,
  inspectForm: {
    network: "mainnet",
    vaultId: "",
    muxIds: "1042, 2001",
    extraAsset: "",
    extraSymbol: "",
  },
  inspectSnapshot: null,
  inspectError: null,
  inspectLoading: false,
  session: null,
  busyAction: null,
  launchMessage: "",
  inspectorWInput: PINNED_W_1042,
  inspectorContractInput: PINNED_VAULT_ID,
  inspectorMuxIdInput: "1042",
  receipts: [],
  stageTrace: [],
  pinnedRefreshInFlight: false,
};

// Wallet Mode keeps derived PQ secrets strictly inside this module closure (never on window or storage).
const walletState = {
  isFramed: isFramedUnsafe(),
  network: "testnet",
  vaultSlot: 0,
  adapterId: null,
  adapterName: "",
  walletAddress: "",
  walletRpcUrl: null,
  walletMismatchMsg: null,
  predictedVaultId: "",
  snapshot: null,
  snapshotError: null,
  snapshotLoading: false,
  suite: null,
  keyCheck: null,
  busy: null,
  error: null,
  notice: null,
  autoLockedReason: null,
  lastUnlockedContext: "deploy",
  ramExpiresAt: 0,
  activeSubTab: "receive",
  moveSubMode: "withdraw",
  rpHost: typeof window !== "undefined" ? String(window.location.hostname || "") : "",
  rpIsIpLiteral: typeof window !== "undefined" ? isIpLiteralHost(window.location.hostname) : false,
  savedPrfCredId: "",
  passphraseFallbackOpen: false,
  coldHashDraft: "",
  opXlmPerTx: "5",
  opXlmDaily: "20",
  opUsdcPerTx: "5",
  opUsdcDaily: "20",
  receiveMuxId: "1042",
  depositAsset: "XLM",
  depositAmount: "0.50",
  pendingDeposits: [],
  depositsScanned: false,
  lookupTxHash: "",
  trackedMuxIds: ["1042", "2001"],
  xferFromMux: "1042",
  xferToMux: "2001",
  xferAsset: "XLM",
  xferAmount: "0.10",
  wdMux: "1042",
  wdAsset: "XLM",
  wdAmount: "0.10",
  wdSigner: "auto",
  wdTo: "",
  lockdownConfirm: "",
  recoverConfirm: "",
};

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function getSafeReportPayload() {
  try {
    return serializeSafeVerificationReport({
      network: "testnet",
      wasmSha256: PINNED_WASM_SHA256,
      session: appState.session,
      stepResults: appState.stepResults,
      pinnedTestnetVault: PINNED_VAULT_ID,
      pinnedMainnetCanary: PINNED_MAINNET_CANARY,
    });
  } catch (err) {
    return {
      report: null,
      json: JSON.stringify({ error: formatWalletError(err) }, null, 2),
    };
  }
}

function announceStatus(msg) {
  const el = document.getElementById("mux204-sr-status");
  if (!el || !msg) return;
  el.textContent = String(msg).replace(/\bS[A-Z2-7]{55}\b/g, "[REDACTED_SEED]");
}

function syncRootTelemetryAttributes() {
  const main = document.getElementById("main-content");
  if (!main) return;
  const doneCount = getCompletedCount(appState.stepResults);
  const failedCount = getFailedCount(appState.stepResults);
  const allVerified = doneCount === MISSION_STEPS.length;
  const effectiveSuiteStatus =
    appState.autoTourStatus === "running" || appState.autoTourStatus === "paused" || appState.autoTourStatus === "error"
      ? appState.autoTourStatus
      : allVerified && !appState.busyAction
        ? "complete"
        : "idle";
  const st = appState.session?.state ?? null;
  main.setAttribute("data-mux204-mode", appState.topMode);
  main.setAttribute("data-mux204-view", appState.demoView);
  main.setAttribute("data-mux204-active-step", appState.activeExhibitId || "welcome");
  main.setAttribute("data-mux204-busy", appState.busyAction || "idle");
  main.setAttribute("data-suite-status", effectiveSuiteStatus);
  main.setAttribute("data-suite-passed", String(doneCount));
  main.setAttribute("data-suite-failed", String(failedCount));
  main.setAttribute("data-suite-total", String(MISSION_STEPS.length));
  main.setAttribute("data-mux204-all-verified", String(allVerified));
  if (st) {
    main.setAttribute("data-mux204-wasm-verified", String(st.matchesPinnedWasm === true));
    main.setAttribute("data-mux204-pq-only", String(Boolean(st.pqOnlyMode)));
    main.setAttribute("data-mux204-epoch", String(st.signerEpoch ?? 0));
    main.setAttribute("data-mux204-solvency-xlm-delta", st.xlmDelta?.toString() ?? "0");
    main.setAttribute("data-mux204-solvency-tusd-delta", st.tusdDelta?.toString() ?? "0");
  } else {
    main.removeAttribute("data-mux204-wasm-verified");
    main.removeAttribute("data-mux204-pq-only");
    main.removeAttribute("data-mux204-epoch");
    main.removeAttribute("data-mux204-solvency-xlm-delta");
    main.removeAttribute("data-mux204-solvency-tusd-delta");
  }
  if (appState.session?.vaultContractId) {
    main.setAttribute("data-mux204-vault-id", appState.session.vaultContractId);
  } else {
    main.removeAttribute("data-mux204-vault-id");
  }
}

function syncReportDialogJson() {
  const { json } = getSafeReportPayload();
  const dialogPre = document.getElementById("mux204-verification-json");
  if (dialogPre) dialogPre.textContent = json;
  return json;
}

function wireReportActions(root) {
  root.querySelectorAll("[data-open-report]").forEach((btn) => {
    btn.addEventListener("click", () => {
      syncReportDialogJson();
      document.getElementById("mobile-index-dialog")?.close?.();
      document.getElementById("report-dialog")?.showModal?.();
    });
  });
  root.querySelectorAll("[data-copy-report]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const original = btn.textContent;
      try {
        const json = syncReportDialogJson();
        await navigator.clipboard.writeText(json);
        btn.textContent = "Copied ✓";
      } catch {
        btn.textContent = "Clipboard unavailable";
      }
      setTimeout(() => {
        btn.textContent = original;
      }, 1500);
    });
  });
  root.querySelectorAll("[data-download-report]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const json = syncReportDialogJson();
      const blob = new Blob([json], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "mux204-verification-report.json";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    });
  });
}

// ── Wallet RAM Countdown & Auto-Lock Helpers ──
function formatCountdown(ms) {
  const totalSec = Math.max(0, Math.ceil(ms / 1000));
  const m = Math.floor(totalSec / 60);
  const s = totalSec % 60;
  return `${m}:${String(s).padStart(2, "0")}`;
}

function clearWalletIdleTimer() {
  if (_walletIdleTimer !== null) {
    clearTimeout(_walletIdleTimer);
    _walletIdleTimer = null;
  }
  if (_walletCountdownInterval !== null) {
    clearInterval(_walletCountdownInterval);
    _walletCountdownInterval = null;
  }
}

function tickWalletCountdownDom() {
  if (!walletState.suite) return;
  const remaining = Math.max(0, walletState.ramExpiresAt - Date.now());
  const isLow = remaining > 0 && remaining < 60_000;
  const cdEl = document.getElementById("wallet-ram-countdown");
  if (cdEl) cdEl.textContent = formatCountdown(remaining);
  const progEl = document.getElementById("wallet-ram-progress");
  if (progEl) {
    progEl.setAttribute("value", String(Math.ceil(remaining / 1000)));
    progEl.setAttribute("data-low", String(isLow));
  }
  const badgeEl = document.getElementById("wallet-ram-badge");
  if (badgeEl) {
    badgeEl.className = `badge ${isLow ? "badge-amber" : "badge-emerald"}`;
  }
}

function zeroizeWalletSuite(reason = null, { markAutoLocked = false } = {}) {
  clearWalletIdleTimer();
  if (walletState.suite) {
    walletState.lastUnlockedContext = walletState.snapshot?.wasmHashHex ? "operations" : "deploy";
    try {
      walletState.suite.zeroize();
    } catch {
      // Ignore cleanup errors.
    }
    walletState.suite = null;
  }
  walletState.ramExpiresAt = 0;
  walletState.keyCheck = null;
  walletState.lockdownConfirm = "";
  walletState.recoverConfirm = "";
  walletState.autoLockedReason = markAutoLocked ? reason : null;
  if (reason) {
    walletState.notice = reason;
  }
}

function bumpWalletIdleTimer() {
  clearWalletIdleTimer();
  if (!walletState.suite) return;
  walletState.ramExpiresAt = Date.now() + WALLET_IDLE_MS;
  _walletIdleTimer = setTimeout(() => {
    zeroizeWalletSuite("RAM PQ keys auto-locked after 5 minutes of inactivity.", {
      markAutoLocked: true,
    });
    renderWalletTab();
  }, WALLET_IDLE_MS);
  _walletCountdownInterval = setInterval(tickWalletCountdownDom, 1000);
  tickWalletCountdownDom();
}

function getWalletNetworkTag() {
  return walletState.network === "mainnet" ? "PUBLIC" : "TESTNET";
}

function syncSavedPrfCred() {
  walletState.savedPrfCredId = walletState.walletAddress
    ? getSavedPrfCredentialId(getWalletNetworkTag(), walletState.walletAddress)
    : "";
}

function trackWalletMuxId(muxId) {
  try {
    const normalized = BigInt(muxId).toString();
    if (!walletState.trackedMuxIds.includes(normalized)) {
      walletState.trackedMuxIds = [...walletState.trackedMuxIds, normalized].slice(-20);
    }
  } catch {
    // Ignore invalid mux_id values.
  }
}

function disconnectWallet() {
  zeroizeWalletSuite(null, { markAutoLocked: false });
  _walletSeqMap = new Map();
  walletState.adapterId = null;
  walletState.adapterName = "";
  walletState.walletAddress = "";
  walletState.walletRpcUrl = null;
  walletState.walletMismatchMsg = null;
  walletState.predictedVaultId = "";
  walletState.snapshot = null;
  walletState.snapshotError = null;
  walletState.pendingDeposits = [];
  walletState.depositsScanned = false;
  walletState.lookupTxHash = "";
  walletState.trackedMuxIds = ["1042", "2001"];
  walletState.savedPrfCredId = "";
  walletState.passphraseFallbackOpen = false;
  walletState.coldHashDraft = "";
  walletState.error = null;
  walletState.autoLockedReason = null;
  walletState.notice = "Wallet disconnected and RAM buffers zeroized.";
  renderWalletTab();
}

// ── Color-Scheme Toggle (Light Default) ──
function getRenderedScheme() {
  const meta = document.querySelector('meta[name="color-scheme"]');
  return meta?.getAttribute("content") === "dark" ? "dark" : "light";
}

function initThemeToggle() {
  const meta = document.querySelector('meta[name="color-scheme"]');
  const btn = document.getElementById("theme-toggle");
  btn?.addEventListener("click", () => {
    const target = getRenderedScheme() === "dark" ? "light" : "dark";
    try {
      if (target === "dark") {
        localStorage.setItem("color-scheme", "dark");
      } else {
        localStorage.removeItem("color-scheme");
      }
    } catch {
      // Storage unavailable (private mode / blocked); apply in-memory only.
    }
    meta?.setAttribute("content", target);
  });
  window.addEventListener("storage", (evt) => {
    if (evt.key === "color-scheme") {
      meta?.setAttribute("content", evt.newValue === "dark" ? "dark" : "light");
    }
  });
}

// ── Top-Level 3-Mode Navigation + URL Sync ──
function syncTopUrl(nextMode) {
  try {
    const url = new URL(window.location.href);
    url.searchParams.set("mode", nextMode);
    if (nextMode === "demo" && appState.demoView === "audit") {
      url.searchParams.set("view", "audit");
      url.searchParams.delete("step");
    } else {
      url.searchParams.delete("view");
      if (nextMode === "demo" && appState.activeExhibitId && appState.activeExhibitId !== "welcome") {
        url.searchParams.set("step", appState.activeExhibitId);
      } else {
        url.searchParams.delete("step");
      }
    }
    window.history.replaceState(null, "", url.toString());
  } catch {
    // Ignore history API restrictions.
  }
}

function selectTopMode(nextMode, { moveFocus = false, skipUrl = false } = {}) {
  const valid = nextMode === "wallet" || nextMode === "proofs" ? nextMode : "demo";
  appState.topMode = valid;
  const tablist = document.getElementById("top-mode-tablist");
  if (tablist) {
    tablist.querySelectorAll('[role="tab"]').forEach((tab) => {
      const m = tab.getAttribute("data-mode");
      const selected = m === valid;
      tab.ariaSelected = String(selected);
      tab.tabIndex = selected ? 0 : -1;
      tab.toggleAttribute("focusgroupstart", selected);
      if (selected && moveFocus) tab.focus();
    });
  }
  const panelIds = {
    demo: "panel-demo",
    wallet: "panel-wallet",
    proofs: "panel-proofs",
  };
  for (const [m, pid] of Object.entries(panelIds)) {
    const panel = document.getElementById(pid);
    if (panel) panel.hidden = m !== valid;
  }
  syncRootTelemetryAttributes();
  if (!skipUrl) syncTopUrl(valid);
  if (valid === "proofs") {
    if (appState.monitorMode === "mainnet" && !appState.mainnetHealth && !appState.mainnetRefreshInFlight) {
      loadMainnetStatus();
    } else if (appState.monitorMode === "testnet" && !appState.pinnedSnapshot && !appState.pinnedRefreshInFlight) {
      loadPinnedSnapshot();
    }
  }
  renderReceiptLog();
}

function initTopModeTabs() {
  const tablist = document.getElementById("top-mode-tablist");
  if (!tablist) return;
  const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
  tabs.forEach((tab) => {
    tab.addEventListener("click", () => selectTopMode(tab.getAttribute("data-mode")));
  });
  tablist.addEventListener("keydown", (evt) => {
    const idx = tabs.indexOf(document.activeElement);
    if (idx === -1) return;
    let nextIdx = null;
    if (evt.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
    else if (evt.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
    else if (evt.key === "Home") nextIdx = 0;
    else if (evt.key === "End") nextIdx = tabs.length - 1;
    if (nextIdx !== null) {
      evt.preventDefault();
      selectTopMode(tabs[nextIdx].getAttribute("data-mode"), { moveFocus: true });
    }
  });
}

// ── Live Stage Trace & Execution Ledger ──
const STAGE_START_FOR_DONE = {
  pass1_done: "pass1_start",
  sign_done: "sign_start",
  pass2_done: "pass2_start",
  finalized: "broadcast_start",
};

function pushStageEntry(entry, replaceStartStage = null) {
  const last = appState.stageTrace[appState.stageTrace.length - 1];
  const shouldReplace =
    Boolean(last) &&
    ((replaceStartStage && last.stage === replaceStartStage) ||
      (replaceStartStage && typeof last.label === "string" && last.label.endsWith("…")));
  if (shouldReplace) {
    appState.stageTrace[appState.stageTrace.length - 1] = entry;
  } else {
    appState.stageTrace.push(entry);
    if (appState.stageTrace.length > 5) appState.stageTrace.shift();
  }
}

function setStageIndicator(stage, detail = {}) {
  const labels = {
    pass1_start: "Pass 1: Record Sim…",
    pass1_done: `Pass 1 OK (#${detail.latestLedger ?? "?"})`,
    sign_start: "Signing ML-DSA in RAM…",
    sign_done: `ML-DSA Signed (${detail.signMs ?? "?"} ms)`,
    pass2_start: "Pass 2: Enforce __check_auth…",
    pass2_done: `Pass 2 OK (${formatInt(detail.cpuInstructions)} CPU)`,
    broadcast_start: detail.detail || "Broadcasting Testnet Tx…",
    finalized: `Confirmed #${detail.ledger ?? "?"}`,
  };
  pushStageEntry({ stage, label: labels[stage] || stage }, STAGE_START_FOR_DONE[stage] || null);
  renderPipelineIndicator();
  if (appState.topMode === "demo") {
    const stageBeats = document.querySelector(".showroom-plinth .pipeline-beats");
    if (stageBeats) {
      stageBeats.innerHTML = appState.stageTrace
        .map((item, idx) => {
          const cls =
            item?.tone === "error"
              ? "beat-pill beat-pill-error"
              : item?.tone === "blocked"
                ? "beat-pill beat-pill-defense"
                : idx === appState.stageTrace.length - 1
                  ? "beat-pill beat-pill-active"
                  : "beat-pill";
          return `<span class="${cls}"${item?.tone === "error" ? ' data-stage-outcome="runtime-error"' : item?.tone === "blocked" ? ' data-stage-outcome="expected-defense"' : ""}>${escapeHtml(item?.label ?? item)}</span>`;
        })
        .join("");
    }
  }
}

function markStageBlocked(err, customLabel = null) {
  let label = customLabel;
  if (!label) {
    if (err?.contractErrorCode != null) {
      label = `Rejected ✓ (#${err.contractErrorCode} ${err.contractErrorName || ""})`.trim();
    } else {
      const msg = String(err?.message || err || "Rejected").replace(/\s+/g, " ").trim();
      label = `Rejected ✓: ${msg.length > 34 ? `${msg.slice(0, 31)}…` : msg}`;
    }
  }
  const entry = { label, tone: "blocked" };
  const last = appState.stageTrace[appState.stageTrace.length - 1];
  if (last && typeof last.label === "string" && last.label.endsWith("…")) {
    appState.stageTrace[appState.stageTrace.length - 1] = entry;
  } else {
    appState.stageTrace.push(entry);
    if (appState.stageTrace.length > 5) appState.stageTrace.shift();
  }
  renderPipelineIndicator();
}

function markStageFailed(err) {
  const msg = formatWalletError(err).replace(/\s+/g, " ").trim();
  const label = `Error: ${msg.length > 34 ? `${msg.slice(0, 31)}…` : msg}`;
  const entry = { label, tone: "error" };
  const last = appState.stageTrace[appState.stageTrace.length - 1];
  if (last && typeof last.label === "string" && last.label.endsWith("…")) {
    appState.stageTrace[appState.stageTrace.length - 1] = entry;
  } else {
    appState.stageTrace.push(entry);
    if (appState.stageTrace.length > 5) appState.stageTrace.shift();
  }
  renderPipelineIndicator();
}

function renderPipelineIndicator() {
  const el = document.getElementById("pipeline-indicator");
  if (!el) return;
  if (appState.stageTrace.length === 0) {
    el.innerHTML = `<span class="beat-pill">Ready</span>`;
    return;
  }
  el.innerHTML = appState.stageTrace
    .map((item, i) => {
      const label = typeof item === "string" ? item : item?.label ?? "";
      const tone = typeof item === "object" ? item?.tone : null;
      const cls =
        tone === "error"
          ? "beat-pill beat-pill-error"
          : tone === "blocked"
            ? "beat-pill beat-pill-defense"
            : i === appState.stageTrace.length - 1
              ? "beat-pill beat-pill-active"
              : "beat-pill";
      return `<span class="${cls}"${tone === "error" ? ' data-stage-outcome="runtime-error"' : tone === "blocked" ? ' data-stage-outcome="expected-defense"' : ""}>${escapeHtml(label)}</span>`;
    })
    .join("");
}

function addReceipt(entry) {
  appState.receipts.unshift({
    id: `${Date.now()}-${appState.receipts.length}`,
    timestamp: new Date().toLocaleTimeString("en-US", { hour12: false }),
    ...entry,
  });
  if (appState.receipts.length > 30) appState.receipts.length = 30;
  renderReceiptLog();
}

function renderReceiptLog() {
  const el = document.getElementById("tx-receipt-log");
  const badge = document.getElementById("ledger-count-badge");
  if (badge) {
    badge.textContent = `${appState.receipts.length} ${appState.receipts.length === 1 ? "event" : "events"}`;
  }
  if (!el) return;
  if (appState.receipts.length === 0) {
    const emptyMsg =
      appState.topMode === "wallet"
        ? "No wallet transactions yet. Connect Varial or LOBSTR Signer in Personal Vault to record live receipts."
        : appState.topMode === "proofs"
          ? "Read-only proof explorer active. Switch to Live Demo to run Testnet steps."
          : "No session transactions yet. Run a test step in Live Demo to record live Stellar Testnet receipts.";
    el.innerHTML = `<p class="diff-caption">${escapeHtml(emptyMsg)}</p>`;
    return;
  }
  el.innerHTML = appState.receipts
    .map((r) => {
      const badgeClass =
        r.tone === "defense"
          ? "badge-defense"
          : r.tone === "crimson"
            ? "badge-crimson"
            : r.tone === "amber"
              ? "badge-amber"
              : "badge-emerald";
      return `
        <article class="receipt-item">
          <div class="receipt-head">
            <div>
              <span class="badge ${badgeClass}">${escapeHtml(r.statusLabel)}</span>
              <strong>${escapeHtml(r.title)}</strong>
            </div>
            <span class="mono-meta">${escapeHtml(r.timestamp)}</span>
          </div>
          <p class="diff-caption">${escapeHtml(r.summary)}</p>
          <div class="receipt-links">
            ${
              r.txHash
                ? `<a href="${explorerTxUrl(r.txHash, r.network || "testnet")}" target="_blank" rel="noopener noreferrer" class="num">StellarExpert ↗ ${escapeHtml(shortStr(r.txHash, 10, 10))}</a>`
                : `<span class="num mono-meta">Rejected in simulation (0 XLM fee spent)</span>`
            }
            ${
              r.closeTimeMs
                ? `<span class="mono-meta">Ledger #${formatInt(r.ledger)} • CAP-0088 ms: ${escapeHtml(r.closeTimeMs)}</span>`
                : ""
            }
          </div>
        </article>
      `;
    })
    .join("");
}

function updateLiveLedgerClock(ledgerSeq, closeTimeMs) {
  const el = document.getElementById("live-ledger-clock");
  if (!el) return;
  if (!closeTimeMs) {
    el.removeAttribute("data-ledger-seq");
    el.removeAttribute("data-close-time-ms");
    el.removeAttribute("title");
    el.innerHTML = `<span class="ledger-dot" aria-hidden="true"></span><span class="num">Syncing…</span>`;
    return;
  }
  const msNum = Number(closeTimeMs);
  const utcTime = Number.isFinite(msNum) && msNum > 0 ? `${new Date(msNum).toISOString().slice(11, 23)} UTC` : `ms ${closeTimeMs}`;
  el.setAttribute("data-ledger-seq", String(ledgerSeq));
  el.setAttribute("data-close-time-ms", String(closeTimeMs));
  el.setAttribute("title", `CAP-0088 closeTimeMs: ${closeTimeMs}`);
  el.innerHTML = `<span class="ledger-dot" aria-hidden="true"></span><span class="num">#${formatInt(ledgerSeq)} · ${escapeHtml(utcTime)}</span>`;
}

function wireCopyButtons(root) {
  root.querySelectorAll("[data-copy-value]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const value = btn.getAttribute("data-copy-value") ?? "";
      const original = btn.textContent;
      try {
        await navigator.clipboard.writeText(value);
        btn.textContent = "Copied ✓";
      } catch {
        btn.textContent = "Clipboard unavailable";
      }
      setTimeout(() => {
        btn.textContent = original;
      }, 1500);
    });
  });
}

function extractDiffData(title, err) {
  return {
    title,
    rawHostError: err?.rawHostError || err?.message || String(err),
    contractErrorCode: err?.contractErrorCode ?? null,
    contractErrorName: err?.contractErrorName ?? null,
    diagnosticEventsCount: err?.diagnosticEventsCount ?? 0,
    simulationPass: err?.simulationPass ?? 2,
    isLive: true,
  };
}

// ── Exhibit Navigation & Showroom Rendering ──
function selectExhibit(nextId, { focusHeading = false } = {}) {
  const order = ["welcome", ...MISSION_STEPS.map((s) => s.id)];
  const curIdx = order.indexOf(appState.activeExhibitId);
  const nextIdx = order.indexOf(nextId);
  if (nextIdx === -1) return;
  const dir = nextIdx < curIdx ? "prev" : "next";
  transitionView(dir, () => {
    appState.activeExhibitId = nextId;
    appState.demoView = "focus";
    syncTopUrl(appState.topMode);
    renderShowroom();
    if (focusHeading) {
      document.getElementById("plinth-heading")?.focus?.() ||
        document.getElementById("arrival-heading")?.focus?.();
    }
  });
  document.getElementById("mobile-index-dialog")?.close?.();
}

function wireCodecInputs(root) {
  const wInput = root.querySelector("#input-w-decode");
  wInput?.addEventListener("input", (evt) => {
    appState.inspectorWInput = evt.target.value;
    const out = document.getElementById("w-inspector-decoded");
    if (out) {
      out.innerHTML = renderTitaniumKeycardHtml(appState.inspectorWInput.trim(), {
        label: "Decoded CAP-0084 Address",
      });
    }
  });

  const cInput = root.querySelector("#input-c-encode");
  const mInput = root.querySelector("#input-mux-encode");
  const updateEncodedPreview = () => {
    appState.inspectorContractInput = cInput?.value ?? "";
    appState.inspectorMuxIdInput = mInput?.value ?? "0";
    const out = document.getElementById("w-inspector-encoded");
    if (!out) return;
    try {
      const encoded = encodeMuxedContractAddress(
        appState.inspectorContractInput.trim(),
        appState.inspectorMuxIdInput.trim() || "0",
      );
      out.innerHTML = `
        <div class="diff-lens-header">
          <span class="placard-label">Encoded W-address</span>
          <button type="button" class="btn-detent" data-copy-value="${escapeHtml(encoded)}">Copy W-address</button>
        </div>
        <div class="num w-full-code">${escapeHtml(encoded)}</div>
      `;
      wireCopyButtons(out);
    } catch (err) {
      out.innerHTML = `<div class="callout callout-crimson" role="alert">${escapeHtml(
        formatWalletError(err),
      )}</div>`;
    }
  };
  cInput?.addEventListener("input", updateEncodedPreview);
  mInput?.addEventListener("input", updateEncodedPreview);
}

function renderShowroom() {
  const el = document.getElementById("showroom-content");
  if (!el) return;
  const { json } = getSafeReportPayload();
  el.innerHTML = renderShowroomHtml(appState);
  const dialogPre = document.getElementById("mux204-verification-json");
  if (dialogPre) dialogPre.textContent = json;
  syncRootTelemetryAttributes();
  wireCopyButtons(el);
  wireReportActions(el);
  wireCodecInputs(el);

  const mobileContent = document.getElementById("mobile-index-content");
  if (mobileContent) {
    mobileContent.innerHTML = renderMobileIndexDrawerContentHtml(appState);
    wireShowroomActions(mobileContent);
    wireReportActions(mobileContent);
  }
  wireShowroomActions(el);

  document.getElementById("btn-open-mobile-index")?.addEventListener("click", () => {
    document.getElementById("mobile-index-dialog")?.showModal?.();
  });
}

function wireShowroomActions(root) {
  root.querySelectorAll("[data-select-exhibit]").forEach((btn) => {
    btn.addEventListener("click", () => selectExhibit(btn.getAttribute("data-select-exhibit")));
  });
  root.querySelectorAll("[data-jump-mode]").forEach((btn) => {
    btn.addEventListener("click", () => selectTopMode(btn.getAttribute("data-jump-mode")));
  });
  root.querySelectorAll("[data-set-demo-view]").forEach((btn) => {
    btn.addEventListener("click", () => {
      appState.demoView = btn.getAttribute("data-set-demo-view") === "audit" ? "audit" : "focus";
      syncTopUrl(appState.topMode);
      renderShowroom();
      document.getElementById("mobile-index-dialog")?.close?.();
    });
  });
  root.querySelectorAll("[data-run-step]").forEach((btn) => {
    btn.addEventListener("click", () => executeMissionStep(btn.getAttribute("data-run-step")));
  });
  root.querySelector("#btn-arrival-manual")?.addEventListener("click", () => {
    selectExhibit("S01", { focusHeading: true });
  });
  root.querySelectorAll("[data-run-all-tour]").forEach((btn) => {
    btn.addEventListener("click", startOrResumeAutoTour);
  });
  root.querySelectorAll("[data-pause-tour]").forEach((btn) => {
    btn.addEventListener("click", () => {
      _autoTourPauseRequested = true;
      appState.autoTourStatus = "paused";
      syncRootTelemetryAttributes();
      renderShowroom();
    });
  });
  root.querySelectorAll("[data-stop-tour]").forEach((btn) => {
    btn.addEventListener("click", () => {
      _autoTourStopRequested = true;
      _autoTourPauseRequested = false;
      appState.autoTourStatus = "idle";
      syncRootTelemetryAttributes();
      renderShowroom();
    });
  });
}

// ── 15-Step Curated Mission Handlers (Independent Receipts, Zero console.error on Defenses) ──
async function runStepAction(stepId) {
  const s = appState.session;
  switch (stepId) {
    case "S01": {
      const prevSession = appState.session;
      const session = await launchEphemeralTreasury({
        server,
        onProgress: (msg) => {
          appState.launchMessage = msg;
          appState.stageTrace = [{ label: msg }];
          renderShowroom();
          renderPipelineIndicator();
        },
      });
      appState.session = session;
      appState.stepResults = {};
      zeroizeSessionKeys(prevSession);
      appState.inspectorWInput = session.w1042;
      appState.inspectorContractInput = session.vaultContractId;
      appState.inspectorMuxIdInput = "1042";
      updateLiveLedgerClock(session.state.latestLedgerSeq, session.state.closeTimeMs);
      appState.stepResults.S01 = {
        status: "passed",
        txHash: session.deployTxHash,
        ledger: session.state.latestLedgerSeq,
        closeTimeMs: session.state.closeTimeMs,
        summary: `Vault ${shortStr(session.vaultContractId, 8, 8)} deployed from pinned 39,753 B WASM (SHA-256 verified on-chain).`,
      };
      addReceipt({
        title: "Step 01 — Testnet Vault Deployed",
        statusLabel: "✓ DEPLOYED",
        tone: "emerald",
        txHash: session.deployTxHash,
        ledger: session.state.latestLedgerSeq,
        closeTimeMs: session.state.closeTimeMs,
        summary: appState.stepResults.S01.summary,
      });
      return;
    }

    case "S02": {
      if (!s) throw new Error("Deploy Step 01 first.");
      const res = await runStep1DepositAndReconcile(s, 1042n, setStageIndicator);
      updateLiveLedgerClock(res.attrTusd.ledger, res.attrTusd.closeTimeMs);
      appState.stepResults.S02 = {
        status: "passed",
        txHash: res.attrTusd.txHash,
        secondaryTxHash: res.attrXlm.txHash,
        ledger: res.attrTusd.ledger,
        closeTimeMs: res.attrTusd.closeTimeMs,
        cpuInstructions: res.attrTusd.cpuInstructions,
        txBytes: res.attrTusd.txBytes,
        feeChargedStroops: res.attrTusd.feeChargedStroops,
        sigCapture: res.attrTusd.sigCapture,
        summary: `Passive XLM (${shortStr(res.xlmTx.txHash, 6, 6)}) and TUSD mint (${shortStr(res.tusdTx.txHash, 6, 6)}) attributed to #1042 with delta 0.`,
      };
      addReceipt({
        title: "Step 02 — W-address #1042 Deposit & CAP-0067 Reconcile",
        statusLabel: "✓ RECONCILED",
        tone: "emerald",
        txHash: res.attrTusd.txHash,
        ledger: res.attrTusd.ledger,
        closeTimeMs: res.attrTusd.closeTimeMs,
        summary: appState.stepResults.S02.summary,
      });
      return;
    }

    case "S03": {
      if (!s) throw new Error("Deploy Step 01 first.");
      const spoofResult = await runFakeSacSpoofCheck(s);
      if (spoofResult.accepted) {
        throw new Error("Expected untrusted SAC event to be rejected.");
      }
      console.info("mux204 verified defense S03:", spoofResult.reason);
      markStageBlocked(null, `Rejected ✓ (${spoofResult.reason})`);
      appState.stepResults.S03 = {
        status: "verified-blocked",
        observedErrorName: spoofResult.reason,
        spoofResult,
        summary: `Untrusted contract ${shortStr(spoofResult.fakeSacId, 8, 8)} rejected locally with ${spoofResult.reason}.`,
      };
      addReceipt({
        title: "Step 03 — Untrusted SAC Event Rejected",
        statusLabel: "✓ REJECTED",
        tone: "defense",
        summary: appState.stepResults.S03.summary,
      });
      return;
    }

    case "S04": {
      if (!s) throw new Error("Deploy Step 01 first.");
      const res = await runClassicalEd25519OperatorPayout(s, 1042n, 20_000_000n, setStageIndicator);
      appState.stepResults.S04 = {
        status: "passed",
        txHash: res.txHash,
        ledger: res.ledger,
        closeTimeMs: res.closeTimeMs,
        cpuInstructions: res.cpuInstructions,
        txBytes: res.txBytes,
        feeChargedStroops: res.feeChargedStroops,
        sigCapture: res.sigCapture,
        summary: `Ed25519 baseline recorded: ${formatInt(res.cpuInstructions)} CPU (${formatPct(res.cpuInstructions, MAX_TX_CPU)}), ${formatInt(res.txBytes)} B, ${formatStroops(BigInt(res.feeChargedStroops))} XLM.`,
      };
      addReceipt({
        title: "Step 04 — Classical Ed25519 Baseline (2 XLM)",
        statusLabel: "✓ BASELINE",
        tone: "emerald",
        txHash: res.txHash,
        ledger: res.ledger,
        closeTimeMs: res.closeTimeMs,
        summary: appState.stepResults.S04.summary,
      });
      return;
    }

    case "S05": {
      if (!s) throw new Error("Deploy Step 01 first.");
      const res = await runInternalSubTransfer(
        s,
        { fromMuxId: 1042n, toMuxId: 2001n, asset: "XLM", amountStroops: 50_000_000n },
        setStageIndicator,
      );
      appState.stepResults.S05 = {
        status: "passed",
        txHash: res.txHash,
        ledger: res.ledger,
        closeTimeMs: res.closeTimeMs,
        cpuInstructions: res.cpuInstructions,
        txBytes: res.txBytes,
        feeChargedStroops: res.feeChargedStroops,
        sigCapture: res.sigCapture,
        summary: `Moved 5.0000000 XLM from #1042 to #2001 inside storage (no SAC transfer, delta 0).`,
      };
      addReceipt({
        title: "Step 05 — Internal Transfer (#1042 → #2001)",
        statusLabel: "✓ TRANSFERRED",
        tone: "emerald",
        txHash: res.txHash,
        ledger: res.ledger,
        closeTimeMs: res.closeTimeMs,
        summary: appState.stepResults.S05.summary,
      });
      return;
    }

    case "S06": {
      if (!s) throw new Error("Deploy Step 01 first.");
      let res;
      try {
        res = await runTriggerQDayLockdown(s, setStageIndicator);
      } catch (err) {
        // Reconcile one-way state if RPC timed out after committing.
        await refreshSessionState(s).catch(() => {});
        if (s.state?.pqOnlyMode) {
          appState.stepResults.S06 = {
            status: "passed",
            summary: "On-chain state confirms pq_only_mode = true (reconciled after RPC retry).",
          };
          return;
        }
        throw err;
      }
      appState.stepResults.S06 = {
        status: "passed",
        txHash: res.txHash,
        ledger: res.ledger,
        closeTimeMs: res.closeTimeMs,
        cpuInstructions: res.cpuInstructions,
        txBytes: res.txBytes,
        feeChargedStroops: res.feeChargedStroops,
        sigCapture: res.sigCapture,
        summary: `Post-quantum-only mode activated in 1 transaction; classical Ed25519 signers are now disabled inside __check_auth.`,
      };
      addReceipt({
        title: "Step 06 — Post-Quantum-Only Mode Activated",
        statusLabel: "✓ PQ-ONLY SEALED",
        tone: "amber",
        txHash: res.txHash,
        ledger: res.ledger,
        closeTimeMs: res.closeTimeMs,
        summary: appState.stepResults.S06.summary,
      });
      return;
    }

    case "S07": {
      if (!s) throw new Error("Deploy Step 01 first.");
      try {
        await runClassicalEd25519OperatorPayout(s, 1042n, 10_000_000n, setStageIndicator);
        throw new Error("Expected PqOnlyModeActive rejection but call succeeded.");
      } catch (err) {
        if (err?.contractErrorCode !== 8) throw err;
        console.info("mux204 verified defense S07:", err.contractErrorCode, err.contractErrorName);
        const diffData = extractDiffData("Test: Classical Ed25519 Key Rejected in PQ-Only Mode", err);
        markStageBlocked(err);
        appState.stepResults.S07 = {
          status: "verified-blocked",
          observedErrorCode: err.contractErrorCode,
          observedErrorName: err.contractErrorName || "PqOnlyModeActive",
          diffData,
          summary: `Pass-2 enforce rejected classical Ed25519 key with Error(Contract, #${err.contractErrorCode}) ${err.contractErrorName || "PqOnlyModeActive"}.`,
        };
        addReceipt({
          title: "Step 07 — Classical Ed25519 Rejected",
          statusLabel: `✓ REJECTED (#${err.contractErrorCode})`,
          tone: "defense",
          summary: appState.stepResults.S07.summary,
        });
      }
      return;
    }

    case "S08": {
      if (!s) throw new Error("Deploy Step 01 first.");
      try {
        await runDirectSacBypassAttack(s, setStageIndicator);
        throw new Error("Expected DirectExternalCallForbidden rejection.");
      } catch (err) {
        if (err?.contractErrorCode !== 4) throw err;
        console.info("mux204 verified defense S08:", err.contractErrorCode, err.contractErrorName);
        const diffData = extractDiffData("Test: Direct External SAC.transfer(vault, ...) Rejected", err);
        markStageBlocked(err);
        appState.stepResults.S08 = {
          status: "verified-blocked",
          observedErrorCode: err.contractErrorCode,
          observedErrorName: err.contractErrorName || "DirectExternalCallForbidden",
          diffData,
          summary: `Direct external SAC call rejected despite valid sovereign signature: Error(Contract, #${err.contractErrorCode}) ${err.contractErrorName || "DirectExternalCallForbidden"}.`,
        };
        addReceipt({
          title: "Step 08 — Direct External SAC Bypass Rejected",
          statusLabel: `✓ REJECTED (#${err.contractErrorCode})`,
          tone: "defense",
          summary: appState.stepResults.S08.summary,
        });
      }
      return;
    }

    case "S09": {
      if (!s) throw new Error("Deploy Step 01 first.");
      const res = await runSovereignMlDsa65Payout(s, 1042n, 100_000_000n, setStageIndicator);
      appState.stepResults.S09 = {
        status: "passed",
        txHash: res.txHash,
        ledger: res.ledger,
        closeTimeMs: res.closeTimeMs,
        cpuInstructions: res.cpuInstructions,
        txBytes: res.txBytes,
        feeChargedStroops: res.feeChargedStroops,
        signMs: res.sigCapture?.signMs ?? res.signMs,
        sigCapture: res.sigCapture,
        summary: `ML-DSA-65 payout settled (3,309 B signature in ${res.sigCapture?.signMs ?? res.signMs} ms, ${formatInt(res.cpuInstructions)} CPU (${formatPct(res.cpuInstructions, MAX_TX_CPU)}), ${formatStroops(BigInt(res.feeChargedStroops))} XLM).`,
      };
      addReceipt({
        title: "Step 09 — Sovereign ML-DSA-65 Payout (10 XLM)",
        statusLabel: "✓ CONFIRMED PQ",
        tone: "emerald",
        txHash: res.txHash,
        ledger: res.ledger,
        closeTimeMs: res.closeTimeMs,
        summary: appState.stepResults.S09.summary,
      });
      return;
    }

    case "S10": {
      if (!s) throw new Error("Deploy Step 01 first.");
      const xlmRes = await runOperatorMlDsa44Payout(
        s,
        { muxId: 1042n, asset: "XLM", amountStroops: 50_000_000n },
        setStageIndicator,
      );
      const tusdRes = await runOperatorMlDsa44Payout(
        s,
        { muxId: 1042n, asset: "TUSD", amountStroops: 80_000_000n },
        setStageIndicator,
      );
      appState.stepResults.S10 = {
        status: "passed",
        txHash: xlmRes.txHash,
        secondaryTxHash: tusdRes.txHash,
        secondaryMetrics: {
          cpuInstructions: tusdRes.cpuInstructions,
          txBytes: tusdRes.txBytes,
          feeChargedStroops: tusdRes.feeChargedStroops,
        },
        ledger: xlmRes.ledger,
        closeTimeMs: xlmRes.closeTimeMs,
        cpuInstructions: xlmRes.cpuInstructions,
        txBytes: xlmRes.txBytes,
        feeChargedStroops: xlmRes.feeChargedStroops,
        signMs: xlmRes.sigCapture?.signMs ?? xlmRes.signMs,
        sigCapture: xlmRes.sigCapture,
        summary: `5 XLM and 8 TUSD ML-DSA-44 operator payouts confirmed (XLM ${formatInt(xlmRes.cpuInstructions)} CPU, ${formatStroops(BigInt(xlmRes.feeChargedStroops))} XLM; TUSD ${formatInt(tusdRes.cpuInstructions)} CPU).`,
      };
      addReceipt({
        title: "Step 10 — ML-DSA-44 Operator Payouts (5 XLM + 8 TUSD)",
        statusLabel: "✓ CONFIRMED PQ OP",
        tone: "emerald",
        txHash: xlmRes.txHash,
        ledger: xlmRes.ledger,
        closeTimeMs: xlmRes.closeTimeMs,
        summary: appState.stepResults.S10.summary,
      });
      return;
    }

    case "S11": {
      if (!s) throw new Error("Deploy Step 01 first.");
      try {
        await runOperatorMlDsa44Payout(
          s,
          { muxId: 1042n, asset: "XLM", amountStroops: 60_000_001n },
          setStageIndicator,
        );
        throw new Error("Expected PerTxCapExceeded rejection.");
      } catch (err) {
        if (err?.contractErrorCode !== 13) throw err;
        console.info("mux204 verified defense S11:", err.contractErrorCode, err.contractErrorName);
        const diffData = extractDiffData(
          "Test: ML-DSA-44 Payout Above Per-Tx Limit (6.0000001 XLM > 6.0000000 Limit)",
          err,
        );
        markStageBlocked(err);
        appState.stepResults.S11 = {
          status: "verified-blocked",
          observedErrorCode: err.contractErrorCode,
          observedErrorName: err.contractErrorName || "PerTxCapExceeded",
          diffData,
          summary: `Over-limit request rejected inside __check_auth with Error(Contract, #${err.contractErrorCode}) ${err.contractErrorName || "PerTxCapExceeded"}.`,
        };
        addReceipt({
          title: "Step 11 — Over-Limit Payout Rejected",
          statusLabel: `✓ REJECTED (#${err.contractErrorCode})`,
          tone: "defense",
          summary: appState.stepResults.S11.summary,
        });
      }
      return;
    }

    case "S12": {
      if (!s) throw new Error("Deploy Step 01 first.");
      const { proposeTx, blockedErr } = await runTimelockedUpgradeTest(s, setStageIndicator);
      if (!blockedErr || blockedErr.contractErrorCode !== 37) {
        throw blockedErr ?? new Error("Expected Error(Contract, #37) UpgradeTimelocked.");
      }
      const diffData = extractDiffData("7-Day Timelock: Immediate execute_upgrade() Rejected", blockedErr);
      console.info("mux204 verified defense S12:", blockedErr.contractErrorCode, blockedErr.contractErrorName);
      markStageBlocked(blockedErr);
      appState.stepResults.S12 = {
        status: "verified-blocked",
        txHash: proposeTx.txHash,
        ledger: proposeTx.ledger,
        closeTimeMs: proposeTx.closeTimeMs,
        cpuInstructions: proposeTx.cpuInstructions,
        txBytes: proposeTx.txBytes,
        feeChargedStroops: proposeTx.feeChargedStroops,
        observedErrorCode: blockedErr.contractErrorCode,
        observedErrorName: blockedErr.contractErrorName || "UpgradeTimelocked",
        diffData,
        sigCapture: proposeTx.sigCapture,
        summary: `Upgrade proposed (${shortStr(proposeTx.txHash, 8, 8)}); immediate execute_upgrade rejected with Error(Contract, #${blockedErr.contractErrorCode}) ${blockedErr.contractErrorName || "UpgradeTimelocked"}.`,
      };
      addReceipt({
        title: "Step 12 — 7-Day Upgrade Timelock Verified",
        statusLabel: `✓ PROPOSED / REJECTED (#${blockedErr.contractErrorCode})`,
        tone: "defense",
        txHash: proposeTx.txHash,
        ledger: proposeTx.ledger,
        closeTimeMs: proposeTx.closeTimeMs,
        summary: appState.stepResults.S12.summary,
      });
      return;
    }

    case "S13": {
      if (!s) throw new Error("Deploy Step 01 first.");
      const res = await runClawbackAndReconcile(s, 1042n, 50_000_000n, setStageIndicator);
      appState.stepResults.S13 = {
        status: "passed",
        txHash: res.reconcileTx.txHash,
        secondaryTxHash: res.clawbackTx.txHash,
        ledger: res.reconcileTx.ledger,
        closeTimeMs: res.reconcileTx.closeTimeMs,
        cpuInstructions: res.reconcileTx.cpuInstructions,
        txBytes: res.reconcileTx.txBytes,
        feeChargedStroops: res.reconcileTx.feeChargedStroops,
        deficitDelta: res.deficitState.tusdDelta,
        finalDelta: res.finalState.tusdDelta,
        sigCapture: res.reconcileTx.sigCapture,
        summary: `Issuer clawed back 5 TUSD (${shortStr(res.clawbackTx.txHash, 6, 6)}, deficit ${formatStroops(res.deficitState.tusdDelta)}); reconcile_clawback restored delta ${formatStroops(res.finalState.tusdDelta)}.`,
      };
      addReceipt({
        title: "Step 13 — TUSD Clawback Reconciled",
        statusLabel: "✓ RESTORED (Δ 0)",
        tone: "emerald",
        txHash: res.reconcileTx.txHash,
        ledger: res.reconcileTx.ledger,
        closeTimeMs: res.reconcileTx.closeTimeMs,
        summary: appState.stepResults.S13.summary,
      });
      return;
    }

    case "S14": {
      if (!s) throw new Error("Deploy Step 01 first.");
      let recRes;
      try {
        recRes = await runColdRecoveryMlDsa87(s, setStageIndicator);
      } catch (err) {
        await refreshSessionState(s).catch(() => {});
        if (Number(s.state?.signerEpoch ?? 0) >= 1) {
          recRes = { txHash: null, ledger: s.state.latestLedgerSeq, closeTimeMs: s.state.closeTimeMs };
        } else {
          throw err;
        }
      }

      let oldErr = null;
      try {
        await runOldEpochKeyAttack(s, 1042n, setStageIndicator);
        throw new Error("Expected old Epoch-0 key to be rejected with #6 InvalidSigner.");
      } catch (err) {
        if (err?.contractErrorCode !== 6) throw err;
        oldErr = err;
        console.info("mux204 verified defense S14 old-epoch:", err.contractErrorCode, err.contractErrorName);
        markStageBlocked(err);
      }

      const diffData = extractDiffData("Post-Recovery Check: Wiped Epoch-0 Key Permanently Rejected", oldErr);
      appState.stepResults.S14 = {
        status: "passed",
        txHash: recRes.txHash,
        ledger: recRes.ledger,
        closeTimeMs: recRes.closeTimeMs,
        cpuInstructions: recRes.cpuInstructions,
        txBytes: recRes.txBytes,
        feeChargedStroops: recRes.feeChargedStroops,
        signMs: recRes.sigCapture?.signMs ?? recRes.signMs,
        sigCapture: recRes.sigCapture,
        observedErrorCode: oldErr.contractErrorCode,
        observedErrorName: oldErr.contractErrorName || "InvalidSigner",
        diffData,
        summary: `81× cold key revealed (Epoch 0 → 1); old Epoch-0 sovereign rejected with Error(Contract, #${oldErr.contractErrorCode}) ${oldErr.contractErrorName || "InvalidSigner"}.`,
      };
      addReceipt({
        title: "Step 14 — ML-DSA-87 Cold Recovery & Epoch-0 Revoked",
        statusLabel: "✓ EPOCH 1 / OLD #6",
        tone: "emerald",
        txHash: recRes.txHash,
        ledger: recRes.ledger,
        closeTimeMs: recRes.closeTimeMs,
        summary: appState.stepResults.S14.summary,
      });
      return;
    }

    case "S15": {
      const cId = (appState.inspectorContractInput || PINNED_VAULT_ID).trim();
      const muxStr = (appState.inspectorMuxIdInput || "1042").trim() || "1042";
      const encoded = encodeMuxedContractAddress(cId, muxStr);
      const decoded = decodeMuxedContractAddress(encoded);
      if (decoded.contractId !== cId || decoded.muxId.toString() !== BigInt(muxStr).toString()) {
        throw new Error("CAP-0084 W-address round-trip verification mismatch.");
      }
      appState.inspectorWInput = encoded;
      appState.stepResults.S15 = {
        status: "passed",
        summary: `Offline round-trip exact: (${shortStr(cId, 8, 6)}, #${decoded.muxId}) → ${shortStr(encoded, 10, 8)} → CRC16 0x${decoded.crc16Hex.toUpperCase()}.`,
      };
      addReceipt({
        title: "Step 15 — Offline CAP-0084 W-address Round-Trip Verified",
        statusLabel: "✓ CODEC EXACT",
        tone: "emerald",
        summary: appState.stepResults.S15.summary,
      });
      return;
    }

    default:
      throw new Error(`Unknown step ID: ${stepId}`);
  }
}

async function executeMissionStep(stepId, { fromAutoTour = false } = {}) {
  const step = MISSION_STEP_MAP.get(stepId);
  if (!step || appState.busyAction) return false;
  const lockReason = getStepLockReason(step, appState.stepResults, appState.session);
  if (lockReason && !isStepCompleted(appState.stepResults, stepId)) return false;

  appState.busyAction = stepId === "S01" ? "launch" : `mission-${stepId}`;
  appState.stageTrace = [];
  if (!fromAutoTour) {
    renderShowroom();
  } else {
    renderShowroom();
  }
  renderPipelineIndicator();

  try {
    await runStepAction(stepId);
    const doneRes = appState.stepResults[stepId];
    announceStatus(
      `Step ${String(step.number).padStart(2, "0")} complete (${doneRes?.status}): ${doneRes?.summary ?? step.title}`,
    );
    return true;
  } catch (err) {
    resyncDeployerSequence(appState.session);
    const msg = formatWalletError(err);
    appState.stepResults[stepId] = {
      ...(appState.stepResults[stepId] ?? {}),
      status: "failed",
      failureMessage: msg,
      summary: msg,
    };
    markStageFailed(err);
    announceStatus(`Step ${String(step.number).padStart(2, "0")} failed: ${msg}`);
    addReceipt({
      title: `Step ${String(step.number).padStart(2, "0")} failed`,
      statusLabel: "✕ RETRY NEEDED",
      tone: "crimson",
      summary: msg,
    });
    return false;
  } finally {
    appState.busyAction = null;
    appState.launchMessage = "";
    renderShowroom();
    renderPipelineIndicator();
  }
}

async function startOrResumeAutoTour() {
  if (appState.autoTourStatus === "running" || appState.busyAction) return;
  _autoTourPauseRequested = false;
  _autoTourStopRequested = false;
  appState.autoTourStatus = "running";
  syncRootTelemetryAttributes();

  const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  for (const step of MISSION_STEPS) {
    if (_autoTourStopRequested || _autoTourPauseRequested) {
      appState.autoTourStatus = _autoTourPauseRequested ? "paused" : "idle";
      renderShowroom();
      return;
    }
    if (isStepCompleted(appState.stepResults, step.id)) continue;

    if (appState.demoView === "focus") {
      transitionView("next", () => {
        appState.activeExhibitId = step.id;
        renderShowroom();
      });
    } else {
      appState.activeExhibitId = step.id;
      renderShowroom();
    }

    const ok = await executeMissionStep(step.id, { fromAutoTour: true });
    if (!ok) {
      appState.autoTourStatus = "error";
      syncRootTelemetryAttributes();
      renderShowroom();
      return;
    }

    // Deliberate 1.8s hold on signature Peak moments (skipped for reduced motion).
    if (step.peakDwell && !reduced && !_autoTourPauseRequested && !_autoTourStopRequested) {
      await sleep(1800);
    }
  }

  appState.autoTourStatus = "complete";
  announceStatus("All 15 Protocol 30 checks completed.");
  syncRootTelemetryAttributes();
  renderShowroom();
}

// ── Proofs Explorer (Mode 3) ──
function buildInspectBookmarkUrl() {
  const f = appState.inspectForm;
  const url = new URL(window.location.href);
  url.search = "";
  url.searchParams.set("mode", "inspect");
  url.searchParams.set("network", f.network === "testnet" ? "testnet" : "mainnet");
  if (f.vaultId.trim()) url.searchParams.set("vault", f.vaultId.trim());
  if (f.muxIds.trim()) url.searchParams.set("mux", f.muxIds.trim());
  if (f.extraAsset.trim()) url.searchParams.set("asset", f.extraAsset.trim());
  if (f.extraSymbol.trim()) url.searchParams.set("symbol", f.extraSymbol.trim());
  return url;
}

function selectMonitorMode(nextMode, { moveFocus = false } = {}) {
  const valid = nextMode === "mainnet" || nextMode === "inspect" ? nextMode : "testnet";
  appState.monitorMode = valid;
  renderPinnedSection();
  if (moveFocus) document.getElementById(`monitor-tab-${valid}`)?.focus();
  if (valid === "mainnet" && !appState.mainnetHealth && !appState.mainnetRefreshInFlight) {
    loadMainnetStatus();
  }
  if (valid === "testnet" && !appState.pinnedSnapshot && !appState.pinnedRefreshInFlight) {
    loadPinnedSnapshot();
  }
}

function renderPinnedSection() {
  const el = document.getElementById("pinned-proof-section");
  if (!el) return;
  el.innerHTML = renderVaultMonitorHtml(appState);
  if (appState.pinnedSnapshot) {
    updateLiveLedgerClock(
      appState.pinnedSnapshot.latestLedgerSeq,
      appState.pinnedSnapshot.closeTimeMs,
    );
  }
  wireCopyButtons(el);

  const tablist = el.querySelector("#monitor-mode-tablist");
  const modeTabs = tablist ? Array.from(tablist.querySelectorAll("[data-monitor-mode]")) : [];
  modeTabs.forEach((btn) => {
    btn.addEventListener("click", () => selectMonitorMode(btn.getAttribute("data-monitor-mode")));
  });
  tablist?.addEventListener("keydown", (evt) => {
    const idx = modeTabs.indexOf(document.activeElement);
    if (idx === -1) return;
    let nextIdx = null;
    if (evt.key === "ArrowRight") nextIdx = (idx + 1) % modeTabs.length;
    else if (evt.key === "ArrowLeft") nextIdx = (idx - 1 + modeTabs.length) % modeTabs.length;
    else if (evt.key === "Home") nextIdx = 0;
    else if (evt.key === "End") nextIdx = modeTabs.length - 1;
    if (nextIdx !== null) {
      evt.preventDefault();
      selectMonitorMode(modeTabs[nextIdx].getAttribute("data-monitor-mode"), { moveFocus: true });
    }
  });

  document.getElementById("btn-refresh-pinned")?.addEventListener("click", loadPinnedSnapshot);
  document.getElementById("btn-refresh-mainnet")?.addEventListener("click", loadMainnetStatus);
  document.getElementById("btn-jump-inspect-mainnet")?.addEventListener("click", () => {
    appState.inspectForm.network = "mainnet";
    if (PINNED_MAINNET_CANARY.vaultId) appState.inspectForm.vaultId = PINNED_MAINNET_CANARY.vaultId;
    selectMonitorMode("inspect");
    if (PINNED_MAINNET_CANARY.vaultId) loadInspectedVault();
  });

  document.getElementById("inspect-network")?.addEventListener("change", (evt) => {
    appState.inspectForm.network = evt.target.value === "testnet" ? "testnet" : "mainnet";
  });
  document.getElementById("inspect-vault-id")?.addEventListener("input", (evt) => {
    appState.inspectForm.vaultId = evt.target.value;
  });
  document.getElementById("inspect-mux-ids")?.addEventListener("input", (evt) => {
    appState.inspectForm.muxIds = evt.target.value;
  });
  document.getElementById("inspect-extra-asset")?.addEventListener("input", (evt) => {
    appState.inspectForm.extraAsset = evt.target.value;
  });
  document.getElementById("inspect-extra-symbol")?.addEventListener("input", (evt) => {
    appState.inspectForm.extraSymbol = evt.target.value;
  });
  document.getElementById("vault-inspect-form")?.addEventListener("submit", (evt) => {
    evt.preventDefault();
    loadInspectedVault();
  });
  document.getElementById("btn-copy-monitor-link")?.addEventListener("click", async (evt) => {
    const btn = evt.currentTarget;
    const original = btn.textContent;
    try {
      await navigator.clipboard.writeText(buildInspectBookmarkUrl().toString());
      btn.textContent = "Link Copied ✓";
    } catch {
      btn.textContent = "Clipboard unavailable";
    }
    setTimeout(() => {
      btn.textContent = original;
    }, 1500);
  });
  document.getElementById("btn-load-pinned-preset")?.addEventListener("click", () => {
    appState.inspectForm = {
      network: "testnet",
      vaultId: PINNED_VAULT_ID,
      muxIds: "1042",
      extraAsset: PINNED_TUSD_SAC_ID,
      extraSymbol: "TUSD",
    };
    loadInspectedVault();
  });
}

async function loadPinnedSnapshot() {
  if (appState.pinnedRefreshInFlight) return;
  appState.pinnedRefreshInFlight = true;
  try {
    appState.pinnedSnapshot = await readVaultMetricsSnapshot(server);
    if (appState.monitorMode === "testnet") renderPinnedSection();
    else if (appState.pinnedSnapshot) {
      updateLiveLedgerClock(appState.pinnedSnapshot.latestLedgerSeq, appState.pinnedSnapshot.closeTimeMs);
    }
  } catch (err) {
    console.info("mux204 read-only RPC refresh unavailable:", err?.message || err);
  } finally {
    appState.pinnedRefreshInFlight = false;
  }
}

async function loadMainnetStatus() {
  if (appState.mainnetRefreshInFlight) return;
  appState.mainnetRefreshInFlight = true;
  if (appState.monitorMode === "mainnet") renderPinnedSection();
  try {
    const [health, canarySnap] = await Promise.all([
      readMainnetHealthSnapshot(mainnetServer),
      PINNED_MAINNET_CANARY.vaultId
        ? inspectAnyVaultSnapshot(mainnetServer, {
            network: "mainnet",
            vaultId: PINNED_MAINNET_CANARY.vaultId,
            assets: [
              { symbol: "XLM", sacId: PINNED_MAINNET_CANARY.xlmSacId },
              { symbol: "USDC", sacId: PINNED_MAINNET_CANARY.usdcSacId },
            ],
            muxIds: walletState.trackedMuxIds.map((m) => BigInt(m)),
          })
        : Promise.resolve(null),
    ]);
    appState.mainnetHealth = health;
    appState.mainnetCanarySnapshot = canarySnap;
    if (health?.latestLedgerSeq) updateLiveLedgerClock(health.latestLedgerSeq, health.closeTimeMs);
  } catch (err) {
    console.info("mux204 read-only Mainnet RPC unavailable:", err?.message || err);
  } finally {
    appState.mainnetRefreshInFlight = false;
    if (appState.monitorMode === "mainnet") renderPinnedSection();
  }
}

async function loadInspectedVault() {
  if (appState.inspectLoading) return;
  const f = appState.inspectForm;
  const network = f.network === "testnet" ? "testnet" : "mainnet";
  appState.inspectError = null;
  appState.inspectLoading = true;
  renderPinnedSection();
  try {
    const muxIds = parseMuxIdList(f.muxIds);
    const assets =
      network === "mainnet"
        ? [
            { symbol: "XLM", sacId: MAINNET_XLM_SAC_ID },
            { symbol: "USDC", sacId: MAINNET_USDC_SAC_ID },
          ]
        : [
            { symbol: "XLM", sacId: TESTNET_XLM_SAC_ID },
            { symbol: "USDC", sacId: TESTNET_USDC_SAC_ID },
          ];
    const extraAsset = f.extraAsset.trim();
    if (extraAsset) {
      if (!StrKey.isValidContract(extraAsset)) {
        throw new Error("Extra SAC contract ID must be a valid 56-character C-address StrKey.");
      }
      if (!assets.some((a) => a.sacId === extraAsset)) {
        const rawSym = (f.extraSymbol.trim() || "CUSTOM").slice(0, 12);
        const upperSym = rawSym.toUpperCase();
        const safeSymbol =
          upperSym === "XLM" || upperSym === "USDC" || assets.some((a) => a.symbol.toUpperCase() === upperSym)
            ? "CUSTOM"
            : rawSym;
        assets.push({ symbol: safeSymbol, sacId: extraAsset });
      }
    }
    const targetServer = network === "mainnet" ? mainnetServer : server;
    const snap = await inspectAnyVaultSnapshot(targetServer, {
      network,
      vaultId: f.vaultId.trim(),
      assets,
      muxIds,
    });
    appState.inspectSnapshot = snap;
    appState.inspectError = null;
    updateLiveLedgerClock(snap.latestLedgerSeq, snap.closeTimeMs);
    try {
      window.history.replaceState(null, "", buildInspectBookmarkUrl().toString());
    } catch {
      // Ignore restricted history API.
    }
  } catch (err) {
    appState.inspectError = formatWalletError(err);
  } finally {
    appState.inspectLoading = false;
    if (appState.monitorMode === "inspect") renderPinnedSection();
  }
}

// ── Personal Wallet Mode (Mode 2) ──
async function refreshWalletVaultSnapshot() {
  if (!walletState.walletAddress) return;
  walletState.snapshotLoading = true;
  renderWalletTab();
  try {
    const networkPassphrase = getNetworkPassphrase(walletState.network);
    const predicted = await predictVaultContractId({
      networkPassphrase,
      walletAddress: walletState.walletAddress,
      vaultSlot: walletState.vaultSlot,
    });
    walletState.predictedVaultId = predicted;
    const rpcServer = getWalletRpcServer(walletState.network, walletState.walletRpcUrl);
    const sacs = getCanonicalSacs(walletState.network);
    const assets = [
      { symbol: "XLM", sacId: sacs.XLM },
      { symbol: "USDC", sacId: sacs.USDC },
    ];
    try {
      const deployed = await checkVaultDeployedOnChain(rpcServer, predicted);
      if (!deployed) {
        walletState.snapshot = null;
        walletState.keyCheck = null;
        walletState.snapshotError = null;
      } else {
        const snap = await inspectAnyVaultSnapshot(rpcServer, {
          network: walletState.network,
          vaultId: predicted,
          assets,
          muxIds: walletState.trackedMuxIds.map((m) => BigInt(m)),
        });
        walletState.snapshot = snap;
        walletState.snapshotError = null;
        updateLiveLedgerClock(snap.latestLedgerSeq, snap.closeTimeMs);
        if (walletState.suite) {
          walletState.keyCheck = await verifyDerivedSuiteOnChain(rpcServer, {
            vaultId: predicted,
            network: walletState.network,
            pq65Hash: walletState.suite.pq65Hash,
            edSovPk32: walletState.suite.edSovPk32,
            opPq44Id: walletState.suite.opPq44Id,
          });
        }
      }
    } catch (err) {
      walletState.snapshotError = formatWalletError(err);
    }
  } finally {
    walletState.snapshotLoading = false;
    renderWalletTab();
  }
}

async function syncWalletNetworkCheck(adapter) {
  walletState.walletMismatchMsg = null;
  if (!adapter?.getNetworkInfo) return;
  const info = await adapter.getNetworkInfo();
  if (!info) return;
  walletState.walletRpcUrl = info.sorobanRpcUrl || null;
  const expected = getNetworkPassphrase(walletState.network);
  if (info.networkPassphrase && info.networkPassphrase !== expected) {
    const walletNet = info.networkPassphrase === Networks.PUBLIC ? "Mainnet" : "Testnet / Custom";
    walletState.walletMismatchMsg = `Wallet is on ${walletNet}, while terminal is set to ${walletState.network === "mainnet" ? "Mainnet" : "Testnet"}. Switch your wallet network or the selector above.`;
  }
}

async function assertActiveWalletConsistency(adapter, { checkAddress = true } = {}) {
  if (!adapter || !walletState.walletAddress) return;
  await syncWalletNetworkCheck(adapter);
  if (walletState.walletMismatchMsg) throw new Error(walletState.walletMismatchMsg);
  if (checkAddress && typeof adapter.getCurrentAddress === "function") {
    const liveAddr = await adapter.getCurrentAddress();
    if (liveAddr && !StrKey.isValidEd25519PublicKey(liveAddr)) {
      zeroizeWalletSuite("Wallet extension returned an invalid address — RAM PQ keys zeroized.", {
        markAutoLocked: true,
      });
      throw new Error("Wallet extension returned an invalid Stellar G-address.");
    }
    if (liveAddr && liveAddr !== walletState.walletAddress) {
      zeroizeWalletSuite("Wallet account switched in extension — RAM PQ keys zeroized.", {
        markAutoLocked: true,
      });
      _walletSeqMap = new Map();
      walletState.walletAddress = liveAddr;
      walletState.wdTo = liveAddr;
      walletState.snapshot = null;
      walletState.snapshotError = null;
      walletState.pendingDeposits = [];
      walletState.depositsScanned = false;
      walletState.lookupTxHash = "";
      walletState.trackedMuxIds = ["1042", "2001"];
      walletState.coldHashDraft = "";
      syncSavedPrfCred();
      refreshWalletVaultSnapshot().catch(() => {});
      throw new Error(
        "Active wallet account changed in extension — RAM PQ keys were zeroized. Unlock with the active account before signing.",
      );
    }
  }
}

async function runWalletBusy(actionName, fn) {
  if (walletState.busy) return;
  walletState.busy = actionName;
  walletState.error = null;
  walletState.notice = null;
  appState.stageTrace = [];
  renderWalletTab();
  renderPipelineIndicator();
  try {
    await fn();
    bumpWalletIdleTimer();
  } catch (err) {
    walletState.error = formatWalletError(err);
    markStageFailed(err);
    announceStatus(`Wallet action failed: ${walletState.error}`);
    addReceipt({
      title: `Wallet action (${actionName})`,
      statusLabel: "✕ ERROR",
      tone: "crimson",
      network: walletState.network,
      summary: walletState.error,
    });
  } finally {
    walletState.busy = null;
    renderWalletTab();
    renderPipelineIndicator();
  }
}

async function handleWalletConnect(adapterId) {
  const adapter = getWalletAdapter(adapterId);
  if (!adapter) return;
  await runWalletBusy(`wallet-connect-${adapterId}`, async () => {
    zeroizeWalletSuite(null);
    const conn = await adapter.connect();
    if (!StrKey.isValidEd25519PublicKey(conn.address || "")) {
      throw new Error(`${adapter.name} returned an invalid Stellar G-address.`);
    }
    walletState.adapterId = adapter.id;
    walletState.adapterName = adapter.name;
    walletState.walletAddress = conn.address;
    walletState.walletRpcUrl = conn.sorobanRpcUrl || null;
    walletState.wdTo = conn.address;
    walletState.pendingDeposits = [];
    walletState.depositsScanned = false;
    walletState.lookupTxHash = "";
    walletState.trackedMuxIds = ["1042", "2001"];
    walletState.autoLockedReason = null;
    syncSavedPrfCred();
    await syncWalletNetworkCheck(adapter);
    await refreshWalletVaultSnapshot();
  });
}

async function handleWalletUnlockPrf(mode = "auto") {
  const adapter = getWalletAdapter(walletState.adapterId);
  if (!adapter || !walletState.walletAddress) return;
  const coldHash = walletState.coldHashDraft.trim();
  await runWalletBusy("wallet-unlock-prf", async () => {
    let prfBytes = null;
    try {
      await assertActiveWalletConsistency(adapter);
      if (walletState.snapshotLoading || walletState.snapshotError) {
        throw new Error(
          "Wait for live vault status check to finish (click Refresh if RPC failed) before unlocking with Passkey.",
        );
      }
      if (typeof adapter.deriveSuiteWithPrf !== "function") {
        throw new Error(`${adapter.name} does not support WebAuthn PRF dual-factor unlock.`);
      }
      const vaultExists = Boolean(walletState.snapshot?.wasmHashHex);
      if (mode === "register" && vaultExists) {
        throw new Error(
          "Vault is already deployed on-chain — unlock with your existing passkey instead of creating a new one.",
        );
      }
      const networkPassphrase = getNetworkPassphrase(walletState.network);
      const networkTag = getWalletNetworkTag();
      const shouldRegister =
        !vaultExists && (mode === "register" || (mode === "auto" && !walletState.savedPrfCredId));
      const prfRes = shouldRegister
        ? await registerPrfPasskey({
            walletAddress: walletState.walletAddress,
            networkTag,
            vaultSlot: walletState.vaultSlot,
            excludeCredentialIds: walletState.savedPrfCredId ? [walletState.savedPrfCredId] : [],
          })
        : await unlockWithPrfPasskey({
            walletAddress: walletState.walletAddress,
            networkTag,
            vaultSlot: walletState.vaultSlot,
            credentialIdB64u: mode === "existing" ? "" : walletState.savedPrfCredId,
          });
      prfBytes = prfRes.prfOutputBytes;
      walletState.savedPrfCredId = prfRes.credentialIdB64u;
      const suite = await adapter.deriveSuiteWithPrf({
        address: walletState.walletAddress,
        networkPassphrase,
        vaultSlot: walletState.vaultSlot,
        prfOutputBytes: prfBytes,
        coldRecoveryHashHex: coldHash,
      });
      let keyCheck = null;
      const targetVaultId = suite.vaultId || walletState.predictedVaultId;
      if (walletState.snapshot?.wasmHashHex) {
        const rpcServer = getWalletRpcServer(walletState.network, walletState.walletRpcUrl);
        try {
          keyCheck = await verifyDerivedSuiteOnChain(rpcServer, {
            vaultId: targetVaultId,
            network: walletState.network,
            pq65Hash: suite.pq65Hash,
            edSovPk32: suite.edSovPk32,
            opPq44Id: suite.opPq44Id,
          });
        } catch (verifyErr) {
          suite.zeroize?.();
          throw verifyErr;
        }
      }
      zeroizeWalletSuite(null);
      walletState.suite = suite;
      walletState.keyCheck = keyCheck;
      walletState.autoLockedReason = null;
      walletState.predictedVaultId = targetVaultId;
      walletState.notice =
        "PQ key suite derived in volatile RAM via WebAuthn PRF (zero passphrase, zero files).";
    } catch (err) {
      if (
        err?.code === "PRF_UNSUPPORTED" ||
        err?.name === "NotSupportedError" ||
        err?.name === "SecurityError"
      ) {
        walletState.passphraseFallbackOpen = true;
      }
      throw err;
    } finally {
      if (prfBytes instanceof Uint8Array) prfBytes.fill(0);
    }
  });
}

async function handleWalletUnlock() {
  const adapter = getWalletAdapter(walletState.adapterId);
  if (!adapter || !walletState.walletAddress) return;
  const passEl = document.getElementById("wallet-pq-passphrase");
  const pass = passEl?.value ?? "";
  if (passEl) passEl.value = "";
  const coldHash = walletState.coldHashDraft.trim();
  await runWalletBusy("wallet-unlock", async () => {
    try {
      await assertActiveWalletConsistency(adapter);
      const networkPassphrase = getNetworkPassphrase(walletState.network);
      const suite = await adapter.deriveSuite({
        address: walletState.walletAddress,
        networkPassphrase,
        vaultSlot: walletState.vaultSlot,
        passphrase: pass,
        coldRecoveryHashHex: coldHash,
      });
      let keyCheck = null;
      const targetVaultId = suite.vaultId || walletState.predictedVaultId;
      if (walletState.snapshot?.wasmHashHex) {
        const rpcServer = getWalletRpcServer(walletState.network, walletState.walletRpcUrl);
        try {
          keyCheck = await verifyDerivedSuiteOnChain(rpcServer, {
            vaultId: targetVaultId,
            network: walletState.network,
            pq65Hash: suite.pq65Hash,
            edSovPk32: suite.edSovPk32,
            opPq44Id: suite.opPq44Id,
          });
        } catch (verifyErr) {
          suite.zeroize?.();
          throw verifyErr;
        }
      }
      zeroizeWalletSuite(null);
      walletState.suite = suite;
      walletState.keyCheck = keyCheck;
      walletState.autoLockedReason = null;
      walletState.predictedVaultId = targetVaultId;
      walletState.notice = "PQ key suite derived cleanly in volatile RAM (zero files stored).";
    } finally {
      const currentPassEl = document.getElementById("wallet-pq-passphrase");
      if (currentPassEl) currentPassEl.value = "";
    }
  });
}

function renderWalletTab() {
  const el = document.getElementById("wallet-content");
  if (!el) return;
  el.innerHTML = renderWalletVaultHtml(walletState);
  wireCopyButtons(el);
  if (walletState.suite) tickWalletCountdownDom();

  document.getElementById("btn-connect-varial")?.addEventListener("click", () => handleWalletConnect("varial"));
  document.getElementById("btn-connect-lobstr")?.addEventListener("click", () => handleWalletConnect("lobstr"));
  document.getElementById("btn-wallet-disconnect")?.addEventListener("click", disconnectWallet);
  document.getElementById("btn-wallet-stay-unlocked")?.addEventListener("click", () => {
    bumpWalletIdleTimer();
  });
  document.getElementById("btn-wallet-lock-ram")?.addEventListener("click", () => {
    zeroizeWalletSuite("RAM PQ keys locked. Wallet remains connected in read-only mode.", {
      markAutoLocked: true,
    });
    renderWalletTab();
  });
  document.getElementById("btn-wallet-refresh")?.addEventListener("click", async () => {
    const adapter = getWalletAdapter(walletState.adapterId);
    if (adapter) {
      try {
        await assertActiveWalletConsistency(adapter);
      } catch (err) {
        walletState.error = formatWalletError(err);
        renderWalletTab();
        return;
      }
    }
    await refreshWalletVaultSnapshot();
  });

  document.getElementById("wallet-network-select")?.addEventListener("change", async (evt) => {
    const nextNet = evt.target.value === "mainnet" ? "mainnet" : "testnet";
    if (nextNet === walletState.network) return;
    walletState.network = nextNet;
    zeroizeWalletSuite("Network changed — RAM PQ keys zeroized.", { markAutoLocked: false });
    walletState.pendingDeposits = [];
    walletState.depositsScanned = false;
    walletState.lookupTxHash = "";
    walletState.trackedMuxIds = ["1042", "2001"];
    walletState.snapshot = null;
    walletState.snapshotError = null;
    walletState.coldHashDraft = "";
    syncSavedPrfCred();
    const adapter = getWalletAdapter(walletState.adapterId);
    if (adapter && walletState.walletAddress) {
      await syncWalletNetworkCheck(adapter);
      await refreshWalletVaultSnapshot();
    } else {
      renderWalletTab();
    }
  });

  document.getElementById("wallet-slot-select")?.addEventListener("change", async (evt) => {
    const slot = Number(evt.target.value);
    if (!Number.isInteger(slot) || slot < 0 || slot > 9 || slot === walletState.vaultSlot) return;
    walletState.vaultSlot = slot;
    zeroizeWalletSuite("Vault slot changed — RAM PQ keys zeroized.", { markAutoLocked: false });
    walletState.pendingDeposits = [];
    walletState.depositsScanned = false;
    walletState.lookupTxHash = "";
    walletState.trackedMuxIds = ["1042", "2001"];
    walletState.snapshot = null;
    walletState.snapshotError = null;
    walletState.coldHashDraft = "";
    if (walletState.walletAddress) await refreshWalletVaultSnapshot();
    else renderWalletTab();
  });

  const walletSubtabs = Array.from(el.querySelectorAll("[data-wallet-subtab]"));
  walletSubtabs.forEach((btn, idx) => {
    btn.addEventListener("click", () => {
      walletState.activeSubTab = btn.getAttribute("data-wallet-subtab");
      renderWalletTab();
    });
    btn.addEventListener("keydown", (evt) => {
      let nextIdx = -1;
      if (evt.key === "ArrowRight") nextIdx = (idx + 1) % walletSubtabs.length;
      else if (evt.key === "ArrowLeft") nextIdx = (idx - 1 + walletSubtabs.length) % walletSubtabs.length;
      else if (evt.key === "Home") nextIdx = 0;
      else if (evt.key === "End") nextIdx = walletSubtabs.length - 1;
      if (nextIdx === -1) return;
      evt.preventDefault();
      const targetTab = walletSubtabs[nextIdx];
      walletState.activeSubTab = targetTab.getAttribute("data-wallet-subtab");
      renderWalletTab();
      document.getElementById(targetTab.id)?.focus?.();
    });
  });
  el.querySelectorAll("[data-set-move-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      walletState.moveSubMode = btn.getAttribute("data-set-move-mode") === "transfer" ? "transfer" : "withdraw";
      renderWalletTab();
    });
  });

  document.getElementById("wallet-cold-hash")?.addEventListener("input", (evt) => {
    walletState.coldHashDraft = evt.target.value;
  });
  document.getElementById("btn-wallet-unlock-prf")?.addEventListener("click", () => handleWalletUnlockPrf("auto"));
  document.getElementById("btn-wallet-register-prf")?.addEventListener("click", () => handleWalletUnlockPrf("register"));
  document.getElementById("btn-wallet-use-existing-prf")?.addEventListener("click", () => handleWalletUnlockPrf("existing"));
  document.getElementById("btn-wallet-clear-prf")?.addEventListener("click", () => {
    clearSavedPrfCredentialId(getWalletNetworkTag(), walletState.walletAddress);
    walletState.savedPrfCredId = "";
    walletState.notice = "Saved public passkey credential ID removed from this browser.";
    renderWalletTab();
  });
  document.getElementById("wallet-passphrase-fallback")?.addEventListener("toggle", (evt) => {
    walletState.passphraseFallbackOpen = Boolean(evt.target.open);
  });
  document.getElementById("wallet-unlock-form")?.addEventListener("submit", (evt) => {
    evt.preventDefault();
    handleWalletUnlock();
  });

  document.getElementById("btn-wallet-deploy")?.addEventListener("click", () => {
    const adapter = getWalletAdapter(walletState.adapterId);
    if (!adapter || !walletState.suite) return;
    runWalletBusy("wallet-deploy", async () => {
      await assertActiveWalletConsistency(adapter);
      const rpcServer = getWalletRpcServer(walletState.network, walletState.walletRpcUrl);
      const res = await walletDeployVault(rpcServer, {
        wallet: adapter,
        suite: walletState.suite,
        network: walletState.network,
        seqMap: _walletSeqMap,
        onStage: setStageIndicator,
      });
      addReceipt({
        title: `Deployed Personal mux204 Vault (${walletState.network})`,
        statusLabel: "✓ DEPLOYED",
        tone: "emerald",
        network: walletState.network,
        txHash: res.txHash,
        ledger: res.ledger,
        summary: `Vault ${shortStr(walletState.predictedVaultId, 8, 8)} • Fee: ${formatInt(res.feeChargedStroops)} stroops.`,
      });
      await refreshWalletVaultSnapshot();
    });
  });

  for (const [id, key] of [
    ["wallet-op-xlm-tx", "opXlmPerTx"],
    ["wallet-op-xlm-day", "opXlmDaily"],
    ["wallet-op-usdc-tx", "opUsdcPerTx"],
    ["wallet-op-usdc-day", "opUsdcDaily"],
  ]) {
    document.getElementById(id)?.addEventListener("input", (evt) => {
      walletState[key] = evt.target.value;
    });
  }

  document.getElementById("btn-wallet-register-op")?.addEventListener("click", () => {
    const adapter = getWalletAdapter(walletState.adapterId);
    if (!adapter || !walletState.suite) return;
    runWalletBusy("wallet-register-op", async () => {
      await assertActiveWalletConsistency(adapter);
      const xlmPerTx = parseAmountToStroops(walletState.opXlmPerTx);
      const xlmDaily = parseAmountToStroops(walletState.opXlmDaily);
      if (xlmPerTx > xlmDaily) throw new Error("XLM per-tx cap cannot exceed XLM 24h cap.");
      const usdcPerTx = parseAmountToStroops(walletState.opUsdcPerTx);
      const usdcDaily = parseAmountToStroops(walletState.opUsdcDaily);
      if (usdcPerTx > usdcDaily) throw new Error("USDC per-tx cap cannot exceed USDC 24h cap.");
      const rpcServer = getWalletRpcServer(walletState.network, walletState.walletRpcUrl);
      const results = await walletRegisterOperatorAndCaps(rpcServer, {
        wallet: adapter,
        suite: walletState.suite,
        network: walletState.network,
        vaultId: walletState.predictedVaultId,
        pqOnlyMode: Boolean(walletState.snapshot?.pqOnlyMode),
        xlmPerTx,
        xlmDaily,
        usdcPerTx,
        usdcDaily,
        seqMap: _walletSeqMap,
        onStage: setStageIndicator,
      });
      for (const r of results) {
        addReceipt({
          title: r.label,
          statusLabel: "✓ CONFIRMED",
          tone: "emerald",
          network: walletState.network,
          txHash: r.txHash,
          ledger: r.ledger,
          summary: `Fee: ${formatInt(r.feeChargedStroops)} stroops.`,
        });
      }
      await refreshWalletVaultSnapshot();
    });
  });

  document.getElementById("wallet-receive-mux")?.addEventListener("change", (evt) => {
    try {
      walletState.receiveMuxId = parseU64MuxId(evt.target.value, "Sub-account mux_id").toString();
      trackWalletMuxId(walletState.receiveMuxId);
      walletState.error = null;
    } catch (err) {
      walletState.error = formatWalletError(err);
    }
    renderWalletTab();
  });
  document.getElementById("wallet-dep-asset")?.addEventListener("change", (evt) => {
    walletState.depositAsset = evt.target.value === "USDC" ? "USDC" : "XLM";
  });
  document.getElementById("wallet-dep-amount")?.addEventListener("input", (evt) => {
    walletState.depositAmount = evt.target.value;
  });
  document.getElementById("wallet-deposit-form")?.addEventListener("submit", (evt) => {
    evt.preventDefault();
    const adapter = getWalletAdapter(walletState.adapterId);
    if (!adapter || !walletState.walletAddress) return;
    runWalletBusy("wallet-deposit", async () => {
      await assertActiveWalletConsistency(adapter);
      const rpcServer = getWalletRpcServer(walletState.network, walletState.walletRpcUrl);
      const amountStroops = parseAmountToStroops(walletState.depositAmount);
      const muxId = parseU64MuxId(walletState.receiveMuxId || "1042", "Sub-account mux_id");
      const res = await walletDepositToW(rpcServer, {
        wallet: adapter,
        walletAddress: walletState.walletAddress,
        network: walletState.network,
        vaultId: walletState.predictedVaultId,
        muxId,
        assetSymbol: walletState.depositAsset,
        amountStroops,
        seqMap: _walletSeqMap,
        onStage: setStageIndicator,
      });
      trackWalletMuxId(muxId);
      addReceipt({
        title: `Deposited ${formatStroops(amountStroops)} ${walletState.depositAsset} to W-address #${muxId}`,
        statusLabel: "✓ DEPOSITED",
        tone: "emerald",
        network: walletState.network,
        txHash: res.txHash,
        ledger: res.ledger,
        summary: `SAC transfer to ${shortStr(res.wAddress, 10, 8)} • Click Scan Recent (~2h) to reconcile.`,
      });
      await refreshWalletVaultSnapshot();
    });
  });

  const runWalletDepositScan = (actionName, opts = {}) => {
    runWalletBusy(actionName, async () => {
      const rpcServer = getWalletRpcServer(walletState.network, walletState.walletRpcUrl);
      const scanned = await walletScanUnattributedDeposits(rpcServer, {
        vaultId: walletState.predictedVaultId,
        network: walletState.network,
        ...opts,
      });
      walletState.pendingDeposits = scanned;
      walletState.depositsScanned = true;
      if (scanned?.truncated) {
        walletState.notice =
          "Deposit scan hit the RPC page cap before latest ledger — paste a tx hash or use Scan Deeper / CLI with --start-ledger if a deposit is missing.";
      } else if (scanned.length === 0) {
        walletState.notice = `Scanned ${formatInt(scanned?.scannedLedgers ?? opts.lookbackLedgers ?? 1_500)} recent ledgers — no unattributed deposits found.`;
      }
    });
  };
  document.getElementById("btn-wallet-scan-deposits")?.addEventListener("click", () => {
    runWalletDepositScan("wallet-scan", { lookbackLedgers: 1_500, chunkSize: 1_500 });
  });
  document.getElementById("btn-wallet-scan-deeper")?.addEventListener("click", () => {
    runWalletDepositScan("wallet-scan-deeper", { lookbackLedgers: 9_000, chunkSize: 1_500 });
  });
  document.getElementById("wallet-lookup-tx-hash")?.addEventListener("input", (evt) => {
    walletState.lookupTxHash = evt.target.value;
  });
  document.getElementById("wallet-lookup-tx-form")?.addEventListener("submit", (evt) => {
    evt.preventDefault();
    const txHash = walletState.lookupTxHash.trim();
    runWalletBusy("wallet-lookup-tx", async () => {
      const rpcServer = getWalletRpcServer(walletState.network, walletState.walletRpcUrl);
      const res = await walletLookupPendingDepositByTxHash(rpcServer, {
        vaultId: walletState.predictedVaultId,
        network: walletState.network,
        txHash,
      });
      walletState.depositsScanned = true;
      if (res.pending.length > 0) {
        const existingRefs = new Set(walletState.pendingDeposits.map((d) => d.refHashHex));
        const additions = res.pending.filter((d) => !existingRefs.has(d.refHashHex));
        walletState.pendingDeposits = [...additions, ...walletState.pendingDeposits];
        walletState.lookupTxHash = "";
        walletState.notice = `Found ${res.pending.length} unattributed deposit(s) in ledger #${formatInt(res.ledger)}.`;
      } else if (res.alreadyAttributedCount > 0) {
        walletState.notice = `Deposit in ledger #${formatInt(res.ledger)} is already attributed to this vault.`;
      } else {
        walletState.notice = `No matching CAP-0067 deposit events for this vault in ledger #${formatInt(res.ledger)}.`;
      }
    });
  });

  el.querySelectorAll("[data-reconcile-idx]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const idx = Number(btn.getAttribute("data-reconcile-idx"));
      const dep = walletState.pendingDeposits[idx];
      const adapter = getWalletAdapter(walletState.adapterId);
      if (!dep || !adapter || !walletState.suite) return;
      runWalletBusy("wallet-reconcile", async () => {
        await assertActiveWalletConsistency(adapter);
        const rpcServer = getWalletRpcServer(walletState.network, walletState.walletRpcUrl);
        const res = await walletReconcileDeposit(rpcServer, {
          wallet: adapter,
          suite: walletState.suite,
          network: walletState.network,
          vaultId: walletState.predictedVaultId,
          pqOnlyMode: Boolean(walletState.snapshot?.pqOnlyMode),
          deposit: dep,
          seqMap: _walletSeqMap,
          onStage: setStageIndicator,
        });
        walletState.pendingDeposits.splice(idx, 1);
        trackWalletMuxId(dep.muxId);
        walletState.wdMux = dep.muxId.toString();
        walletState.wdAsset = dep.symbol === "USDC" ? "USDC" : "XLM";
        walletState.wdAmount = formatStroopsPlain(dep.amount);
        walletState.notice = `Reconciled ${formatStroops(dep.amount)} ${dep.symbol} into #${dep.muxId}. Withdraw form pre-filled — open Send & Move to pay out.`;
        addReceipt({
          title: `Reconciled ${formatStroops(dep.amount)} ${dep.symbol} → #${dep.muxId}`,
          statusLabel: "✓ RECONCILED",
          tone: "emerald",
          network: walletState.network,
          txHash: res.txHash,
          ledger: res.ledger,
          summary: `${res.scheme} • Fee: ${formatInt(res.feeChargedStroops)} stroops.`,
        });
        await refreshWalletVaultSnapshot();
      });
    });
  });

  el.querySelectorAll("[data-prefill-wd-mux]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const muxStr = String(btn.getAttribute("data-prefill-wd-mux") || "").trim();
      if (!muxStr) return;
      walletState.wdMux = muxStr;
      const bucket = (walletState.snapshot?.buckets || []).find((b) => b.muxId.toString() === muxStr);
      if (bucket) {
        const assets = walletState.snapshot?.assets || [];
        const xlmBal = assets[0] ? BigInt(bucket.balances[assets[0].sacId] ?? 0n) : 0n;
        const usdcBal = assets[1] ? BigInt(bucket.balances[assets[1].sacId] ?? 0n) : 0n;
        if (usdcBal > 0n && xlmBal === 0n) {
          walletState.wdAsset = "USDC";
          walletState.wdAmount = formatStroopsPlain(usdcBal);
        } else if (xlmBal > 0n) {
          walletState.wdAsset = "XLM";
          walletState.wdAmount = formatStroopsPlain(xlmBal);
        }
      }
      walletState.activeSubTab = "move";
      walletState.moveSubMode = "withdraw";
      renderWalletTab();
    });
  });

  for (const [id, key] of [
    ["wallet-xfer-from", "xferFromMux"],
    ["wallet-xfer-to", "xferToMux"],
    ["wallet-xfer-amount", "xferAmount"],
  ]) {
    document.getElementById(id)?.addEventListener("input", (evt) => {
      walletState[key] = evt.target.value;
    });
  }
  document.getElementById("wallet-xfer-asset")?.addEventListener("change", (evt) => {
    walletState.xferAsset = evt.target.value === "USDC" ? "USDC" : "XLM";
  });
  document.getElementById("wallet-transfer-form")?.addEventListener("submit", (evt) => {
    evt.preventDefault();
    const adapter = getWalletAdapter(walletState.adapterId);
    if (!adapter || !walletState.suite) return;
    runWalletBusy("wallet-transfer", async () => {
      await assertActiveWalletConsistency(adapter);
      const rpcServer = getWalletRpcServer(walletState.network, walletState.walletRpcUrl);
      const amountStroops = parseAmountToStroops(walletState.xferAmount);
      const fromMux = parseU64MuxId(walletState.xferFromMux, "From mux_id");
      const toMux = parseU64MuxId(walletState.xferToMux, "To mux_id");
      const res = await walletTransferSub(rpcServer, {
        wallet: adapter,
        suite: walletState.suite,
        network: walletState.network,
        vaultId: walletState.predictedVaultId,
        pqOnlyMode: Boolean(walletState.snapshot?.pqOnlyMode),
        fromMux,
        toMux,
        assetSymbol: walletState.xferAsset,
        amountStroops,
        seqMap: _walletSeqMap,
        onStage: setStageIndicator,
      });
      trackWalletMuxId(fromMux);
      trackWalletMuxId(toMux);
      addReceipt({
        title: `Internal transfer_sub (${formatStroops(amountStroops)} ${walletState.xferAsset}: #${fromMux} → #${toMux})`,
        statusLabel: "✓ TRANSFERRED",
        tone: "emerald",
        network: walletState.network,
        txHash: res.txHash,
        ledger: res.ledger,
        summary: `${res.scheme} • Fee: ${formatInt(res.feeChargedStroops)} stroops.`,
      });
      await refreshWalletVaultSnapshot();
    });
  });

  for (const [id, key] of [
    ["wallet-wd-mux", "wdMux"],
    ["wallet-wd-amount", "wdAmount"],
    ["wallet-wd-to", "wdTo"],
  ]) {
    document.getElementById(id)?.addEventListener("input", (evt) => {
      walletState[key] = evt.target.value;
    });
  }
  document.getElementById("wallet-wd-asset")?.addEventListener("change", (evt) => {
    walletState.wdAsset = evt.target.value === "USDC" ? "USDC" : "XLM";
  });
  document.getElementById("wallet-wd-signer")?.addEventListener("change", (evt) => {
    walletState.wdSigner = evt.target.value === "operator44" ? "operator44" : "auto";
  });
  document.getElementById("wallet-withdraw-form")?.addEventListener("submit", (evt) => {
    evt.preventDefault();
    const adapter = getWalletAdapter(walletState.adapterId);
    if (!adapter || !walletState.suite) return;
    runWalletBusy("wallet-withdraw", async () => {
      await assertActiveWalletConsistency(adapter);
      const rpcServer = getWalletRpcServer(walletState.network, walletState.walletRpcUrl);
      const amountStroops = parseAmountToStroops(walletState.wdAmount);
      const muxId = parseU64MuxId(walletState.wdMux, "Withdraw mux_id");
      const res = await walletWithdraw(rpcServer, {
        wallet: adapter,
        suite: walletState.suite,
        network: walletState.network,
        vaultId: walletState.predictedVaultId,
        pqOnlyMode: Boolean(walletState.snapshot?.pqOnlyMode),
        muxId,
        assetSymbol: walletState.wdAsset,
        toAddress: walletState.wdTo.trim(),
        amountStroops,
        signerMode: walletState.wdSigner,
        seqMap: _walletSeqMap,
        onStage: setStageIndicator,
      });
      trackWalletMuxId(muxId);
      addReceipt({
        title: `Withdrew ${formatStroops(amountStroops)} ${walletState.wdAsset} from #${muxId}`,
        statusLabel: "✓ WITHDRAWN",
        tone: "emerald",
        network: walletState.network,
        txHash: res.txHash,
        ledger: res.ledger,
        summary: `${res.scheme} • Fee: ${formatInt(res.feeChargedStroops)} stroops.`,
      });
      await refreshWalletVaultSnapshot();
    });
  });

  const last6 = (walletState.predictedVaultId || "").slice(-6).toUpperCase();
  const netTag = walletState.network === "mainnet" ? "MAINNET" : "TESTNET";
  const expectedLockPhrase = `LOCKDOWN ${netTag} ${last6}`;
  const expectedRecoverPhrase = `RECOVER ${netTag} ${last6}`;
  const lockBtn = el.querySelector("#wallet-lockdown-form button[type='submit']");
  const recBtn = el.querySelector("#wallet-recover-form button[type='submit']");
  const txBlocked =
    walletState.isFramed ||
    Boolean(walletState.walletMismatchMsg) ||
    Boolean(walletState.busy) ||
    (Boolean(walletState.snapshot?.wasmHashHex) && !walletState.snapshot?.matchesPinnedWasm);

  document.getElementById("wallet-lockdown-confirm")?.addEventListener("input", (evt) => {
    walletState.lockdownConfirm = evt.target.value;
    if (lockBtn) {
      lockBtn.disabled =
        txBlocked ||
        Boolean(walletState.snapshot?.pqOnlyMode) ||
        evt.target.value.trim() !== expectedLockPhrase;
    }
  });
  document.getElementById("wallet-lockdown-form")?.addEventListener("submit", (evt) => {
    evt.preventDefault();
    const adapter = getWalletAdapter(walletState.adapterId);
    if (!adapter || !walletState.suite || walletState.lockdownConfirm.trim() !== expectedLockPhrase) return;
    runWalletBusy("wallet-lockdown", async () => {
      await assertActiveWalletConsistency(adapter);
      const rpcServer = getWalletRpcServer(walletState.network, walletState.walletRpcUrl);
      const res = await walletActivatePqOnlyMode(rpcServer, {
        wallet: adapter,
        suite: walletState.suite,
        network: walletState.network,
        vaultId: walletState.predictedVaultId,
        pqOnlyMode: Boolean(walletState.snapshot?.pqOnlyMode),
        seqMap: _walletSeqMap,
        onStage: setStageIndicator,
      });
      walletState.lockdownConfirm = "";
      addReceipt({
        title: `Post-Quantum-Only Mode (${walletState.network})`,
        statusLabel: "✓ PQ-ONLY",
        tone: "amber",
        network: walletState.network,
        txHash: res.txHash,
        ledger: res.ledger,
        summary: `Classical Ed25519 signers permanently disabled • Fee: ${formatInt(res.feeChargedStroops)} stroops.`,
      });
      await refreshWalletVaultSnapshot();
    });
  });

  document.getElementById("wallet-recover-confirm")?.addEventListener("input", (evt) => {
    walletState.recoverConfirm = evt.target.value;
    if (recBtn) {
      recBtn.disabled =
        txBlocked ||
        Boolean(walletState.suite?.externalColdHash) ||
        evt.target.value.trim() !== expectedRecoverPhrase;
    }
  });
  document.getElementById("wallet-recover-form")?.addEventListener("submit", (evt) => {
    evt.preventDefault();
    const adapter = getWalletAdapter(walletState.adapterId);
    if (!adapter || !walletState.suite || walletState.recoverConfirm.trim() !== expectedRecoverPhrase) return;
    runWalletBusy("wallet-recover", async () => {
      await assertActiveWalletConsistency(adapter);
      const rpcServer = getWalletRpcServer(walletState.network, walletState.walletRpcUrl);
      const res = await walletExecuteColdRecovery(rpcServer, {
        wallet: adapter,
        suite: walletState.suite,
        network: walletState.network,
        vaultId: walletState.predictedVaultId,
        pqOnlyMode: Boolean(walletState.snapshot?.pqOnlyMode),
        seqMap: _walletSeqMap,
        onStage: setStageIndicator,
      });
      walletState.recoverConfirm = "";
      addReceipt({
        title: `ML-DSA-87 Cold Recovery (${walletState.network})`,
        statusLabel: "✓ EPOCH ROTATED",
        tone: "emerald",
        network: walletState.network,
        txHash: res.txHash,
        ledger: res.ledger,
        summary: `${res.scheme} • Fee: ${formatInt(res.feeChargedStroops)} stroops.`,
      });
      await refreshWalletVaultSnapshot();
    });
  });
}

// ── URL Hydration & Boot ──
function hydrateFromUrl() {
  try {
    const params = new URLSearchParams(window.location.search);
    const mode = (params.get("mode") || "").toLowerCase();
    const view = (params.get("view") || "").toLowerCase();
    const stepParam = (params.get("step") || "").toUpperCase();
    const network = (params.get("network") || "").toLowerCase();
    const vault = (params.get("vault") || "").trim().slice(0, 64);
    const mux = (params.get("mux") || "").trim().slice(0, 256);
    const asset = (params.get("asset") || "").trim().slice(0, 64);
    const symbol = (params.get("symbol") || "").trim().slice(0, 12);

    if (network === "mainnet" || network === "testnet") appState.inspectForm.network = network;
    if (mux) appState.inspectForm.muxIds = mux;
    if (asset) appState.inspectForm.extraAsset = asset;
    if (symbol) appState.inspectForm.extraSymbol = symbol;

    if (view === "audit") {
      appState.demoView = "audit";
    } else if (/^S(0[1-9]|1[0-5])$/.test(stepParam) && MISSION_STEP_MAP.has(stepParam)) {
      appState.activeExhibitId = stepParam;
      appState.demoView = "focus";
    }

    if (vault && StrKey.isValidContract(vault)) {
      appState.inspectForm.vaultId = vault;
      appState.monitorMode = "inspect";
      appState.topMode = "proofs";
      return { autoInspect: true, autoMainnet: false };
    }
    if (mode === "mainnet") {
      appState.monitorMode = "mainnet";
      appState.topMode = "proofs";
      return { autoInspect: false, autoMainnet: true };
    }
    if (mode === "inspect") {
      appState.monitorMode = "inspect";
      appState.topMode = "proofs";
      return { autoInspect: false, autoMainnet: false };
    }
    if (mode === "proofs") {
      appState.topMode = "proofs";
      return { autoInspect: false, autoMainnet: false };
    }
    if (mode === "wallet") {
      appState.topMode = "wallet";
      return { autoInspect: false, autoMainnet: false };
    }
  } catch {
    // Ignore malformed query strings.
  }
  return { autoInspect: false, autoMainnet: false };
}

initThemeToggle();
initTopModeTabs();

// Report & mobile index dialogs.
document.getElementById("btn-open-report-dialog")?.addEventListener("click", () => {
  syncReportDialogJson();
  document.getElementById("report-dialog")?.showModal?.();
});
document.getElementById("btn-close-report-dialog")?.addEventListener("click", () => {
  document.getElementById("report-dialog")?.close?.();
});
document.getElementById("btn-close-mobile-index")?.addEventListener("click", () => {
  document.getElementById("mobile-index-dialog")?.close?.();
});
wireReportActions(document.getElementById("report-dialog"));

// Reset Wallet idle timer on genuine user interaction inside Wallet Mode.
const walletPanel = document.getElementById("panel-wallet");
for (const evtName of ["click", "input", "keydown"]) {
  walletPanel?.addEventListener(
    evtName,
    () => {
      if (walletState.suite && !walletState.busy) {
        bumpWalletIdleTimer();
      }
    },
    { passive: true },
  );
}

// Keyboard ArrowLeft / ArrowRight navigation between exhibits in Showroom Focus mode.
document.addEventListener("keydown", (evt) => {
  if (appState.topMode !== "demo" || appState.demoView !== "focus") return;
  const tag = document.activeElement?.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
  if (document.querySelector("dialog[open]")) return;
  const order = ["welcome", ...MISSION_STEPS.map((s) => s.id)];
  const idx = order.indexOf(appState.activeExhibitId);
  if (idx === -1) return;
  if (evt.key === "ArrowRight" && idx < order.length - 1 && !evt.metaKey && !evt.ctrlKey && !evt.altKey) {
    if (document.activeElement?.closest('[role="tablist"]')) return;
    selectExhibit(order[idx + 1]);
  } else if (evt.key === "ArrowLeft" && idx > 0 && !evt.metaKey && !evt.ctrlKey && !evt.altKey) {
    if (document.activeElement?.closest('[role="tablist"]')) return;
    selectExhibit(order[idx - 1]);
  }
});

window.addEventListener("focus", async () => {
  if (!walletState.walletAddress || walletState.busy) return;
  const adapter = getWalletAdapter(walletState.adapterId);
  if (!adapter) return;
  const prevAddr = walletState.walletAddress;
  const prevMismatch = walletState.walletMismatchMsg;
  const prevError = walletState.error;
  const prevUnlocked = Boolean(walletState.suite);
  try {
    await assertActiveWalletConsistency(adapter, {
      checkAddress: Boolean(adapter.silentAddressCheck),
    });
    if (
      walletState.walletAddress !== prevAddr ||
      walletState.walletMismatchMsg !== prevMismatch ||
      walletState.error !== prevError ||
      Boolean(walletState.suite) !== prevUnlocked
    ) {
      renderWalletTab();
    }
  } catch (err) {
    if (!walletState.walletMismatchMsg) {
      walletState.error = formatWalletError(err);
    }
    if (
      walletState.walletAddress !== prevAddr ||
      walletState.walletMismatchMsg !== prevMismatch ||
      walletState.error !== prevError ||
      Boolean(walletState.suite) !== prevUnlocked
    ) {
      renderWalletTab();
    }
  }
});

window.addEventListener("pagehide", () => {
  _autoTourStopRequested = true;
  zeroizeSessionKeys(appState.session);
  appState.session = null;
  zeroizeWalletSuite(null);
});

const boot = hydrateFromUrl();
renderShowroom();
renderWalletTab();
renderPinnedSection();
selectTopMode(appState.topMode, { skipUrl: true });
renderPipelineIndicator();
syncReportDialogJson();

if (boot.autoInspect) {
  loadInspectedVault();
} else if (boot.autoMainnet) {
  loadMainnetStatus();
} else {
  loadPinnedSnapshot();
}
