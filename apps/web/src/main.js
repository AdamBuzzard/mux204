import "./styles/main.css";
import { Networks, StrKey } from "@stellar/stellar-sdk";
import { encodeMuxedContractAddress, predictVaultContractId } from "@mux204/sdk";
import { renderSplitDiffBoxHtml } from "./components/diff-box.js";
import { parseMuxIdList, renderVaultMonitorHtml } from "./components/vault-monitor.js";
import { renderWalletVaultHtml } from "./components/wallet-vault.js";
import { renderWRibbonHtml } from "./components/w-ribbon.js";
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
  walletReconcileDeposit,
  walletRegisterOperatorAndCaps,
  walletScanUnattributedDeposits,
  walletTransferSub,
  walletWithdraw,
} from "./lib/wallet-vault-ops.js";
import {
  MAINNET_USDC_SAC_ID,
  MAINNET_XLM_SAC_ID,
  MAX_TX_BYTES,
  MAX_TX_CPU,
  PINNED_MAINNET_CANARY,
  PINNED_TUSD_SAC_ID,
  PINNED_VAULT_ID,
  PINNED_W_1042,
  TESTNET_USDC_SAC_ID,
  TESTNET_XLM_SAC_ID,
  explorerContractUrl,
  explorerTxUrl,
} from "./lib/constants.js";
import { escapeHtml, formatInt, formatPct, formatStroops, shortStr } from "./lib/format.js";
import {
  createMainnetServer,
  createTestnetServer,
  inspectAnyVaultSnapshot,
  launchEphemeralTreasury,
  readMainnetHealthSnapshot,
  readVaultMetricsSnapshot,
  runClassicalEd25519OperatorPayout,
  runClawbackAndReconcile,
  runColdRecoveryMlDsa87,
  runDirectSacBypassAttack,
  runFakeSacSpoofCheck,
  runOldEpochKeyAttack,
  runOperatorMlDsa44Payout,
  runSovereignMlDsa65Payout,
  runStep1DepositAndReconcile,
  runTimelockedUpgradeTest,
  runTriggerQDayLockdown,
  zeroizeSessionKeys,
} from "./lib/stellar-client.js";

const server = createTestnetServer();
const mainnetServer = createMainnetServer();

const appState = {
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
  step1Status: null,
  spoofResult: null,
  diffResult: null,
  step3DiffResult: null,
  inspectorDiffResult: null,
  clawbackBanner: null,
  oldEpochBlockedResult: null,
  inspectorWInput: PINNED_W_1042,
  inspectorContractInput: PINNED_VAULT_ID,
  inspectorMuxIdInput: "1042",
  receipts: [],
  stageTrace: [],
  pinnedRefreshInFlight: false,
};

// Wallet Mode keeps derived PQ secrets strictly inside this module closure (never on window or storage).
let _walletSeqMap = new Map();
let _walletIdleTimer = null;
const WALLET_IDLE_MS = 5 * 60 * 1000;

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

function clearWalletIdleTimer() {
  if (_walletIdleTimer !== null) {
    clearTimeout(_walletIdleTimer);
    _walletIdleTimer = null;
  }
}

function zeroizeWalletSuite(reason = null) {
  clearWalletIdleTimer();
  if (walletState.suite) {
    try {
      walletState.suite.zeroize();
    } catch {
      // Ignore cleanup errors.
    }
    walletState.suite = null;
  }
  walletState.keyCheck = null;
  walletState.lockdownConfirm = "";
  walletState.recoverConfirm = "";
  if (reason) {
    walletState.notice = reason;
  }
}

function bumpWalletIdleTimer() {
  clearWalletIdleTimer();
  if (!walletState.suite) return;
  _walletIdleTimer = setTimeout(() => {
    zeroizeWalletSuite("RAM PQ keys auto-locked after 5 minutes of inactivity.");
    renderWalletTab();
  }, WALLET_IDLE_MS);
}

function getWalletNetworkTag() {
  return walletState.network === "mainnet" ? "PUBLIC" : "TESTNET";
}

function syncSavedPrfCred() {
  walletState.savedPrfCredId = walletState.walletAddress
    ? getSavedPrfCredentialId(getWalletNetworkTag(), walletState.walletAddress)
    : "";
}

function disconnectWallet() {
  zeroizeWalletSuite(null);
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
  walletState.savedPrfCredId = "";
  walletState.passphraseFallbackOpen = false;
  walletState.coldHashDraft = "";
  walletState.error = null;
  walletState.notice = "Wallet disconnected and RAM buffers zeroized.";
  renderWalletTab();
}

// ── Color-Scheme Toggle (follows Modern Web Guidance dark-mode-toggle) ──
function getOsScheme() {
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function getRenderedScheme() {
  const meta = document.querySelector('meta[name="color-scheme"]');
  const content = meta?.getAttribute("content") || "light dark";
  if (content === "dark" || content === "light") return content;
  return getOsScheme();
}

function initThemeToggle() {
  const meta = document.querySelector('meta[name="color-scheme"]');
  const btn = document.getElementById("theme-toggle");
  btn?.addEventListener("click", () => {
    const target = getRenderedScheme() === "dark" ? "light" : "dark";
    const osScheme = getOsScheme();
    try {
      if (target === osScheme) {
        localStorage.removeItem("color-scheme");
        meta?.setAttribute("content", "light dark");
      } else {
        localStorage.setItem("color-scheme", target);
        meta?.setAttribute("content", target);
      }
    } catch {
      meta?.setAttribute("content", target);
    }
  });

  window.addEventListener("storage", (evt) => {
    if (evt.key === "color-scheme") {
      meta?.setAttribute(
        "content",
        evt.newValue === "light" || evt.newValue === "dark" ? evt.newValue : "light dark",
      );
    }
  });
}

// ── Accessible Tabs (focusgroup + keyboard fallback + hidden="until-found") ──
function initTabs() {
  const tablist = document.getElementById("terminal-tablist");
  if (!tablist) return;
  const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
  const panels = tabs.map((t) => document.querySelector(`[aria-labelledby="${t.id}"]`));

  function selectTab(targetTab, moveFocus = false) {
    tabs.forEach((tab, idx) => {
      const selected = tab === targetTab;
      tab.ariaSelected = String(selected);
      tab.tabIndex = selected ? 0 : -1;
      tab.toggleAttribute("focusgroupstart", selected);
      const panel = panels[idx];
      if (panel) {
        if (selected) {
          panel.removeAttribute("hidden");
        } else {
          panel.hidden = "until-found";
        }
      }
    });
    if (moveFocus) {
      targetTab.focus();
    }
  }

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => selectTab(tab));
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
      selectTab(tabs[nextIdx], true);
    }
  });

  panels.forEach((panel, idx) => {
    panel?.addEventListener("beforematch", () => {
      selectTab(tabs[idx], false);
    });
  });
}

// ── Telemetry & Stage Helpers ──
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
    if (appState.stageTrace.length > 5) {
      appState.stageTrace.shift();
    }
  }
}

function setStageIndicator(stage, detail = {}) {
  const labels = {
    pass1_start: "Pass 1: Recording Simulation…",
    pass1_done: `Pass 1 OK (ledger ${detail.latestLedger ?? "?"})`,
    sign_start: "Signing FIPS 204 ML-DSA in RAM…",
    sign_done: `ML-DSA Signed (${detail.signMs ?? "?"} ms)`,
    pass2_start: "Pass 2: Enforcing __check_auth…",
    pass2_done: `Pass 2 Enforced (${formatInt(detail.cpuInstructions)} CPU • ${formatInt(
      detail.txBytes,
    )} B)`,
    broadcast_start: detail.detail || "Submitting to Testnet RPC…",
    finalized: `Confirmed Ledger ${detail.ledger ?? "?"}`,
  };
  const label = labels[stage] || stage;
  pushStageEntry({ stage, label }, STAGE_START_FOR_DONE[stage] || null);
  renderPipelineIndicator();
}

function markStageBlocked(err, customLabel = null) {
  let label = customLabel;
  if (!label) {
    if (err?.contractErrorCode != null) {
      const passNum = err?.simulationPass ?? 2;
      const errName = err.contractErrorName ? ` ${err.contractErrorName}` : "";
      label = `Pass ${passNum} Blocked (#${err.contractErrorCode}${errName})`;
    } else {
      const rawMsg = String(err?.message || err || "Error")
        .replace(/\s+/g, " ")
        .trim();
      const shortMsg = rawMsg.length > 36 ? `${rawMsg.slice(0, 33)}...` : rawMsg;
      label = `Blocked (${shortMsg})`;
    }
  }
  const entry = { label, tone: "blocked" };
  const last = appState.stageTrace[appState.stageTrace.length - 1];
  if (last && typeof last.label === "string" && last.label.endsWith("…")) {
    appState.stageTrace[appState.stageTrace.length - 1] = entry;
  } else {
    appState.stageTrace.push(entry);
    if (appState.stageTrace.length > 5) {
      appState.stageTrace.shift();
    }
  }
  renderPipelineIndicator();
}

function addReceipt(entry) {
  appState.receipts.unshift({
    id: `${Date.now()}-${appState.receipts.length}`,
    timestamp: new Date().toLocaleTimeString("en-US", { hour12: false }),
    ...entry,
  });
  if (appState.receipts.length > 25) {
    appState.receipts.length = 25;
  }
  renderReceiptLog();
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

function updateLiveLedgerClock(ledgerSeq, closeTimeMs) {
  const el = document.getElementById("live-ledger-clock");
  if (!el) return;
  if (!closeTimeMs) {
    el.textContent = "Ledger closeMs: syncing…";
    return;
  }
  el.textContent = `Ledger #${formatInt(ledgerSeq)} • CAP-0088 closeMs: ${closeTimeMs}`;
}

function renderPipelineIndicator() {
  const el = document.getElementById("pipeline-indicator");
  if (!el) return;
  if (appState.stageTrace.length === 0) {
    el.innerHTML = `<span class="stage-pill">Pipeline: Ready</span>`;
    return;
  }
  el.innerHTML = appState.stageTrace
    .map((item, i) => {
      const label = typeof item === "string" ? item : item?.label ?? "";
      const tone = typeof item === "object" ? item?.tone : null;
      const cls =
        tone === "blocked"
          ? "stage-pill stage-pill-blocked"
          : i === appState.stageTrace.length - 1
            ? "stage-pill stage-pill-active"
            : "stage-pill";
      return `<span class="${cls}">${escapeHtml(label)}</span>`;
    })
    .join("");
}

function renderHeroLaunchCard() {
  const badge = document.getElementById("session-badge");
  const summary = document.getElementById("session-summary");
  const btn = document.getElementById("btn-launch-session");
  const jumpLink = document.getElementById("link-jump-step1");
  const progress = document.getElementById("launch-progress");

  if (!badge || !summary || !btn || !progress) return;

  if (appState.busyAction === "launch") {
    badge.className = "badge badge-amber";
    badge.textContent = "◆ DEPLOYING EPHEMERAL VAULT…";
    btn.disabled = true;
    btn.textContent = "Deploying Live Testnet Vault…";
    if (jumpLink) jumpLink.hidden = true;
    progress.hidden = false;
    progress.innerHTML = `<span class="stage-pill stage-pill-active">${escapeHtml(
      appState.launchMessage || "Initializing…",
    )}</span>`;
    return;
  }

  if (appState.session) {
    const s = appState.session;
    const st = s.state;
    updateLiveLedgerClock(st.latestLedgerSeq, st.closeTimeMs);
    if (st.pqOnlyMode) {
      badge.className = "badge badge-crimson";
      badge.textContent = `✕ Q-DAY LOCKDOWN ACTIVE • EPOCH ${st.signerEpoch}`;
    } else {
      badge.className = "badge badge-emerald";
      badge.textContent = `✓ EPHEMERAL VAULT LIVE • EPOCH ${st.signerEpoch}`;
    }
    summary.innerHTML = `Vault: <a href="${explorerContractUrl(
      s.vaultContractId,
    )}" target="_blank" rel="noopener noreferrer" class="num">${escapeHtml(
      shortStr(s.vaultContractId, 10, 10),
    )}</a> • Keys held strictly in browser RAM • Fee-payer funded via Testnet Friendbot.`;
    btn.disabled = Boolean(appState.busyAction);
    btn.textContent = "Deploy New Ephemeral Vault";
    if (jumpLink) jumpLink.hidden = false;
    progress.hidden = true;
    progress.innerHTML = "";
  } else {
    badge.className = "badge badge-emerald";
    badge.textContent = "● READ-ONLY PROOF PINNED";
    btn.disabled = Boolean(appState.busyAction);
    btn.textContent = "Deploy Ephemeral Testnet Vault";
    if (jumpLink) jumpLink.hidden = true;
    progress.hidden = true;
    progress.innerHTML = "";
  }
}

function buildInspectBookmarkUrl() {
  const f = appState.inspectForm;
  const url = new URL(window.location.href);
  url.search = "";
  url.searchParams.set("mode", "inspect");
  url.searchParams.set("network", f.network === "testnet" ? "testnet" : "mainnet");
  const vaultId = f.vaultId.trim();
  if (vaultId) url.searchParams.set("vault", vaultId);
  const muxIds = f.muxIds.trim();
  if (muxIds) url.searchParams.set("mux", muxIds);
  const extraAsset = f.extraAsset.trim();
  if (extraAsset) url.searchParams.set("asset", extraAsset);
  const extraSymbol = f.extraSymbol.trim();
  if (extraSymbol) url.searchParams.set("symbol", extraSymbol);
  return url;
}

function selectMonitorMode(nextMode, { moveFocus = false } = {}) {
  const valid = nextMode === "mainnet" || nextMode === "inspect" ? nextMode : "testnet";
  appState.monitorMode = valid;
  renderPinnedSection();
  if (moveFocus) {
    document.getElementById(`monitor-tab-${valid}`)?.focus();
  }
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
    if (PINNED_MAINNET_CANARY.vaultId) {
      appState.inspectForm.vaultId = PINNED_MAINNET_CANARY.vaultId;
    }
    selectMonitorMode("inspect");
    if (PINNED_MAINNET_CANARY.vaultId) {
      loadInspectedVault();
    }
  });

  const networkSel = document.getElementById("inspect-network");
  const vaultInp = document.getElementById("inspect-vault-id");
  const muxInp = document.getElementById("inspect-mux-ids");
  const assetInp = document.getElementById("inspect-extra-asset");
  const symbolInp = document.getElementById("inspect-extra-symbol");

  networkSel?.addEventListener("change", () => {
    appState.inspectForm.network = networkSel.value === "testnet" ? "testnet" : "mainnet";
  });
  vaultInp?.addEventListener("input", () => {
    appState.inspectForm.vaultId = vaultInp.value;
  });
  muxInp?.addEventListener("input", () => {
    appState.inspectForm.muxIds = muxInp.value;
  });
  assetInp?.addEventListener("input", () => {
    appState.inspectForm.extraAsset = assetInp.value;
  });
  symbolInp?.addEventListener("input", () => {
    appState.inspectForm.extraSymbol = symbolInp.value;
  });

  document.getElementById("vault-inspect-form")?.addEventListener("submit", (evt) => {
    evt.preventDefault();
    loadInspectedVault();
  });

  document.getElementById("btn-copy-monitor-link")?.addEventListener("click", async (evt) => {
    const btn = evt.currentTarget;
    const original = btn.textContent;
    const urlStr = buildInspectBookmarkUrl().toString();
    try {
      await navigator.clipboard.writeText(urlStr);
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

function renderRailContent() {
  const container = document.getElementById("rail-content");
  if (!container) return;

  const s = appState.session;
  const st = s?.state;
  const disabled = !s || Boolean(appState.busyAction);
  const wAddr = s ? s.w1042 : PINNED_W_1042;
  const xlmAlloc = st ? st.allocXlm : 0n;
  const tusdAlloc = st ? st.allocTusd : 0n;
  const xlmSac = st ? st.sacXlm : 0n;
  const tusdSac = st ? st.sacTusd : 0n;
  const xlmDelta = st ? st.xlmDelta : 0n;
  const tusdDelta = st ? st.tusdDelta : 0n;
  const subXlm = st ? st.subXlm1042 : 0n;
  const subTusd = st ? st.subTusd1042 : 0n;

  const isSolvent = Boolean(st && xlmDelta >= 0n && tusdDelta >= 0n);

  const posturePill = !s
    ? `<span class="badge badge-neutral">Launch Vault Above to Activate</span>`
    : st.pqOnlyMode
      ? `<span class="badge badge-crimson">LOCKED (PqOnlyMode = true)</span>`
      : `<span class="badge badge-amber">HYBRID MODE (Ed25519 + ML-DSA-65)</span>`;

  const spoofHtml = appState.spoofResult
    ? `<div class="callout" role="status">
         <strong>✓ CAP-0067 Fake-SAC Filter Rejected Forged Event:</strong>
         <code>${escapeHtml(shortStr(appState.spoofResult.fakeSacId, 10, 8))}</code> ->
         <code>accepted: ${String(appState.spoofResult.accepted)}</code>
         (<code>${escapeHtml(appState.spoofResult.reason)}</code>)
       </div>`
    : "";

  const diffStep2Html = renderSplitDiffBoxHtml(
    appState.diffResult ?? {
      title: "Split Error Comparison: Classical / Direct-SAC Rejection in Pass-2 Enforce",
      rawHostError:
        "HostError: Error(Auth, InvalidAction) [after Q-Day Lockdown or direct external SAC.transfer]",
      contractErrorCode: 8,
      contractErrorName: "PqOnlyModeActive",
      diagnosticEventsCount: 1,
      isLive: false,
    },
  );

  const step3DiffHtml = appState.step3DiffResult
    ? renderSplitDiffBoxHtml(appState.step3DiffResult)
    : "";

  container.innerHTML = `
    <div class="rail-grid">
      <article class="step-card" aria-labelledby="step1-title">
        <div class="step-card-header">
          <div>
            <span class="step-num">STEP 1 • INBOUND CAP-0084 + CAP-0067</span>
            <h3 id="step1-title">Receive XLM &amp; TUSD Into Zero-Rent <code>W...</code> Sub-Account #1042</h3>
          </div>
          <span class="badge badge-steel">Zero On-Chain Sub-Account Rent to Receive</span>
        </div>

        ${renderWRibbonHtml(wAddr, {
          label: s
            ? "Live Ephemeral Vault W... Address (mux_id = 1042)"
            : "Pinned Testnet Vault W... Address (mux_id = 1042)",
          copyId: "btn-copy-rail-w",
        })}

        <div class="solvency-box">
          <div class="w-ribbon-top">
            <strong>Live On-Chain Solvency Invariant (<code>sac.balance(self) - total_allocated</code>)</strong>
            <span class="badge ${
              !s ? "badge-neutral" : isSolvent ? "badge-emerald" : "badge-crimson"
            }">${
              !s
                ? "Awaiting session"
                : xlmDelta === 0n && tusdDelta === 0n
                  ? "✓ 1:1 EXACT SOLVENCY"
                  : isSolvent
                    ? "● SURPLUS"
                    : "✕ DEFICIT"
            }</span>
          </div>
          <div class="kpi-grid">
            <div class="kpi-card">
              <span class="kpi-label">Sub #1042 XLM</span>
              <span class="kpi-value">${escapeHtml(formatStroops(subXlm))} XLM</span>
              <span class="mono-meta">SAC: ${escapeHtml(formatStroops(xlmSac))} / Alloc: ${escapeHtml(
                formatStroops(xlmAlloc),
              )}</span>
            </div>
            <div class="kpi-card">
              <span class="kpi-label">Sub #1042 TUSD</span>
              <span class="kpi-value">${escapeHtml(formatStroops(subTusd))} TUSD</span>
              <span class="mono-meta">SAC: ${escapeHtml(formatStroops(tusdSac))} / Alloc: ${escapeHtml(
                formatStroops(tusdAlloc),
              )}</span>
            </div>
            <div class="kpi-card">
              <span class="kpi-label">Invariant Delta</span>
              <span class="kpi-value">XLM ${escapeHtml(formatStroops(xlmDelta))} / TUSD ${escapeHtml(
                formatStroops(tusdDelta),
              )}</span>
              <span class="mono-meta">Never double-counts across CAP-0067 sources</span>
            </div>
          </div>
          <div class="meter-track" aria-hidden="true">
            <div class="${isSolvent ? "meter-fill-emerald" : "meter-fill-crimson"}"></div>
          </div>
        </div>

        <div class="btn-cluster">
          <button id="btn-step1-deposit" type="button" class="btn btn-primary" ${
            disabled ? "disabled" : ""
          }>
            1A. Passive Deposit 50 XLM + 25 TUSD &amp; Reconcile
          </button>
          <button id="btn-step1-spoof" type="button" class="btn btn-secondary" ${
            disabled ? "disabled" : ""
          }>
            1B. Test Fake-SAC Spoof Filter
          </button>
          <button id="btn-step1-ed-baseline" type="button" class="btn btn-secondary" ${
            disabled || st?.pqOnlyMode || subXlm < 20_000_000n ? "disabled" : ""
          }>
            1C. Baseline Classical Ed25519 Operator (2 XLM)
          </button>
        </div>
        ${spoofHtml}
      </article>

      <article class="step-card" aria-labelledby="step2-title">
        <div class="step-card-header">
          <div>
            <span class="step-num">STEP 2 • 1-TX MONOTONIC LOCKDOWN &amp; PASS-2 ENFORCE DIFF</span>
            <h3 id="step2-title">Flip Vault to Post-Quantum Only &amp; Fire Classical Attacks</h3>
          </div>
          ${posturePill}
        </div>
        <p class="muted-text">
          <code>activate_pq_only_mode()</code> atomically blocks classical Ed25519 co-signers and
          operators in 1 transaction while <code>__check_auth</code> rejects any external
          <code>SAC.transfer(vault, ...)</code> bypass attempt.
        </p>

        <div class="btn-cluster">
          <button id="btn-step2-lockdown" type="button" class="btn btn-danger" ${
            disabled || st?.pqOnlyMode ? "disabled" : ""
          }>
            Trigger 1-Tx Q-Day Lockdown (activate_pq_only_mode)
          </button>
          <button id="btn-step2-attack-ed" type="button" class="btn btn-secondary" ${
            disabled || !st?.pqOnlyMode || subXlm < 10_000_000n ? "disabled" : ""
          }>
            Attack 1: Fire Classical Ed25519 Operator
          </button>
          <button id="btn-step2-attack-sac" type="button" class="btn btn-secondary" ${
            disabled || xlmSac < 10_000_000n ? "disabled" : ""
          }>
            Attack 2: Direct SAC.transfer(vault, ...) Bypass
          </button>
        </div>

        ${diffStep2Html}
      </article>

      <article class="step-card" aria-labelledby="step3-title">
        <div class="step-card-header">
          <div>
            <span class="step-num">STEP 3 • FIPS 204 ML-DSA-65 SOVEREIGN &amp; ML-DSA-44 BOUNDED OPS</span>
            <h3 id="step3-title">Sign &amp; Meter Live Post-Quantum Payouts in Browser RAM</h3>
          </div>
          <span class="badge badge-emerald">NIST FIPS 204 • CAP-0087 Host Native</span>
        </div>
        <p class="muted-text">
          Requires <code>PqOnlyMode = true</code> for pure <code>SovereignMlDsa(ML-DSA-65)</code>;
          bounded <code>OperatorMlDsa44</code> works pre- and post-lockdown under per-asset
          CAP-0088-safe caps (XLM 6/12 XLM, TUSD 10/20 TUSD).
        </p>

        <div class="btn-cluster">
          <button id="btn-step3-pq65" type="button" class="btn btn-primary" ${
            disabled || !st?.pqOnlyMode || subXlm < 100_000_000n ? "disabled" : ""
          }>
            3A. Sovereign ML-DSA-65 Payout (10 XLM via submitOperations)
          </button>
          <button id="btn-step3-op44-xlm" type="button" class="btn btn-secondary" ${
            disabled || subXlm < 50_000_000n ? "disabled" : ""
          }>
            3B. Operator ML-DSA-44 Payout (5 XLM ≤ 6 Cap)
          </button>
          <button id="btn-step3-op44-tusd" type="button" class="btn btn-secondary" ${
            disabled || subTusd < 80_000_000n ? "disabled" : ""
          }>
            3C. Operator ML-DSA-44 Payout (8 TUSD ≤ 10 Cap)
          </button>
          <button id="btn-step3-op44-overcap" type="button" class="btn btn-secondary" ${
            disabled || subXlm < 60_000_001n ? "disabled" : ""
          }>
            3D. Attack: Operator Over Per-Tx Cap (6.0000001 XLM)
          </button>
        </div>

        ${step3DiffHtml}
      </article>
    </div>
  `;

  wireCopyButtons(container);
  document.getElementById("btn-step1-deposit")?.addEventListener("click", handleStep1Deposit);
  document.getElementById("btn-step1-spoof")?.addEventListener("click", handleStep1Spoof);
  document.getElementById("btn-step1-ed-baseline")?.addEventListener("click", handleStep1EdBaseline);
  document.getElementById("btn-step2-lockdown")?.addEventListener("click", handleStep2Lockdown);
  document.getElementById("btn-step2-attack-ed")?.addEventListener("click", handleAttackEd25519);
  document.getElementById("btn-step2-attack-sac")?.addEventListener("click", handleAttackDirectSac);
  document.getElementById("btn-step3-pq65")?.addEventListener("click", handleStep3SovereignPq65);
  document
    .getElementById("btn-step3-op44-xlm")
    ?.addEventListener("click", () => handleStep3OperatorPq44("XLM", 50_000_000n));
  document
    .getElementById("btn-step3-op44-tusd")
    ?.addEventListener("click", () => handleStep3OperatorPq44("TUSD", 80_000_000n));
  document
    .getElementById("btn-step3-op44-overcap")
    ?.addEventListener("click", handleStep3OverCapAttack);
}

function renderInspectorContent() {
  const container = document.getElementById("inspector-content");
  if (!container) return;

  const s = appState.session;
  const st = s?.state;
  const disabled = !s || Boolean(appState.busyAction);
  const epoch = st?.signerEpoch ?? 0;

  let encodedPreview = "";
  let encodeErr = "";
  try {
    encodedPreview = encodeMuxedContractAddress(
      appState.inspectorContractInput.trim(),
      appState.inspectorMuxIdInput.trim() || "0",
    );
  } catch (err) {
    encodeErr = err instanceof Error ? err.message : String(err);
  }

  container.innerHTML = `
    <div class="rail-grid">
      <article class="step-card" aria-labelledby="cold-title">
        <div class="step-card-header">
          <div>
            <span class="step-num">A • 81× RENT-COMPRESSED COLD RECOVERY (ML-DSA-87)</span>
            <h3 id="cold-title">Hash-Committed Emergency Epoch Wipe (<code>32 B</code> vs <code>2,592 B</code>)</h3>
          </div>
          <span class="badge badge-emerald">Current Epoch: ${epoch}</span>
        </div>

        <div class="compression-bars">
          <div class="comp-row">
            <div class="w-ribbon-top">
              <span class="mono-meta">Uncompressed <code>ML-DSA-87</code> Public Key</span>
              <span class="num">2,592 bytes</span>
            </div>
            <div class="comp-bar-wrap" aria-hidden="true"><div class="comp-bar-raw"></div></div>
          </div>
          <div class="comp-row">
            <div class="w-ribbon-top">
              <span class="mono-meta">On-Chain Stored <code>ColdRecoveryPkHash = sha256(pk)</code> (1.23% size • 81× compression)</span>
              <span class="num">32 bytes</span>
            </div>
            <div class="comp-bar-wrap" aria-hidden="true"><div class="comp-bar-hash"></div></div>
          </div>
        </div>

        <p class="muted-text">
          <code>execute_cold_recovery</code> verifies the raw <code>2,592 B</code> ML-DSA-87 witness
          against the <code>32 B</code> digest, increments <code>SignerEpoch</code> (O(1) wipe of all
          hot sovereigns, operators, reconcilers, and pending upgrades), and installs a fresh epoch
          keypair.
        </p>

        <div class="btn-cluster">
          <button id="btn-cold-recovery" type="button" class="btn btn-primary" ${
            disabled || epoch >= 1 ? "disabled" : ""
          }>
            Execute 81x ML-DSA-87 Cold Recovery (Epoch 0 -&gt; 1)
          </button>
          <button id="btn-old-epoch-attack" type="button" class="btn btn-secondary" ${
            disabled || epoch < 1 || (st?.subXlm1042 ?? 0n) < 10_000_000n ? "disabled" : ""
          }>
            Verify Old Epoch-0 Key Rejected (#6 InvalidSigner)
          </button>
        </div>

        ${
          appState.oldEpochBlockedResult
            ? renderSplitDiffBoxHtml(appState.oldEpochBlockedResult)
            : ""
        }
      </article>

      <article class="step-card" aria-labelledby="timelock-title">
        <div class="step-card-header">
          <div>
            <span class="step-num">B • 7-DAY TIMELOCKED UPGRADES</span>
            <h3 id="timelock-title">Propose Contract Upgrade &amp; Verify Immediate Execution Fails (<code>#37</code>)</h3>
          </div>
          <span class="badge badge-amber">604,800s Delay</span>
        </div>
        <div class="btn-cluster">
          <button id="btn-timelock-upgrade" type="button" class="btn btn-secondary" ${
            disabled ? "disabled" : ""
          }>
            Propose Upgrade &amp; Test Premature Execute (#37)
          </button>
        </div>
        ${
          appState.inspectorDiffResult
            ? renderSplitDiffBoxHtml(appState.inspectorDiffResult)
            : ""
        }
      </article>

      <article class="step-card" aria-labelledby="clawback-title">
        <div class="step-card-header">
          <div>
            <span class="step-num">C • REGULATED ASSET CLAWBACK RECONCILIATION</span>
            <h3 id="clawback-title">Live <code>TUSD_SAC.clawback</code> -&gt; Deficit -&gt; <code>reconcile_clawback</code></h3>
          </div>
          <span class="badge badge-steel">AUTH_REVOCABLE | AUTH_CLAWBACK_ENABLED</span>
        </div>
        <p class="muted-text">
          Requires at least <code>5 TUSD</code> in Sub-Account #1042 (run Step 1A first). Executes
          real issuer clawback on Testnet, verifies the exact deficit, and reconciles it down to 0
          in the ledger.
        </p>
        <div class="btn-cluster">
          <button id="btn-clawback-reconcile" type="button" class="btn btn-secondary" ${
            disabled || (st?.subTusd1042 ?? 0n) < 50_000_000n ? "disabled" : ""
          }>
            Trigger 5 TUSD Issuer Clawback &amp; Reconcile
          </button>
        </div>
        ${
          appState.clawbackBanner
            ? `<div class="callout" role="status">${escapeHtml(appState.clawbackBanner)}</div>`
            : ""
        }
      </article>

      <article class="step-card" aria-labelledby="w-inspector-title">
        <div class="step-card-header">
          <div>
            <span class="step-num">D • OFFLINE CAP-0084 STRKEY INSPECTOR</span>
            <h3 id="w-inspector-title">Paste Any <code>W...</code> Address or Encode (<code>C...</code>, <code>u64</code>)</h3>
          </div>
          <span class="badge badge-neutral">100% Client-Side</span>
        </div>

        <div class="field-row">
          <div class="field-group">
            <label for="input-w-decode" class="field-label">Decode Existing <code>W...</code> Address</label>
            <input
              id="input-w-decode"
              type="text"
              class="text-input"
              value="${escapeHtml(appState.inspectorWInput)}"
              spellcheck="false"
            />
          </div>
        </div>
        <div id="w-inspector-decoded">
          ${renderWRibbonHtml(appState.inspectorWInput.trim(), {
            label: "Decoded W... StrKey Anatomy",
          })}
        </div>

        <div class="field-row">
          <div class="field-group">
            <label for="input-c-encode" class="field-label">Contract ID (<code>C...</code>)</label>
            <input
              id="input-c-encode"
              type="text"
              class="text-input"
              value="${escapeHtml(appState.inspectorContractInput)}"
              spellcheck="false"
            />
          </div>
          <div class="field-group">
            <label for="input-mux-encode" class="field-label">Sub-Account <code>u64 mux_id</code></label>
            <input
              id="input-mux-encode"
              type="text"
              class="text-input"
              value="${escapeHtml(appState.inspectorMuxIdInput)}"
              inputmode="numeric"
            />
          </div>
        </div>
        <div class="solvency-box" id="w-inspector-encoded">
          ${
            encodedPreview
              ? `<div class="w-ribbon-top">
                   <span class="kpi-label">Encoded <code>W...</code> Address:</span>
                   <button type="button" class="btn btn-secondary btn-compact" data-copy-value="${escapeHtml(
                     encodedPreview,
                   )}">Copy Encoded W...</button>
                 </div>
                 <div class="num">${escapeHtml(encodedPreview)}</div>`
              : `<div class="callout" role="alert">${escapeHtml(encodeErr)}</div>`
          }
        </div>
      </article>
    </div>
  `;

  wireCopyButtons(container);
  document.getElementById("btn-cold-recovery")?.addEventListener("click", handleColdRecovery);
  document.getElementById("btn-old-epoch-attack")?.addEventListener("click", handleOldEpochAttack);
  document.getElementById("btn-timelock-upgrade")?.addEventListener("click", handleTimelockTest);
  document
    .getElementById("btn-clawback-reconcile")
    ?.addEventListener("click", handleClawbackReconcile);

  const wInput = document.getElementById("input-w-decode");
  wInput?.addEventListener("input", (evt) => {
    appState.inspectorWInput = evt.target.value;
    const out = document.getElementById("w-inspector-decoded");
    if (out) {
      out.innerHTML = renderWRibbonHtml(appState.inspectorWInput.trim(), {
        label: "Decoded W... StrKey Anatomy",
      });
    }
  });

  const cInput = document.getElementById("input-c-encode");
  const mInput = document.getElementById("input-mux-encode");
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
        <div class="w-ribbon-top">
          <span class="kpi-label">Encoded <code>W...</code> Address:</span>
          <button type="button" class="btn btn-secondary btn-compact" data-copy-value="${escapeHtml(
            encoded,
          )}">Copy Encoded W...</button>
        </div>
        <div class="num">${escapeHtml(encoded)}</div>
      `;
      wireCopyButtons(out);
    } catch (err) {
      out.innerHTML = `<div class="callout" role="alert">${escapeHtml(
        err instanceof Error ? err.message : String(err),
      )}</div>`;
    }
  };
  cInput?.addEventListener("input", updateEncodedPreview);
  mInput?.addEventListener("input", updateEncodedPreview);
}

function renderReceiptLog() {
  const el = document.getElementById("tx-receipt-log");
  if (!el) return;
  if (appState.receipts.length === 0) {
    el.innerHTML = `<p class="muted-text">No ephemeral transactions yet. Click <strong>Deploy Ephemeral Testnet Vault</strong> above or inspect the pinned proof transactions in the telemetry table.</p>`;
    return;
  }

  el.innerHTML = appState.receipts
    .map((r) => {
      const badgeClass =
        r.tone === "crimson"
          ? "badge-crimson"
          : r.tone === "amber"
            ? "badge-amber"
            : "badge-emerald";
      const sigDetails = r.sigCapture
        ? `<details class="sig-details">
             <summary>Inspect FIPS 204 Cryptographic Witness (${escapeHtml(
               r.sigCapture.schemeLabel,
             )} • ${formatInt(r.sigCapture.sigBytes)} B sig • signed in ${
               r.sigCapture.signMs
             } ms)</summary>
             <div class="kpi-grid">
               <div class="kpi-card">
                 <span class="kpi-label">Context Domain</span>
                 <span class="num"><code>${escapeHtml(r.sigCapture.contextLabel)}</code></span>
               </div>
               <div class="kpi-card">
                 <span class="kpi-label">Public Key / Signature Bytes</span>
                 <span class="num">${formatInt(r.sigCapture.pkBytes)} B pk / ${formatInt(
                   r.sigCapture.sigBytes,
                 )} B sig</span>
               </div>
               <div class="kpi-card">
                 <span class="kpi-label">Auth Payload (32 B SHA-256)</span>
                 <span class="num">${escapeHtml(r.sigCapture.payloadHex)}</span>
               </div>
             </div>
             <pre class="diff-pre">${escapeHtml(r.sigCapture.sigHex)}</pre>
           </details>`
        : "";

      return `
        <article class="receipt-item">
          <div class="receipt-head">
            <div>
              <span class="badge ${badgeClass}">${escapeHtml(r.statusLabel)}</span>
              <strong>${escapeHtml(r.title)}</strong>
            </div>
            <span class="mono-meta">${escapeHtml(r.timestamp)}</span>
          </div>
          <p class="muted-text">${escapeHtml(r.summary)}</p>
          <div class="w-ribbon-top">
            ${
              r.txHash
                ? `<a href="${explorerTxUrl(
                    r.txHash,
                    r.network || "testnet",
                  )}" target="_blank" rel="noopener noreferrer" class="num">Tx: ${escapeHtml(
                    r.txHash,
                  )}</a>`
                : `<span class="num">Simulated Reject (0 gas spent)</span>`
            }
            ${
              r.closeTimeMs
                ? `<span class="mono-meta">Ledger #${formatInt(r.ledger)} • CAP-0088 ms: ${escapeHtml(
                    r.closeTimeMs,
                  )}</span>`
                : ""
            }
          </div>
          ${sigDetails}
        </article>
      `;
    })
    .join("");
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

function renderAll() {
  renderHeroLaunchCard();
  renderRailContent();
  renderInspectorContent();
  renderWalletTab();
  renderReceiptLog();
  renderPipelineIndicator();
}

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
          muxIds: [1042n, 2001n],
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
      walletState.snapshotError = err instanceof Error ? err.message : String(err);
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
  if (walletState.walletMismatchMsg) {
    throw new Error(walletState.walletMismatchMsg);
  }
  if (checkAddress && typeof adapter.getCurrentAddress === "function") {
    const liveAddr = await adapter.getCurrentAddress();
    if (liveAddr && liveAddr !== walletState.walletAddress) {
      zeroizeWalletSuite("Wallet account switched in extension — RAM PQ keys zeroized.");
      _walletSeqMap = new Map();
      walletState.walletAddress = liveAddr;
      walletState.wdTo = liveAddr;
      walletState.snapshot = null;
      walletState.snapshotError = null;
      walletState.pendingDeposits = [];
      walletState.depositsScanned = false;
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
    walletState.error = err instanceof Error ? err.message : String(err);
    markStageBlocked(err);
    addReceipt({
      title: `Wallet action failed (${actionName})`,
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
      throw new Error(`${adapter.name} returned an invalid Stellar G... address.`);
    }
    walletState.adapterId = adapter.id;
    walletState.adapterName = adapter.name;
    walletState.walletAddress = conn.address;
    walletState.walletRpcUrl = conn.sorobanRpcUrl || null;
    walletState.wdTo = conn.address;
    walletState.pendingDeposits = [];
    walletState.depositsScanned = false;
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
        !vaultExists &&
        (mode === "register" || (mode === "auto" && !walletState.savedPrfCredId));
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
      zeroizeWalletSuite(null);
      walletState.suite = suite;
      walletState.predictedVaultId = suite.vaultId || walletState.predictedVaultId;
      if (walletState.snapshot?.wasmHashHex) {
        const rpcServer = getWalletRpcServer(walletState.network, walletState.walletRpcUrl);
        walletState.keyCheck = await verifyDerivedSuiteOnChain(rpcServer, {
          vaultId: walletState.predictedVaultId,
          network: walletState.network,
          pq65Hash: suite.pq65Hash,
          edSovPk32: suite.edSovPk32,
          opPq44Id: suite.opPq44Id,
        });
      }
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
      zeroizeWalletSuite(null);
      walletState.suite = suite;
      walletState.predictedVaultId = suite.vaultId || walletState.predictedVaultId;
      if (walletState.snapshot?.wasmHashHex) {
        const rpcServer = getWalletRpcServer(walletState.network, walletState.walletRpcUrl);
        walletState.keyCheck = await verifyDerivedSuiteOnChain(rpcServer, {
          vaultId: walletState.predictedVaultId,
          network: walletState.network,
          pq65Hash: suite.pq65Hash,
          edSovPk32: suite.edSovPk32,
          opPq44Id: suite.opPq44Id,
        });
      }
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

  document.getElementById("btn-connect-varial")?.addEventListener("click", () => handleWalletConnect("varial"));
  document.getElementById("btn-connect-lobstr")?.addEventListener("click", () => handleWalletConnect("lobstr"));
  document.getElementById("btn-wallet-disconnect")?.addEventListener("click", disconnectWallet);
  document.getElementById("btn-wallet-lock-ram")?.addEventListener("click", () => {
    zeroizeWalletSuite("RAM PQ keys zeroized. Wallet remains connected in read-only mode.");
    renderWalletTab();
  });
  document.getElementById("btn-wallet-refresh")?.addEventListener("click", async () => {
    const adapter = getWalletAdapter(walletState.adapterId);
    if (adapter) {
      try {
        await assertActiveWalletConsistency(adapter);
      } catch (err) {
        walletState.error = err instanceof Error ? err.message : String(err);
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
    zeroizeWalletSuite("Network changed — RAM PQ keys zeroized.");
    walletState.pendingDeposits = [];
    walletState.depositsScanned = false;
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
    zeroizeWalletSuite("Vault slot changed — RAM PQ keys zeroized.");
    walletState.pendingDeposits = [];
    walletState.depositsScanned = false;
    walletState.snapshot = null;
    walletState.snapshotError = null;
    walletState.coldHashDraft = "";
    if (walletState.walletAddress) {
      await refreshWalletVaultSnapshot();
    } else {
      renderWalletTab();
    }
  });

  document.getElementById("wallet-cold-hash")?.addEventListener("input", (evt) => {
    walletState.coldHashDraft = evt.target.value;
  });
  document.getElementById("btn-wallet-unlock-prf")?.addEventListener("click", () => {
    handleWalletUnlockPrf("auto");
  });
  document.getElementById("btn-wallet-register-prf")?.addEventListener("click", () => {
    handleWalletUnlockPrf("register");
  });
  document.getElementById("btn-wallet-use-existing-prf")?.addEventListener("click", () => {
    handleWalletUnlockPrf("existing");
  });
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
      if (xlmPerTx > xlmDaily) {
        throw new Error("XLM per-tx cap cannot exceed XLM 24h cap.");
      }
      const usdcPerTx = parseAmountToStroops(walletState.opUsdcPerTx);
      const usdcDaily = parseAmountToStroops(walletState.opUsdcDaily);
      if (usdcPerTx > usdcDaily) {
        throw new Error("USDC per-tx cap cannot exceed USDC 24h cap.");
      }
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
      walletState.error = null;
    } catch (err) {
      walletState.error = err instanceof Error ? err.message : String(err);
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
      addReceipt({
        title: `Deposited ${formatStroops(amountStroops)} ${walletState.depositAsset} to W... #${muxId}`,
        statusLabel: "✓ DEPOSITED",
        tone: "emerald",
        network: walletState.network,
        txHash: res.txHash,
        ledger: res.ledger,
        summary: `SAC transfer to ${shortStr(res.wAddress, 10, 8)} • Click Scan Deposits to reconcile.`,
      });
      await refreshWalletVaultSnapshot();
    });
  });

  document.getElementById("btn-wallet-scan-deposits")?.addEventListener("click", () => {
    runWalletBusy("wallet-scan", async () => {
      const rpcServer = getWalletRpcServer(walletState.network, walletState.walletRpcUrl);
      walletState.pendingDeposits = await walletScanUnattributedDeposits(rpcServer, {
        vaultId: walletState.predictedVaultId,
        network: walletState.network,
      });
      walletState.depositsScanned = true;
      if (walletState.pendingDeposits?.truncated) {
        walletState.notice =
          "Deposit scan hit the RPC page cap before latest ledger — refresh or use CLI with --start-ledger if a recent deposit is missing.";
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
        addReceipt({
          title: `Reconciled ${formatStroops(dep.amount)} ${dep.symbol} -> #${dep.muxId}`,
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
      addReceipt({
        title: `Internal transfer_sub (${formatStroops(amountStroops)} ${walletState.xferAsset}: #${walletState.xferFromMux} -> #${walletState.xferToMux})`,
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
      addReceipt({
        title: `Withdrew ${formatStroops(amountStroops)} ${walletState.wdAsset} from #${walletState.wdMux}`,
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
        title: `1-Tx Q-Day Lockdown (${walletState.network})`,
        statusLabel: "✕ PQ-ONLY LOCKED",
        tone: "crimson",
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

async function runWithBusy(actionName, fn) {
  if (appState.busyAction) return;
  appState.busyAction = actionName;
  appState.stageTrace = [];
  renderAll();
  try {
    await fn();
  } catch (err) {
    markStageBlocked(err);
    addReceipt({
      title: `Action failed (${actionName})`,
      statusLabel: "✕ ERROR",
      tone: "crimson",
      summary: err instanceof Error ? err.message : String(err),
    });
  } finally {
    appState.busyAction = null;
    renderAll();
  }
}

async function loadPinnedSnapshot() {
  if (appState.pinnedRefreshInFlight) return;
  appState.pinnedRefreshInFlight = true;
  try {
    appState.pinnedSnapshot = await readVaultMetricsSnapshot(server);
    if (appState.monitorMode === "testnet") {
      renderPinnedSection();
    } else if (appState.pinnedSnapshot) {
      updateLiveLedgerClock(
        appState.pinnedSnapshot.latestLedgerSeq,
        appState.pinnedSnapshot.closeTimeMs,
      );
    }
  } catch (err) {
    addReceipt({
      title: "Read-only RPC refresh error",
      statusLabel: "✕ RPC ERROR",
      tone: "crimson",
      summary: err instanceof Error ? err.message : String(err),
    });
  } finally {
    appState.pinnedRefreshInFlight = false;
  }
}

async function loadMainnetStatus() {
  if (appState.mainnetRefreshInFlight) return;
  appState.mainnetRefreshInFlight = true;
  if (appState.monitorMode === "mainnet") {
    renderPinnedSection();
  }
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
            muxIds: [1042n, 2001n],
          })
        : Promise.resolve(null),
    ]);
    appState.mainnetHealth = health;
    appState.mainnetCanarySnapshot = canarySnap;
    if (health?.latestLedgerSeq) {
      updateLiveLedgerClock(health.latestLedgerSeq, health.closeTimeMs);
    }
  } catch (err) {
    addReceipt({
      title: "Read-only Mainnet RPC error",
      statusLabel: "✕ RPC ERROR",
      tone: "crimson",
      summary: err instanceof Error ? err.message : String(err),
    });
  } finally {
    appState.mainnetRefreshInFlight = false;
    if (appState.monitorMode === "mainnet") {
      renderPinnedSection();
    }
  }
}

async function loadInspectedVault() {
  if (appState.inspectLoading) return;
  const f = appState.inspectForm;
  const network = f.network === "testnet" ? "testnet" : "mainnet";
  const vaultId = f.vaultId.trim();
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
        throw new Error("Extra SAC contract ID must be a valid 56-character C... StrKey.");
      }
      if (!assets.some((a) => a.sacId === extraAsset)) {
        const rawSym = (f.extraSymbol.trim() || "CUSTOM").slice(0, 12);
        const upperSym = rawSym.toUpperCase();
        const safeSymbol =
          upperSym === "XLM" || upperSym === "USDC" || assets.some((a) => a.symbol.toUpperCase() === upperSym)
            ? "CUSTOM"
            : rawSym;
        assets.push({
          symbol: safeSymbol,
          sacId: extraAsset,
        });
      }
    }
    const targetServer = network === "mainnet" ? mainnetServer : server;
    const snap = await inspectAnyVaultSnapshot(targetServer, {
      network,
      vaultId,
      assets,
      muxIds,
    });
    appState.inspectSnapshot = snap;
    appState.inspectError = null;
    updateLiveLedgerClock(snap.latestLedgerSeq, snap.closeTimeMs);
    try {
      window.history.replaceState(null, "", buildInspectBookmarkUrl().toString());
    } catch {
      // Ignore history API restrictions in embedded frames.
    }
  } catch (err) {
    appState.inspectError = err instanceof Error ? err.message : String(err);
  } finally {
    appState.inspectLoading = false;
    if (appState.monitorMode === "inspect") {
      renderPinnedSection();
    }
  }
}

function hydrateMonitorFromUrl() {
  try {
    const params = new URLSearchParams(window.location.search);
    const mode = (params.get("mode") || "").toLowerCase();
    const network = (params.get("network") || "").toLowerCase();
    const vault = (params.get("vault") || "").trim().slice(0, 64);
    const mux = (params.get("mux") || "").trim().slice(0, 256);
    const asset = (params.get("asset") || "").trim().slice(0, 64);
    const symbol = (params.get("symbol") || "").trim().slice(0, 12);

    if (network === "mainnet" || network === "testnet") {
      appState.inspectForm.network = network;
    }
    if (mux) {
      appState.inspectForm.muxIds = mux;
    }
    if (asset) {
      appState.inspectForm.extraAsset = asset;
    }
    if (symbol) {
      appState.inspectForm.extraSymbol = symbol;
    }

    if (vault && StrKey.isValidContract(vault)) {
      appState.inspectForm.vaultId = vault;
      appState.monitorMode = "inspect";
      return { autoInspect: true, autoMainnet: false };
    }
    if (mode === "mainnet") {
      appState.monitorMode = "mainnet";
      return { autoInspect: false, autoMainnet: true };
    }
    if (mode === "inspect") {
      appState.monitorMode = "inspect";
    }
  } catch {
    // Ignore malformed query strings.
  }
  return { autoInspect: false, autoMainnet: false };
}

async function handleLaunchSession() {
  await runWithBusy("launch", async () => {
    const prevSession = appState.session;
    const session = await launchEphemeralTreasury({
      server,
      onProgress: (msg) => {
        appState.launchMessage = msg;
        appState.stageTrace = [{ label: msg }];
        renderHeroLaunchCard();
        renderPipelineIndicator();
      },
    });
    appState.session = session;
    appState.step1Status = null;
    appState.spoofResult = null;
    appState.diffResult = null;
    appState.step3DiffResult = null;
    appState.inspectorDiffResult = null;
    appState.clawbackBanner = null;
    appState.oldEpochBlockedResult = null;
    zeroizeSessionKeys(prevSession);
    appState.stageTrace = [{ label: "Vault Deployed (Epoch 0)" }];
    appState.inspectorWInput = session.w1042;
    appState.inspectorContractInput = session.vaultContractId;
    appState.inspectorMuxIdInput = "1042";

    addReceipt({
      title: "Deployed Isolated Ephemeral Mux204 Treasury",
      statusLabel: "✓ DEPLOYED",
      tone: "emerald",
      txHash: session.deployTxHash,
      summary: `Vault ${shortStr(
        session.vaultContractId,
        8,
        8,
      )} initialized with Hybrid AND authorization + 81x Cold Recovery hash + OperatorEd25519 & OperatorMlDsa44.`,
    });
  });

  if (appState.session && !appState.busyAction) {
    const target = document.getElementById("terminal-tablist");
    if (target) {
      const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      target.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "start" });
    }
  }
}

async function handleStep1Deposit() {
  if (!appState.session) return;
  await runWithBusy("step1-deposit", async () => {
    const res = await runStep1DepositAndReconcile(appState.session, 1042n, setStageIndicator);
    appState.step1Status = res;
    addReceipt({
      title: "CAP-0084 Passive Deposit (50 XLM + 25 TUSD) + attribute_unallocated",
      statusLabel: "✓ RECONCILED",
      tone: "emerald",
      txHash: res.attrTusd.txHash,
      ledger: res.attrTusd.ledger,
      closeTimeMs: res.attrTusd.closeTimeMs,
      summary: `Captured XLM CAP-0067 transfer (${shortStr(
        res.xlmTx.txHash,
        6,
        6,
      )}) & TUSD mint (${shortStr(res.tusdTx.txHash, 6, 6)}); attributed both assets to sub #1042 with 0 invariant delta.`,
      sigCapture: res.attrTusd.sigCapture,
    });
  });
}

async function handleStep1Spoof() {
  if (!appState.session) return;
  await runWithBusy("step1-spoof", async () => {
    appState.spoofResult = await runFakeSacSpoofCheck(appState.session);
    markStageBlocked(null, `CAP-0067 Filter Blocked (${appState.spoofResult.reason})`);
    addReceipt({
      title: "CAP-0067 Fake-SAC Spoof Verification",
      statusLabel: "✕ FILTERED (FAIL-CLOSED)",
      tone: "amber",
      summary: `Untrusted SAC ${shortStr(appState.spoofResult.fakeSacId, 8, 8)} rejected with ${
        appState.spoofResult.reason
      }.`,
    });
  });
}

async function handleStep1EdBaseline() {
  if (!appState.session) return;
  await runWithBusy("step1-ed-baseline", async () => {
    const res = await runClassicalEd25519OperatorPayout(
      appState.session,
      1042n,
      20_000_000n,
      setStageIndicator,
    );
    addReceipt({
      title: "Pre-Lockdown Classical OperatorEd25519 Baseline (2 XLM)",
      statusLabel: "✓ CONFIRMED BASELINE",
      tone: "emerald",
      txHash: res.txHash,
      ledger: res.ledger,
      closeTimeMs: res.closeTimeMs,
      summary: `CPU: ${formatInt(res.cpuInstructions)} (${formatPct(
        res.cpuInstructions,
        MAX_TX_CPU,
      )}) • Bytes: ${formatInt(res.txBytes)} (${formatPct(
        res.txBytes,
        MAX_TX_BYTES,
      )}) • Fee: ${formatInt(res.feeChargedStroops)} stroops.`,
      sigCapture: res.sigCapture,
    });
  });
}

async function handleStep2Lockdown() {
  if (!appState.session) return;
  await runWithBusy("step2-lockdown", async () => {
    const res = await runTriggerQDayLockdown(appState.session, setStageIndicator);
    addReceipt({
      title: "1-Tx Q-Day Lockdown Engaged (activate_pq_only_mode)",
      statusLabel: "✕ PQ-ONLY LOCKED",
      tone: "amber",
      txHash: res.txHash,
      ledger: res.ledger,
      closeTimeMs: res.closeTimeMs,
      summary: `CPU: ${formatInt(res.cpuInstructions)} (${formatPct(
        res.cpuInstructions,
        MAX_TX_CPU,
      )}) • Fee: ${formatInt(
        res.feeChargedStroops,
      )} stroops. Classical Ed25519 signers are now permanently rejected.`,
      sigCapture: res.sigCapture,
    });
  });
}

async function handleAttackEd25519() {
  if (!appState.session) return;
  await runWithBusy("attack-ed25519", async () => {
    try {
      await runClassicalEd25519OperatorPayout(
        appState.session,
        1042n,
        10_000_000n,
        setStageIndicator,
      );
      throw new Error("Expected PqOnlyModeActive rejection but call succeeded");
    } catch (err) {
      appState.diffResult = extractDiffData("Attack 1: Post-Lockdown OperatorEd25519 Rejected", err);
      markStageBlocked(err);
      addReceipt({
        title: "Attack 1: Classical OperatorEd25519 Post-Lockdown",
        statusLabel: `✕ BLOCKED (#${err?.contractErrorCode ?? "?"})`,
        tone: "crimson",
        summary: `Pass-2 enforce blocked classical Ed25519 key -> Error(Contract, #${
          err?.contractErrorCode ?? "?"
        }) ${err?.contractErrorName ?? ""}.`,
      });
    }
  });
}

async function handleAttackDirectSac() {
  if (!appState.session) return;
  await runWithBusy("attack-sac", async () => {
    try {
      await runDirectSacBypassAttack(appState.session, setStageIndicator);
      throw new Error("Expected DirectExternalCallForbidden rejection");
    } catch (err) {
      appState.diffResult = extractDiffData(
        "Attack 2: Direct XLM_SAC.transfer(vault, ...) Bypass Rejected",
        err,
      );
      markStageBlocked(err);
      addReceipt({
        title: "Attack 2: Direct External SAC Transfer Bypass",
        statusLabel: `✕ BLOCKED (#${err?.contractErrorCode ?? "?"})`,
        tone: "crimson",
        summary: `Even with a valid Sovereign signature, direct external SAC.transfer bypassed sub-account ledger -> Error(Contract, #${
          err?.contractErrorCode ?? "?"
        }) ${err?.contractErrorName ?? ""}.`,
      });
    }
  });
}

async function handleStep3SovereignPq65() {
  if (!appState.session) return;
  await runWithBusy("step3-pq65", async () => {
    const res = await runSovereignMlDsa65Payout(
      appState.session,
      1042n,
      100_000_000n,
      setStageIndicator,
    );
    addReceipt({
      title: "Pure Sovereign ML-DSA-65 Payout (10 XLM via Draft SEP-43 submitOperations)",
      statusLabel: "✓ CONFIRMED PQ",
      tone: "emerald",
      txHash: res.txHash,
      ledger: res.ledger,
      closeTimeMs: res.closeTimeMs,
      summary: `Signed 3,309 B sig in ${res.sigCapture?.signMs ?? res.signMs} ms • Full-tx CPU: ${formatInt(
        res.cpuInstructions,
      )} (${formatPct(res.cpuInstructions, MAX_TX_CPU)}) • Bytes: ${formatInt(
        res.txBytes,
      )} (${formatPct(res.txBytes, MAX_TX_BYTES)}) • Fee: ${formatInt(
        res.feeChargedStroops,
      )} stroops.`,
      sigCapture: res.sigCapture,
    });
  });
}

async function handleStep3OperatorPq44(asset, amountStroops) {
  if (!appState.session) return;
  await runWithBusy(`step3-op44-${asset}`, async () => {
    const res = await runOperatorMlDsa44Payout(
      appState.session,
      { muxId: 1042n, asset, amountStroops },
      setStageIndicator,
    );
    addReceipt({
      title: `Post-Lockdown Operator ML-DSA-44 ${asset} Payout (${formatStroops(amountStroops)} ${asset})`,
      statusLabel: "✓ CONFIRMED PQ OP",
      tone: "emerald",
      txHash: res.txHash,
      ledger: res.ledger,
      closeTimeMs: res.closeTimeMs,
      summary: `Signed 2,420 B ML-DSA-44 sig in ${res.sigCapture?.signMs ?? res.signMs} ms • CPU: ${formatInt(
        res.cpuInstructions,
      )} (${formatPct(res.cpuInstructions, MAX_TX_CPU)}) • Bytes: ${formatInt(
        res.txBytes,
      )} • Fee: ${formatInt(res.feeChargedStroops)} stroops.`,
      sigCapture: res.sigCapture,
    });
  });
}

async function handleStep3OverCapAttack() {
  if (!appState.session) return;
  await runWithBusy("step3-overcap", async () => {
    try {
      await runOperatorMlDsa44Payout(
        appState.session,
        { muxId: 1042n, asset: "XLM", amountStroops: 60_000_001n },
        setStageIndicator,
      );
      throw new Error("Expected PerTxCapExceeded rejection");
    } catch (err) {
      appState.step3DiffResult = extractDiffData(
        "Operator ML-DSA-44 Over Per-Tx Cap (6.0000001 XLM > 6.0000000 Cap)",
        err,
      );
      markStageBlocked(err);
      addReceipt({
        title: "Attack: Bounded Operator ML-DSA-44 Over Per-Tx Cap",
        statusLabel: `✕ BLOCKED (#${err?.contractErrorCode ?? "?"})`,
        tone: "crimson",
        summary: `Authentic ML-DSA-44 signature rejected cleanly inside __check_auth -> Error(Contract, #${
          err?.contractErrorCode ?? "?"
        }) ${err?.contractErrorName ?? ""}.`,
      });
    }
  });
}

async function handleColdRecovery() {
  if (!appState.session) return;
  await runWithBusy("cold-recovery", async () => {
    const res = await runColdRecoveryMlDsa87(appState.session, setStageIndicator);
    addReceipt({
      title: "81x Hash-Committed ML-DSA-87 Cold Recovery (Epoch 0 -> 1)",
      statusLabel: "✓ RECOVERED (EPOCH 1)",
      tone: "emerald",
      txHash: res.txHash,
      ledger: res.ledger,
      closeTimeMs: res.closeTimeMs,
      summary: `Verified 2,592 B ML-DSA-87 pk against 32 B ColdRecoveryPkHash & 4,627 B sig • CPU: ${formatInt(
        res.cpuInstructions,
      )} (${formatPct(res.cpuInstructions, MAX_TX_CPU)}) • Bytes: ${formatInt(
        res.txBytes,
      )} • Epoch incremented 0 -> 1.`,
      sigCapture: res.sigCapture,
    });
  });
}

async function handleOldEpochAttack() {
  if (!appState.session) return;
  await runWithBusy("old-epoch-attack", async () => {
    try {
      await runOldEpochKeyAttack(appState.session, 1042n, setStageIndicator);
      throw new Error("Expected wiped epoch-0 key to fail with #6 InvalidSigner");
    } catch (err) {
      appState.oldEpochBlockedResult = extractDiffData(
        "Wiped Epoch-0 Sovereign Rejected After Cold Recovery",
        err,
      );
      markStageBlocked(err);
      addReceipt({
        title: "Post-Recovery Check: Old Epoch-0 Sovereign Rejected",
        statusLabel: `✕ BLOCKED (#${err?.contractErrorCode ?? "?"})`,
        tone: "crimson",
        summary: `Previous epoch key permanently invalid after O(1) SignerEpoch bump -> Error(Contract, #${
          err?.contractErrorCode ?? "?"
        }) ${err?.contractErrorName ?? ""}.`,
      });
    }
  });
}

async function handleTimelockTest() {
  if (!appState.session) return;
  await runWithBusy("timelock-test", async () => {
    const { proposeTx, blockedErr } = await runTimelockedUpgradeTest(
      appState.session,
      setStageIndicator,
    );
    if (blockedErr) {
      appState.inspectorDiffResult = extractDiffData(
        "7-Day Timelock Enforcement: Premature execute_upgrade() Rejected",
        blockedErr,
      );
      markStageBlocked(blockedErr);
    }
    addReceipt({
      title: "7-Day Timelocked propose_upgrade + Immediate execute_upgrade Check",
      statusLabel: `◆ PROPOSED / BLOCKED (#${blockedErr?.contractErrorCode ?? "?"})`,
      tone: "amber",
      txHash: proposeTx.txHash,
      ledger: proposeTx.ledger,
      closeTimeMs: proposeTx.closeTimeMs,
      summary: `Upgrade proposed cleanly (${shortStr(
        proposeTx.txHash,
        8,
        8,
      )}); immediate execute_upgrade blocked with Error(Contract, #${
        blockedErr?.contractErrorCode ?? "?"
      }) ${blockedErr?.contractErrorName ?? ""}.`,
      sigCapture: proposeTx.sigCapture,
    });
  });
}

async function handleClawbackReconcile() {
  if (!appState.session) return;
  await runWithBusy("clawback-reconcile", async () => {
    const res = await runClawbackAndReconcile(
      appState.session,
      1042n,
      50_000_000n,
      setStageIndicator,
    );
    appState.clawbackBanner = `✓ Issuer TUSD_SAC.clawback burned 5.0000000 TUSD (${shortStr(
      res.clawbackTx.txHash,
      6,
      6,
    )}) creating on-chain delta ${formatStroops(
      res.deficitState.tusdDelta,
    )} TUSD; reconcile_clawback restored delta to ${formatStroops(
      res.finalState.tusdDelta,
    )} TUSD.`;
    addReceipt({
      title: "Regulated TUSD Clawback (5 TUSD) & On-Chain reconcile_clawback",
      statusLabel: "✓ SOLVENCY RESTORED",
      tone: "emerald",
      txHash: res.reconcileTx.txHash,
      ledger: res.reconcileTx.ledger,
      closeTimeMs: res.reconcileTx.closeTimeMs,
      summary: appState.clawbackBanner,
      sigCapture: res.reconcileTx.sigCapture,
    });
  });
}

initThemeToggle();
initTabs();
window.addEventListener("focus", async () => {
  if (!walletState.walletAddress || walletState.busy) return;
  const adapter = getWalletAdapter(walletState.adapterId);
  if (!adapter) return;
  try {
    await assertActiveWalletConsistency(adapter, {
      checkAddress: Boolean(adapter.silentAddressCheck),
    });
    renderWalletTab();
  } catch (err) {
    if (!walletState.walletMismatchMsg) {
      walletState.error = err instanceof Error ? err.message : String(err);
    }
    renderWalletTab();
  }
});
window.addEventListener("pagehide", () => {
  zeroizeSessionKeys(appState.session);
  appState.session = null;
  zeroizeWalletSuite(null);
});
document.getElementById("btn-launch-session")?.addEventListener("click", handleLaunchSession);
const bootMonitor = hydrateMonitorFromUrl();
renderPinnedSection();
renderAll();
if (bootMonitor.autoInspect) {
  loadInspectedVault();
} else if (bootMonitor.autoMainnet) {
  loadMainnetStatus();
} else {
  loadPinnedSnapshot();
}
