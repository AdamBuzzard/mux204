import { encodeMuxedContractAddress } from "@mux204/sdk";
import {
  PINNED_WASM_BYTES,
  PINNED_WASM_SHA256,
  explorerContractUrl,
  explorerTxUrl,
} from "../lib/constants.js";
import { escapeHtml, formatInt, formatStroops, shortStr } from "../lib/format.js";
import { renderQrSvg } from "../lib/qr-svg.js";

function renderWalletBannerHtml(w) {
  const banners = [];
  if (w.isFramed) {
    banners.push(`
      <div class="callout callout-crimson" role="alert">
        <strong>Signing disabled inside an iframe:</strong>
        Open this web app directly in a top-level browser tab to sign transactions.
      </div>
    `);
  }
  if (w.network === "mainnet") {
    banners.push(`
      <div class="callout callout-crimson" role="alert">
        <strong>Mainnet mode (unaudited prototype):</strong>
        Use only small amounts you can afford to lose. ML-DSA keys are derived in browser memory
        from your wallet signature and Passkey PRF (or optional passphrase) and are never saved to
        disk or <code>localStorage</code>. Provided as-is with zero operator key recovery.
      </div>
    `);
  }
  if (w.walletMismatchMsg) {
    banners.push(`
      <div class="callout callout-crimson" role="alert">
        <strong>NETWORK MISMATCH:</strong> ${escapeHtml(w.walletMismatchMsg)}
      </div>
    `);
  }
  if (w.error) {
    banners.push(`
      <div class="monitor-error" role="alert">
        <strong>Wallet action failed:</strong> ${escapeHtml(w.error)}
      </div>
    `);
  }
  if (w.notice && !w.autoLockedReason) {
    banners.push(`
      <div class="callout" role="status">
        ${escapeHtml(w.notice)}
      </div>
    `);
  }
  return banners.join("");
}

function renderWalletStepperHtml(w, vaultExists) {
  const step1Done = Boolean(w.walletAddress);
  const step2Done = Boolean(w.suite);
  const step3Label = vaultExists ? "Vault Operations" : "Deploy Vault";

  const s1Cls = step1Done ? "w-step w-step-done" : "w-step w-step-active";
  const s2Cls = step2Done ? "w-step w-step-done" : step1Done ? "w-step w-step-active" : "w-step";
  const s3Cls = step2Done ? "w-step w-step-active" : "w-step";

  const s1Text = step1Done
    ? `01 ${w.adapterName} (${shortStr(w.walletAddress, 4, 4)}) ✓`
    : "01 Connect Wallet";
  const s2Text = step2Done
    ? "02 Passkey Unlocked ✓"
    : w.autoLockedReason && step1Done
      ? "02 Passkey (Auto-Locked)"
      : "02 Passkey RAM Unlock";
  const s3Text = `03 ${step3Label}`;

  return `
    <ol class="wallet-stepper" aria-label="Personal vault setup progress">
      <li class="${s1Cls}"${!step1Done ? ' aria-current="step"' : ""}>${escapeHtml(s1Text)}</li>
      <li class="w-step-arrow" aria-hidden="true">→</li>
      <li class="${s2Cls}"${step1Done && !step2Done ? ' aria-current="step"' : ""}>${escapeHtml(s2Text)}</li>
      <li class="w-step-arrow" aria-hidden="true">→</li>
      <li class="${s3Cls}"${step2Done ? ' aria-current="step"' : ""}>${escapeHtml(s3Text)}</li>
    </ol>
  `;
}

function renderNetworkSlotBarHtml(w, { disabled = false } = {}) {
  const slotOptions = Array.from({ length: 10 }, (_, i) => {
    const sel = Number(w.vaultSlot) === i ? "selected" : "";
    return `<option value="${i}" ${sel}>Slot #${i}</option>`;
  }).join("");

  return `
    <div class="wallet-config-bar">
      <div class="field-group">
        <label class="field-label" for="wallet-network-select">Stellar Network</label>
        <select id="wallet-network-select" class="select-input" ${disabled ? "disabled" : ""}>
          <option value="testnet" ${w.network === "testnet" ? "selected" : ""}>Stellar Testnet</option>
          <option value="mainnet" ${w.network === "mainnet" ? "selected" : ""}>Stellar Mainnet (Unaudited)</option>
        </select>
      </div>
      <div class="field-group">
        <label class="field-label" for="wallet-slot-select">Vault Slot (0–9, independent vaults per wallet)</label>
        <select id="wallet-slot-select" class="select-input" ${disabled ? "disabled" : ""}>${slotOptions}</select>
      </div>
      ${
        w.walletAddress
          ? `
            <div class="wallet-config-actions">
              <button id="btn-wallet-refresh" type="button" class="btn btn-secondary btn-compact" ${w.busy ? "disabled" : ""}>
                Refresh
              </button>
              <button id="btn-wallet-disconnect" type="button" class="btn btn-secondary btn-compact">
                Disconnect
              </button>
            </div>
          `
          : ""
      }
    </div>
  `;
}

function formatCountdown(ms) {
  const totalSec = Math.max(0, Math.ceil(ms / 1000));
  const m = Math.floor(totalSec / 60);
  const s = totalSec % 60;
  return `${m}:${String(s).padStart(2, "0")}`;
}

function renderTitaniumVaultCardHtml(w) {
  const s = w.snapshot;
  const vaultExists = Boolean(s?.wasmHashHex);
  const remainingMs = w.suite ? Math.max(0, (w.ramExpiresAt ?? 0) - Date.now()) : 0;
  const isLow = Boolean(w.suite && remainingMs > 0 && remainingMs < 60_000);
  const ramPct = Math.min(300, Math.max(0, Math.ceil(remainingMs / 1000)));
  const validAssets = (s?.assets || []).filter((a) => !a.error);
  const primaryBalText =
    validAssets.length > 0
      ? validAssets.map((a) => `${formatStroops(a.sacBalance)} ${a.symbol}`).join("  ·  ")
      : "0.0000000 XLM  ·  0.0000000 USDC";
  const unallocText =
    validAssets.length > 0
      ? validAssets.map((a) => `${formatStroops(a.unallocated)} ${a.symbol}`).join(" / ")
      : "0";
  const postureLabel = s
    ? s.pqOnlyMode
      ? `PQ-only (Epoch ${s.signerEpoch})`
      : `Hybrid (Epoch ${s.signerEpoch})`
    : "Not deployed";
  const wasmBadge = !vaultExists
    ? `<span class="badge badge-neutral">${PINNED_WASM_BYTES.toLocaleString("en-US")} B Cached WASM</span>`
    : s.matchesPinnedWasm
      ? `<span class="badge badge-emerald">✓ Pinned Match</span>`
      : `<span class="badge badge-crimson">UNVERIFIED WASM</span>`;

  const unverifiedWarn =
    vaultExists && !s.matchesPinnedWasm
      ? `<div class="callout callout-crimson" role="alert"><strong>UNVERIFIED WASM:</strong> Bytecode hash does not match pinned <code>mux204</code> (<code>${escapeHtml(shortStr(PINNED_WASM_SHA256, 10, 8))}</code>). Signing is disabled.</div>`
      : "";

  const ramControls = w.suite
    ? `
      <div class="vault-ram-strip">
        <span id="wallet-ram-badge" class="badge ${isLow ? "badge-amber" : "badge-emerald"}">
          ● RAM Unlocked · <span id="wallet-ram-countdown" class="num">${escapeHtml(formatCountdown(remainingMs))}</span>
        </span>
        <progress id="wallet-ram-progress" class="ram-progress" value="${ramPct}" max="300" data-low="${String(isLow)}" aria-label="RAM key auto-lock countdown"></progress>
        <div class="btn-cluster">
          <button id="btn-wallet-stay-unlocked" type="button" class="btn btn-secondary btn-compact">Stay Unlocked (+5m)</button>
          <button id="btn-wallet-lock-ram" type="button" class="btn btn-secondary btn-compact">Lock RAM</button>
        </div>
      </div>
    `
    : `
      <div class="vault-ram-strip">
        <span class="badge badge-amber">○ ${w.autoLockedReason ? "RAM AUTO-LOCKED" : "RAM LOCKED (READ-ONLY)"}</span>
      </div>
    `;

  return `
    ${unverifiedWarn}
    <figure class="artifact-keycard titanium-vault-card" aria-label="Personal mux204 Vault Card">
      <div class="keycard-top">
        <div class="vault-id-line">
          <span class="placard-label">Vault Slot #${escapeHtml(w.vaultSlot)} (${w.network === "mainnet" ? "Mainnet" : "Testnet"})</span>
          <div class="monitor-w-cell">
            ${
              w.predictedVaultId
                ? `<a class="num vault-id-link" href="${explorerContractUrl(w.predictedVaultId, w.network)}" target="_blank" rel="noopener noreferrer">${escapeHtml(shortStr(w.predictedVaultId, 10, 8))} ↗</a>
                   <button type="button" class="btn-detent" data-copy-value="${escapeHtml(w.predictedVaultId)}">Copy</button>`
                : `<span class="diff-caption">Calculating…</span>`
            }
          </div>
        </div>
        ${wasmBadge}
      </div>

      ${
        vaultExists
          ? `<div class="vault-balance-display num">${escapeHtml(primaryBalText)}</div>`
          : `<div class="vault-balance-display vault-balance-blueprint">Not deployed yet (${PINNED_WASM_BYTES.toLocaleString("en-US")} B pinned WASM)</div>`
      }

      <dl class="keycard-caliper-grid">
        <div class="caliper-cell">
          <dt>Auth Mode</dt>
          <dd class="num">${escapeHtml(postureLabel)}</dd>
        </div>
        <div class="caliper-cell">
          <dt>Unallocated</dt>
          <dd class="num">${escapeHtml(vaultExists ? unallocText : "—")}</dd>
        </div>
        <div class="caliper-cell">
          <dt>Instance TTL</dt>
          <dd class="num">${s?.ttlLedgers != null ? `~${Math.floor((s.ttlLedgers * 5) / 86_400)}d` : "—"}</dd>
        </div>
        <div class="caliper-cell">
          <dt>WASM Digest</dt>
          <dd class="num">${escapeHtml(shortStr(s?.wasmHashHex || PINNED_WASM_SHA256, 6, 6))}</dd>
        </div>
      </dl>

      ${ramControls}
    </figure>
  `;
}

function renderPasskeyUnlockCardHtml(w, { unlockBlocked, prfBlocked, vaultExists }) {
  const netLabel = w.network === "mainnet" ? "Mainnet" : "Testnet";
  const resumeTarget = vaultExists
    ? "Vault Operations"
    : `Step 3: Deploy Vault on ${netLabel}`;
  const isAutoLocked = Boolean(w.autoLockedReason);
  const heading = isAutoLocked
    ? "Keys locked after 5 minutes of inactivity"
    : "Unlock Post-Quantum Keys in RAM";
  const reassurance = isAutoLocked
    ? `Your ${w.adapterName} wallet is still connected and Vault ${shortStr(w.predictedVaultId || "", 8, 6)} is ready. Use your Passkey to resume ${resumeTarget}.`
    : "Your Stellar wallet handles vault identity and network fees. Your WebAuthn Passkey derives NIST FIPS 204 ML-DSA keys in browser RAM (auto-locks after 5 minutes; nothing written to disk).";

  const primaryBtnLabel =
    w.busy === "wallet-unlock-prf"
      ? "Waiting for Passkey…"
      : isAutoLocked
        ? "Unlock with Passkey to Resume →"
        : vaultExists
          ? "Unlock with Existing Passkey →"
          : w.savedPrfCredId
            ? "Unlock with Passkey →"
            : "Pair Passkey & Unlock →";

  // Preserve anti-overwrite invariant: hide Create New Passkey when vaultExists || loading || error.
  const canCreateNewPasskey = !vaultExists && !w.snapshotLoading && !w.snapshotError;
  const showAdvancedOpen = Boolean(w.passphraseFallbackOpen || w.coldHashDraft);

  return `
    <div class="vault-unlock-card">
      <div class="lock-medallion" aria-hidden="true">
        <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
          <rect x="5" y="11" width="14" height="10" rx="2" />
          <path d="M8 11V7a4 4 0 0 1 8 0v4" />
        </svg>
      </div>
      <h2 class="vault-unlock-title">${escapeHtml(heading)}</h2>
      <p class="vault-unlock-copy">${escapeHtml(reassurance)}</p>
      ${
        w.rpIsIpLiteral
          ? `<p class="prereq-note">Open <code>http://localhost:4173</code> instead of raw IP <code>${escapeHtml(w.rpHost)}</code> to enable WebAuthn Passkeys locally.</p>`
          : ""
      }
      <div class="vault-unlock-cta">
        <button id="btn-wallet-unlock-prf" type="button" class="btn btn-primary btn-flagship" ${prfBlocked ? "disabled" : ""}>
          ${escapeHtml(primaryBtnLabel)}
        </button>
      </div>

      <details id="wallet-advanced-options" class="sig-details vault-advanced-drawer" ${showAdvancedOpen ? "open" : ""}>
        <summary>Recovery &amp; Key Options</summary>
        <div class="vault-advanced-body">
          <p class="diff-caption">
            Passkeys bind to <code>rpId = ${escapeHtml(w.rpHost || "this origin")}</code>. For higher-value Mainnet vaults, attach an offline <code>ML-DSA-87</code> Cold Recovery Hash so funds never depend on any browser origin.
          </p>
          ${
            !vaultExists
              ? `
                <div class="field-group">
                  <label class="field-label" for="wallet-cold-hash">Optional External ML-DSA-87 Cold Recovery Hash (64 hex)</label>
                  <input
                    id="wallet-cold-hash"
                    class="text-input"
                    type="text"
                    spellcheck="false"
                    autocomplete="off"
                    placeholder="Leave blank to derive in RAM from your unlock factor"
                    value="${escapeHtml(w.coldHashDraft || "")}"
                  />
                </div>
              `
              : ""
          }
          <div class="btn-cluster">
            ${
              canCreateNewPasskey && w.savedPrfCredId
                ? `<button id="btn-wallet-register-prf" type="button" class="btn btn-secondary btn-compact" ${prfBlocked ? "disabled" : ""}>Create New Passkey</button>`
                : ""
            }
            ${
              !vaultExists && !w.savedPrfCredId
                ? `<button id="btn-wallet-use-existing-prf" type="button" class="btn btn-secondary btn-compact" ${prfBlocked ? "disabled" : ""}>Use Existing Passkey</button>`
                : ""
            }
            ${
              w.savedPrfCredId
                ? `<button id="btn-wallet-clear-prf" type="button" class="btn btn-secondary btn-compact" ${w.busy ? "disabled" : ""}>Forget Saved Passkey ID</button>`
                : ""
            }
          </div>

          <details class="sig-details" id="wallet-passphrase-fallback" ${w.passphraseFallbackOpen ? "open" : ""}>
            <summary>Passphrase Fallback (No Passkey PRF)</summary>
            <div class="vault-advanced-body">
              <p class="diff-caption">
                In Passphrase mode, your <strong>PQ Passphrase</strong> (<code>&gt;= 12</code> chars) is your sole quantum-resistant factor. It is never stored or transmitted.
              </p>
              <form id="wallet-unlock-form" class="wallet-form-grid">
                <div class="field-group">
                  <label class="field-label" for="wallet-pq-passphrase">Vault PQ Passphrase (min 12 characters)</label>
                  <input
                    id="wallet-pq-passphrase"
                    class="text-input"
                    type="password"
                    autocomplete="off"
                    minlength="12"
                    required
                    placeholder="Strong diceware or password-manager phrase"
                  />
                </div>
                <div class="btn-cluster">
                  <button type="submit" class="btn btn-secondary" ${unlockBlocked ? "disabled" : ""}>
                    ${w.busy === "wallet-unlock" ? "Deriving in RAM…" : "Sign Challenge & Unlock with Passphrase"}
                  </button>
                </div>
              </form>
            </div>
          </details>
        </div>
      </details>
    </div>
  `;
}

function renderReceiveSubPanelHtml(w, txBlocked, { readOnly = false } = {}) {
  const muxVal = /^\d+$/.test(String(w.receiveMuxId || "1042")) ? String(w.receiveMuxId || "1042") : "1042";
  let activeW = "";
  let qrSvg = "";
  try {
    activeW = encodeMuxedContractAddress(w.predictedVaultId, BigInt(muxVal));
    qrSvg = renderQrSvg(activeW, { ariaLabel: `CAP-0084 W address QR for sub-account ${muxVal}` });
  } catch {
    activeW = "";
  }

  const pendingHtml =
    w.pendingDeposits.length > 0
      ? `
        <div class="pending-list">
          ${w.pendingDeposits
            .map(
              (d, idx) => `
                <div class="pending-row">
                  <span class="num"><strong>#${escapeHtml(d.muxId.toString())}</strong> · ${escapeHtml(formatStroops(d.amount))} ${escapeHtml(d.symbol)} · <code>${escapeHtml(shortStr(d.txHash, 8, 6))}</code></span>
                  <div class="btn-cluster">
                    <button type="button" class="btn btn-secondary btn-compact" data-copy-value="${escapeHtml(d.muxId.toString())}">
                      Copy mux_id
                    </button>
                    <button type="button" class="btn btn-secondary btn-compact" data-reconcile-idx="${idx}" ${txBlocked || readOnly ? "disabled" : ""}>
                      Reconcile
                    </button>
                  </div>
                </div>
              `,
            )
            .join("")}
        </div>
      `
      : `<p class="diff-caption">${w.depositsScanned ? "No unattributed CAP-0067 deposits found in the scanned window. Try Scan Deeper (~12h) or paste a tx hash above." : "After sending XLM or USDC to a W-address, click Scan Recent (~2h) or paste the tx hash."}</p>`;

  const bucketRows = (w.snapshot?.buckets || [])
    .map((b) => {
      const xlm = w.snapshot?.assets?.[0] ? b.balances[w.snapshot.assets[0].sacId] : null;
      const usdc = w.snapshot?.assets?.[1] ? b.balances[w.snapshot.assets[1].sacId] : null;
      const muxStr = b.muxId.toString();
      return `
        <tr>
          <th scope="row" class="num">
            <div class="bucket-id-cell">
              <span>#${escapeHtml(muxStr)}</span>
              <button type="button" class="btn-detent" data-copy-value="${escapeHtml(muxStr)}">Copy</button>
            </div>
          </th>
          <td class="num">${xlm != null ? escapeHtml(formatStroops(xlm)) : "—"} XLM</td>
          <td class="num">${usdc != null ? escapeHtml(formatStroops(usdc)) : "—"} USDC</td>
          ${
            readOnly
              ? ""
              : `<td><button type="button" class="btn btn-secondary btn-compact" data-prefill-wd-mux="${escapeHtml(muxStr)}">Withdraw</button></td>`
          }
        </tr>
      `;
    })
    .join("");

  return `
    <div class="wallet-ops-grid">
      <div class="wallet-subcard">
        <span class="placard-label">Deposits (CAP-0084 W-address)</span>
        <h3>Receive &amp; Deposit</h3>
        <div class="qr-row">
          <div class="qr-frame">${qrSvg}</div>
          <div class="qr-meta">
            <div class="field-group">
              <label class="field-label" for="wallet-receive-mux">Sub-Account mux_id</label>
              <input id="wallet-receive-mux" class="text-input" type="text" inputmode="numeric" value="${escapeHtml(muxVal)}" />
            </div>
            <p class="diff-caption">Use Deposit from Wallet below or a Protocol 30 Soroban token contract (SAC) transfer; do not paste a raw <code>W-address</code> into legacy classic-payment forms.</p>
          </div>
        </div>
        <div class="keycard-strkey-well">
          <code class="w-full-code">${escapeHtml(activeW)}</code>
        </div>
        <div class="btn-cluster">
          <button type="button" class="btn btn-secondary btn-compact" data-copy-value="${escapeHtml(activeW)}">Copy W-address</button>
        </div>
        <form id="wallet-deposit-form" class="wallet-inline-grid">
          <div class="field-group">
            <label class="field-label" for="wallet-dep-asset">Asset</label>
            <select id="wallet-dep-asset" class="select-input">
              <option value="XLM" ${w.depositAsset === "XLM" ? "selected" : ""}>XLM</option>
              <option value="USDC" ${w.depositAsset === "USDC" ? "selected" : ""}>USDC</option>
            </select>
          </div>
          <div class="field-group">
            <label class="field-label" for="wallet-dep-amount">Amount</label>
            <input id="wallet-dep-amount" class="text-input" type="text" value="${escapeHtml(w.depositAmount)}" />
          </div>
          <div class="field-group field-action">
            <button type="submit" class="btn ${readOnly ? "btn-secondary" : "btn-primary"}" ${txBlocked || readOnly ? "disabled" : ""}>
              ${w.busy === "wallet-deposit" ? "Depositing…" : "Deposit from Wallet"}
            </button>
          </div>
        </form>
      </div>

      <div class="wallet-subcard">
        <div class="diff-lens-header">
          <div>
            <span class="placard-label">Reconciliation (CAP-0067)</span>
            <h3>Attribute Pending Deposits</h3>
          </div>
          <div class="btn-cluster">
            <button id="btn-wallet-scan-deposits" type="button" class="btn btn-secondary btn-compact" ${w.busy ? "disabled" : ""}>
              ${w.busy === "wallet-scan" ? "Scanning…" : "Scan Recent (~2h)"}
            </button>
            <button id="btn-wallet-scan-deeper" type="button" class="btn btn-secondary btn-compact" ${w.busy ? "disabled" : ""}>
              ${w.busy === "wallet-scan-deeper" ? "Scanning…" : "Scan Deeper (~12h)"}
            </button>
          </div>
        </div>
        <form id="wallet-lookup-tx-form" class="lookup-tx-form">
          <input
            id="wallet-lookup-tx-hash"
            class="text-input"
            type="text"
            spellcheck="false"
            autocomplete="off"
            aria-label="Deposit transaction hash"
            placeholder="Or paste 64-hex deposit tx hash…"
            value="${escapeHtml(w.lookupTxHash || "")}"
          />
          <button type="submit" class="btn btn-secondary btn-compact" ${w.busy ? "disabled" : ""}>
            ${w.busy === "wallet-lookup-tx" ? "Looking up…" : "Lookup Tx"}
          </button>
        </form>
        ${pendingHtml}
        <div tabindex="0" role="region" aria-label="Sub-account balances" class="table-wrapper">
          <table class="monitor-table compact-buckets">
            <thead>
              <tr>
                <th scope="col">Bucket</th>
                <th scope="col">XLM</th>
                <th scope="col">USDC</th>
                ${readOnly ? "" : `<th scope="col">Action</th>`}
              </tr>
            </thead>
            <tbody>${bucketRows || `<tr><td colspan="${readOnly ? 3 : 4}" class="diff-caption">No buckets loaded.</td></tr>`}</tbody>
          </table>
        </div>
      </div>
    </div>
  `;
}

function renderMoveSubPanelHtml(w, txBlocked, check) {
  const mode = w.moveSubMode === "transfer" ? "transfer" : "withdraw";
  return `
    <div class="wallet-subcard">
      <div class="diff-lens-header">
        <div>
          <span class="placard-label">Transfers</span>
          <h3>${mode === "withdraw" ? "Withdraw From Sub-Account" : "Internal Sub-Account Transfer"}</h3>
        </div>
        <div class="rail-view-switch" role="group" aria-label="Move type">
          <button type="button" class="rail-view-btn" data-set-move-mode="withdraw" aria-pressed="${String(mode === "withdraw")}">External Payout</button>
          <button type="button" class="rail-view-btn" data-set-move-mode="transfer" aria-pressed="${String(mode === "transfer")}">Internal Move</button>
        </div>
      </div>
      ${
        mode === "withdraw"
          ? `
            <form id="wallet-withdraw-form" class="wallet-form-grid">
              <div class="wallet-inline-grid">
                <div class="field-group">
                  <label class="field-label" for="wallet-wd-mux">From mux_id</label>
                  <input id="wallet-wd-mux" class="text-input" type="text" inputmode="numeric" value="${escapeHtml(w.wdMux)}" />
                </div>
                <div class="field-group">
                  <label class="field-label" for="wallet-wd-asset">Asset</label>
                  <select id="wallet-wd-asset" class="select-input">
                    <option value="XLM" ${w.wdAsset === "XLM" ? "selected" : ""}>XLM</option>
                    <option value="USDC" ${w.wdAsset === "USDC" ? "selected" : ""}>USDC</option>
                  </select>
                </div>
                <div class="field-group">
                  <label class="field-label" for="wallet-wd-amount">Amount</label>
                  <input id="wallet-wd-amount" class="text-input" type="text" value="${escapeHtml(w.wdAmount)}" />
                </div>
                <div class="field-group">
                  <label class="field-label" for="wallet-wd-signer">Signer</label>
                  <select id="wallet-wd-signer" class="select-input">
                    <option value="auto" ${w.wdSigner === "auto" ? "selected" : ""}>Auto (${w.snapshot?.pqOnlyMode ? "ML-DSA-65" : "Hybrid AND"})</option>
                    <option value="operator44" ${w.wdSigner === "operator44" ? "selected" : ""} ${!check?.hasOperatorPq44 ? "disabled" : ""}>Operator ML-DSA-44</option>
                  </select>
                </div>
              </div>
              <div class="field-group">
                <label class="field-label" for="wallet-wd-to">Destination (G, M, C, or W-address)</label>
                <input id="wallet-wd-to" class="text-input" type="text" spellcheck="false" placeholder="${escapeHtml(w.walletAddress)}" value="${escapeHtml(w.wdTo)}" />
              </div>
              <div>
                <button type="submit" class="btn btn-primary btn-flagship" ${txBlocked ? "disabled" : ""}>
                  ${w.busy === "wallet-withdraw" ? "Withdrawing…" : "Sign & Withdraw"}
                </button>
              </div>
            </form>
          `
          : `
            <form id="wallet-transfer-form" class="wallet-form-grid">
              <div class="wallet-inline-grid">
                <div class="field-group">
                  <label class="field-label" for="wallet-xfer-from">From mux_id</label>
                  <input id="wallet-xfer-from" class="text-input" type="text" inputmode="numeric" value="${escapeHtml(w.xferFromMux)}" />
                </div>
                <div class="field-group">
                  <label class="field-label" for="wallet-xfer-to">To mux_id</label>
                  <input id="wallet-xfer-to" class="text-input" type="text" inputmode="numeric" value="${escapeHtml(w.xferToMux)}" />
                </div>
                <div class="field-group">
                  <label class="field-label" for="wallet-xfer-asset">Asset</label>
                  <select id="wallet-xfer-asset" class="select-input">
                    <option value="XLM" ${w.xferAsset === "XLM" ? "selected" : ""}>XLM</option>
                    <option value="USDC" ${w.xferAsset === "USDC" ? "selected" : ""}>USDC</option>
                  </select>
                </div>
                <div class="field-group">
                  <label class="field-label" for="wallet-xfer-amount">Amount</label>
                  <input id="wallet-xfer-amount" class="text-input" type="text" value="${escapeHtml(w.xferAmount)}" />
                </div>
              </div>
              <div>
                <button type="submit" class="btn btn-primary btn-flagship" ${txBlocked ? "disabled" : ""}>
                  ${w.busy === "wallet-transfer" ? "Transferring…" : "Move Between Sub-Accounts"}
                </button>
              </div>
            </form>
          `
      }
    </div>
  `;
}

function renderOperatorSubPanelHtml(w, txBlocked, check) {
  return `
    <div class="wallet-subcard">
      <div class="diff-lens-header">
        <div>
          <span class="placard-label">Daily Operator (ML-DSA-44)</span>
          <h3>Configure Operator &amp; Spend Limits</h3>
        </div>
        <span class="badge ${check?.hasOperatorPq44 ? "badge-emerald" : "badge-neutral"}">
          ${check?.hasOperatorPq44 ? "✓ Operator Registered" : "Not Registered"}
        </span>
      </div>
      <p class="diff-caption">Assigns independent rolling 24-hour and per-transaction caps for XLM and USDC using your derived NIST FIPS 204 ML-DSA-44 operator key.</p>
      <div class="wallet-inline-grid">
        <div class="field-group">
          <label class="field-label" for="wallet-op-xlm-tx">XLM Per-Tx Cap</label>
          <input id="wallet-op-xlm-tx" class="text-input" type="text" value="${escapeHtml(w.opXlmPerTx)}" />
        </div>
        <div class="field-group">
          <label class="field-label" for="wallet-op-xlm-day">XLM 24h Cap</label>
          <input id="wallet-op-xlm-day" class="text-input" type="text" value="${escapeHtml(w.opXlmDaily)}" />
        </div>
        <div class="field-group">
          <label class="field-label" for="wallet-op-usdc-tx">USDC Per-Tx Cap</label>
          <input id="wallet-op-usdc-tx" class="text-input" type="text" value="${escapeHtml(w.opUsdcPerTx)}" />
        </div>
        <div class="field-group">
          <label class="field-label" for="wallet-op-usdc-day">USDC 24h Cap</label>
          <input id="wallet-op-usdc-day" class="text-input" type="text" value="${escapeHtml(w.opUsdcDaily)}" />
        </div>
      </div>
      <div>
        <button id="btn-wallet-register-op" type="button" class="btn btn-primary btn-flagship" ${txBlocked ? "disabled" : ""}>
          ${w.busy === "wallet-register-op" ? "Registering Operator…" : "Register Operator ML-DSA-44 & Caps"}
        </button>
      </div>
    </div>
  `;
}

function renderDangerSubPanelHtml(w, txBlocked, s) {
  const last6 = w.predictedVaultId.slice(-6).toUpperCase();
  const netTag = w.network === "mainnet" ? "MAINNET" : "TESTNET";
  const expectedLockPhrase = `LOCKDOWN ${netTag} ${last6}`;
  const expectedRecoverPhrase = `RECOVER ${netTag} ${last6}`;

  return `
    <div class="wallet-subcard danger-zone">
      <div class="diff-lens-header">
        <div>
          <span class="placard-label">Irreversible Vault Actions</span>
          <h3>Post-Quantum-Only Mode &amp; Cold Recovery</h3>
        </div>
        <span class="badge badge-crimson">Typed Confirmation Required</span>
      </div>
      <div class="wallet-ops-grid">
        <form id="wallet-lockdown-form" class="wallet-form-grid">
          <div class="field-group">
            <label class="field-label" for="wallet-lockdown-confirm">Type <code>${escapeHtml(expectedLockPhrase)}</code> to permanently disable classical Ed25519 signers</label>
            <input id="wallet-lockdown-confirm" class="text-input" type="text" autocomplete="off" placeholder="${escapeHtml(expectedLockPhrase)}" value="${escapeHtml(w.lockdownConfirm)}" />
          </div>
          <button type="submit" class="btn btn-danger" ${txBlocked || w.snapshot?.pqOnlyMode || w.lockdownConfirm.trim() !== expectedLockPhrase ? "disabled" : ""}>
            ${w.snapshot?.pqOnlyMode ? "Already PQ-Only" : "Disable Classical Ed25519 Signers"}
          </button>
        </form>

        <form id="wallet-recover-form" class="wallet-form-grid">
          <div class="field-group">
            <label class="field-label" for="wallet-recover-confirm">Type <code>${escapeHtml(expectedRecoverPhrase)}</code> to execute epoch-wiping ML-DSA-87 recovery</label>
            <input id="wallet-recover-confirm" class="text-input" type="text" autocomplete="off" placeholder="${escapeHtml(expectedRecoverPhrase)}" value="${escapeHtml(w.recoverConfirm)}" />
          </div>
          ${
            !s.externalColdHash
              ? `<p class="diff-caption">Browser recovery wipes prior-epoch operators, reconcilers, and pending upgrades (<code>epoch → epoch + 1</code>) while keeping the same derived sovereign keys.</p>`
              : ""
          }
          <button type="submit" class="btn btn-danger" ${txBlocked || s.externalColdHash || w.recoverConfirm.trim() !== expectedRecoverPhrase ? "disabled" : ""}>
            ${s.externalColdHash ? "External Cold Hash (Use CLI)" : "Execute ML-DSA-87 Cold Recovery"}
          </button>
        </form>
      </div>
    </div>
  `;
}

function renderUnlockedWorkspaceHtml(w, txBlocked, vaultExists) {
  const s = w.suite;
  const check = w.keyCheck;
  const sovBadge = check
    ? check.sovereignReady
      ? `<span class="badge badge-emerald">✓ Sovereign Matched</span>`
      : `<span class="badge badge-crimson">✕ Key Mismatch</span>`
    : `<span class="badge badge-neutral">Not Deployed</span>`;

  const suiteDigest = `
    <div class="wallet-digest-line">
      <span class="placard-label">DOMAIN: ${escapeHtml(s.entropyDomain)}</span>
      ${sovBadge}
      <span class="diff-caption num">ML-DSA-65: <code>${escapeHtml(shortStr(s.pq65HashHex, 8, 6))}</code> • Cold-87: <code>${escapeHtml(shortStr(s.cold87HashHex, 8, 6))}</code>${s.externalColdHash ? " (external)" : ""}</span>
    </div>
  `;

  if (!vaultExists) {
    return `
      ${suiteDigest}
      <div class="vault-unlock-card">
        <span class="placard-label">Step 3: Deploy Vault</span>
        <h2 class="vault-unlock-title">Deploy Personal Vault</h2>
        <p class="vault-unlock-copy">
          Deploys the pinned <code>${PINNED_WASM_BYTES.toLocaleString("en-US")} B</code> bytecode (<code>${escapeHtml(shortStr(PINNED_WASM_SHA256, 10, 8))}</code>) with Hybrid AND authorization (<code>Ed25519 + ML-DSA-65</code>) and your <code>ML-DSA-87</code> cold recovery hash for <code>&lt; 0.5 XLM</code>.
        </p>
        ${
          w.network === "mainnet" && !s.externalColdHash
            ? `<div class="callout" role="note"><strong>Hot-Derived Cold Recovery Notice:</strong> Leaving External Cold Hash blank derives your <code>ML-DSA-87</code> recovery root from the same wallet + Passkey PRF (or PQ Passphrase). For higher-value Mainnet vaults, generate an offline root with <code>npm run vault:ops -- keygen-cold</code>.</div>`
            : ""
        }
        <div class="vault-unlock-cta">
          <button id="btn-wallet-deploy" type="button" class="btn btn-primary btn-flagship" ${txBlocked ? "disabled" : ""}>
            ${w.busy === "wallet-deploy" ? "Deploying Vault…" : `Deploy Vault on ${w.network === "mainnet" ? "Mainnet" : "Testnet"}`}
          </button>
        </div>
      </div>
    `;
  }

  if (!check || !check.sovereignReady) {
    return `
      ${suiteDigest}
      <div class="callout callout-crimson" role="alert">
        <strong>DERIVED KEY MISMATCH:</strong> ${
          !check
            ? "On-chain signer verification has not completed yet."
            : `These derived keys do not match this vault's active on-chain Epoch ${check.epoch} signers.`
        } Check your Passkey / PQ Passphrase, Slot, or wallet unlock method. Signing is blocked to avoid wasted fees.
      </div>
    `;
  }

  const subTab = ["receive", "move", "operator", "danger"].includes(w.activeSubTab)
    ? w.activeSubTab
    : "receive";
  const subTabs = [
    { id: "receive", label: "Receive" },
    { id: "move", label: "Send & Move" },
    { id: "operator", label: "Operators" },
    { id: "danger", label: "Vault Security" },
  ];

  let activeBody = "";
  if (subTab === "move") activeBody = renderMoveSubPanelHtml(w, txBlocked, check);
  else if (subTab === "operator") activeBody = renderOperatorSubPanelHtml(w, txBlocked, check);
  else if (subTab === "danger") activeBody = renderDangerSubPanelHtml(w, txBlocked, s);
  else activeBody = renderReceiveSubPanelHtml(w, txBlocked, { readOnly: false });

  return `
    ${suiteDigest}
    <div class="wallet-subtabs" role="tablist" aria-label="Vault operations">
      ${subTabs
        .map(
          (t) => `
            <button
              type="button"
              role="tab"
              id="wallet-subtab-${t.id}"
              class="wallet-subtab"
              data-wallet-subtab="${t.id}"
              aria-controls="wallet-subpanel-${t.id}"
              aria-selected="${String(subTab === t.id)}"
              tabindex="${subTab === t.id ? "0" : "-1"}"
            >
              ${escapeHtml(t.label)}
            </button>
          `,
        )
        .join("")}
    </div>
    <div id="wallet-subpanel-${subTab}" role="tabpanel" aria-labelledby="wallet-subtab-${subTab}">
      ${activeBody}
    </div>
  `;
}

export function renderWalletVaultHtml(w) {
  const signingBlocked = w.isFramed || Boolean(w.walletMismatchMsg) || Boolean(w.busy);
  const vaultExists = Boolean(w.snapshot?.wasmHashHex);
  const wasmMismatch = vaultExists && w.snapshot.matchesPinnedWasm !== true;
  const unlockBlocked = signingBlocked || (vaultExists && wasmMismatch);
  const prfBlocked = unlockBlocked || w.snapshotLoading || Boolean(w.snapshotError);

  if (!w.walletAddress) {
    return `
      <div class="wallet-plinth">
        ${renderWalletBannerHtml(w)}
        ${renderWalletStepperHtml(w, false)}
        <div class="wallet-intro">
          <span class="placard-label">In-Memory Key Derivation</span>
          <h1 class="exhibit-title">Personal Vault</h1>
          <p class="editorial-lead">
            Connect Varial (Freighter) or LOBSTR, then unlock with a WebAuthn Passkey to deploy and manage a deterministic <code>mux204</code> vault. ML-DSA signing keys stay in browser RAM and are never written to disk.
          </p>
        </div>
        <p class="wallet-role-banner">
          <strong>Two-factor split:</strong> Your <strong>Stellar wallet</strong> sets your vault address and pays network fees; your <strong>Device Passkey</strong> derives post-quantum <code>ML-DSA</code> signing keys in RAM (auto-locks after 5 minutes).
        </p>
        ${renderNetworkSlotBarHtml(w, { disabled: Boolean(w.busy) })}
        <div class="wallet-provider-grid">
          <button id="btn-connect-varial" type="button" class="provider-tile" data-testid="btn-connect-varial" ${w.busy || w.isFramed ? "disabled" : ""}>
            <span class="provider-title">Varial / Freighter</span>
            <span class="diff-caption">Connects your Stellar address &amp; pays network fees</span>
          </button>
          <button id="btn-connect-lobstr" type="button" class="provider-tile" data-testid="btn-connect-lobstr" ${w.busy || w.isFramed ? "disabled" : ""}>
            <span class="provider-title">LOBSTR Signer</span>
            <span class="diff-caption">Mobile / QR signer; proves ownership &amp; pays network fees</span>
          </button>
        </div>
      </div>
    `;
  }

  return `
    <div class="wallet-plinth">
      <div class="wallet-intro-compact">
        <h1 class="exhibit-title">Personal Vault</h1>
      </div>
      ${renderWalletBannerHtml(w)}
      ${renderWalletStepperHtml(w, vaultExists)}
      ${renderNetworkSlotBarHtml(w, { disabled: Boolean(w.busy) })}
      ${renderTitaniumVaultCardHtml(w)}
      ${
        w.snapshotLoading
          ? `<p class="diff-caption">Checking live ${escapeHtml(w.network)} state for ${escapeHtml(shortStr(w.predictedVaultId, 8, 8))}…</p>`
          : ""
      }
      ${
        w.snapshotError
          ? `<div class="monitor-error" role="alert"><strong>Vault RPC check failed (${escapeHtml(w.network)}):</strong> ${escapeHtml(w.snapshotError)} — click Refresh to retry.</div>`
          : ""
      }
      ${
        !w.suite
          ? `
            ${renderPasskeyUnlockCardHtml(w, { unlockBlocked, prfBlocked, vaultExists })}
            ${vaultExists ? `<div class="wallet-locked-preview">${renderReceiveSubPanelHtml(w, true, { readOnly: true })}</div>` : ""}
          `
          : renderUnlockedWorkspaceHtml(w, signingBlocked || wasmMismatch, vaultExists)
      }
    </div>
  `;
}

export { explorerTxUrl };
