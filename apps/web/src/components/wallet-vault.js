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
        <strong>FRAMED ORIGIN DETECTED — LIVE SIGNING DISABLED:</strong>
        Open this terminal directly in its own top-level browser tab to sign transactions safely.
      </div>
    `);
  }
  if (w.network === "mainnet") {
    banners.push(`
      <div class="callout callout-crimson" role="alert">
        <strong>MAINNET MODE — UNAUDITED PROTOTYPE:</strong>
        Use only small working amounts you can afford to risk. Your keys are derived solely in
        browser RAM from your wallet signature + Passkey PRF (or optional PQ Passphrase) — never
        stored in files or <code>localStorage</code>.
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
  if (w.notice) {
    banners.push(`
      <div class="callout" role="status">
        ${escapeHtml(w.notice)}
      </div>
    `);
  }
  return banners.join("");
}

export function renderWalletVaultHtml(w) {
  const signingBlocked = w.isFramed || Boolean(w.walletMismatchMsg) || Boolean(w.busy);
  const netLabel = w.network === "mainnet" ? "Mainnet" : "Testnet";
  const slotOptions = Array.from({ length: 10 }, (_, i) => {
    const sel = Number(w.vaultSlot) === i ? "selected" : "";
    return `<option value="${i}" ${sel}>Slot #${i}</option>`;
  }).join("");

  const connectionCard = !w.walletAddress
    ? `
      <div class="step-card">
        <div class="step-card-header">
          <div>
            <span class="step-tag">STEP 1 • ZERO-KEYFILE CONNECT</span>
            <h3>Connect a Stellar Browser Wallet</h3>
          </div>
          <span class="badge badge-neutral">No Files • No Relayer</span>
        </div>
        <p class="muted-text">
          Connect Varial (Freighter) or LOBSTR Signer to auto-discover your deterministic
          <code>mux204</code> vault (<code>C...</code>), derive post-quantum keys in browser RAM,
          and pay outer L1 gas fees directly from your wallet.
        </p>
        <div class="wallet-inline-grid">
          <div class="field-group">
            <label for="wallet-network-select">Target Stellar Network</label>
            <select id="wallet-network-select">
              <option value="testnet" ${w.network === "testnet" ? "selected" : ""}>Stellar Testnet</option>
              <option value="mainnet" ${w.network === "mainnet" ? "selected" : ""}>Stellar Mainnet (Unaudited)</option>
            </select>
          </div>
          <div class="field-group">
            <label for="wallet-slot-select">Deterministic Vault Slot</label>
            <select id="wallet-slot-select">${slotOptions}</select>
          </div>
        </div>
        <div class="btn-cluster">
          <button id="btn-connect-varial" type="button" class="btn btn-primary" ${w.busy || w.isFramed ? "disabled" : ""}>
            Connect Varial / Freighter
          </button>
          <button id="btn-connect-lobstr" type="button" class="btn btn-secondary" ${w.busy || w.isFramed ? "disabled" : ""}>
            Connect LOBSTR Signer
          </button>
        </div>
        <p class="muted-text">
          Built on the pluggable <code>Mux204WalletAdapter</code> interface in <code>@mux204/sdk</code>
          so future cross-chain signers plug into the exact same dual-factor derivation core.
        </p>
      </div>
    `
    : `
      <div class="step-card">
        <div class="step-card-header">
          <div>
            <span class="step-tag">CONNECTED • ${escapeHtml(w.adapterName)} • ${escapeHtml(netLabel.toUpperCase())}</span>
            <h3>${escapeHtml(shortStr(w.walletAddress, 8, 8))}</h3>
          </div>
          <div class="btn-cluster">
            <span class="badge ${w.suite ? "badge-emerald" : "badge-amber"}">
              ${w.suite ? "● RAM PQ UNLOCKED" : "○ LOCKED (READ-ONLY)"}
            </span>
            <button id="btn-wallet-refresh" type="button" class="btn btn-secondary btn-compact" ${w.busy ? "disabled" : ""}>
              Refresh
            </button>
            <button id="btn-wallet-disconnect" type="button" class="btn btn-secondary btn-compact">
              Disconnect &amp; Wipe RAM
            </button>
          </div>
        </div>
        <div class="wallet-inline-grid">
          <div class="field-group">
            <label for="wallet-network-select">Target Stellar Network</label>
            <select id="wallet-network-select" ${w.busy ? "disabled" : ""}>
              <option value="testnet" ${w.network === "testnet" ? "selected" : ""}>Stellar Testnet</option>
              <option value="mainnet" ${w.network === "mainnet" ? "selected" : ""}>Stellar Mainnet (Unaudited)</option>
            </select>
          </div>
          <div class="field-group">
            <label for="wallet-slot-select">Deterministic Vault Slot</label>
            <select id="wallet-slot-select" ${w.busy ? "disabled" : ""}>${slotOptions}</select>
          </div>
          <div class="field-group">
            <span class="kpi-label">Predicted Vault ID (Zero localStorage)</span>
            <div class="monitor-w-cell">
              ${
                w.predictedVaultId
                  ? `<a class="num" href="${explorerContractUrl(w.predictedVaultId, w.network)}" target="_blank" rel="noopener noreferrer">${escapeHtml(shortStr(w.predictedVaultId, 10, 8))}</a>
                     <button type="button" class="btn btn-secondary btn-compact" data-copy-value="${escapeHtml(w.predictedVaultId)}">Copy</button>`
                  : `<span class="muted-text">Calculating…</span>`
              }
            </div>
          </div>
        </div>
        ${
          w.adapterId === "lobstr"
            ? `<p class="muted-text">LOBSTR Signer uses a triple-layer unbroadcastable <code>manageData</code> challenge (<code>seq=0</code>, <code>fee=0</code>, expired 1970) and checks network match during unlock.</p>`
            : ""
        }
        ${renderWalletSnapshotKpis(w)}
      </div>
    `;

  if (!w.walletAddress) {
    return `${renderWalletBannerHtml(w)}<div class="wallet-stack">${connectionCard}</div>`;
  }

  const vaultExists = Boolean(w.snapshot?.wasmHashHex);
  const wasmMismatch = vaultExists && w.snapshot.matchesPinnedWasm !== true;
  const unlockBlocked = signingBlocked || (vaultExists && wasmMismatch);
  const prfBlocked = unlockBlocked || w.snapshotLoading || Boolean(w.snapshotError);

  const unlockCard = !w.suite
    ? `
      <div class="step-card">
        <div class="step-card-header">
          <div>
            <span class="step-tag">STEP 2 • ZERO-PASSPHRASE RAM KEY DERIVATION</span>
            <h3>Unlock Post-Quantum Keys in RAM</h3>
          </div>
          <span class="badge badge-emerald">WebAuthn PRF + HKDF</span>
        </div>
        <div class="callout">
          <strong>Why Zero Passphrase Works Post-Q-Day:</strong> WebAuthn <code>PRF</code> computes
          a 256-bit hardware <code>HMAC-SHA-256</code> secret inside your authenticator and mixes it
          with your wallet signature via <code>HKDF-SHA-256</code>. Unlike classical
          <code>CAP-51</code> (<code>secp256r1</code>) login signatures, no PRF secret ever goes
          on-chain — zero passwords to memorize or get phished.
        </div>
        <p class="muted-text">
          Passkeys bind to this origin (<code>rpId = ${escapeHtml(w.rpHost || "this domain")}</code>);
          for real Mainnet funds, attach an offline <code>ML-DSA-87</code> Cold Recovery Hash
          (<code>npm run vault:ops -- keygen-cold</code>) so funds never depend on any domain.
          ${
            w.rpIsIpLiteral
              ? `<strong>Note:</strong> Open <code>http://localhost:4173</code> instead of raw IP <code>${escapeHtml(w.rpHost)}</code> to enable WebAuthn Passkeys locally.`
              : ""
          }
        </p>
        ${
          !vaultExists
            ? `
              <div class="field-group">
                <label for="wallet-cold-hash">Optional External ML-DSA-87 Cold Recovery Hash (64 hex)</label>
                <input
                  id="wallet-cold-hash"
                  type="text"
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
            vaultExists
              ? `
                <button id="btn-wallet-unlock-prf" type="button" class="btn btn-primary" ${prfBlocked ? "disabled" : ""}>
                  ${w.busy === "wallet-unlock-prf" ? "Waiting for Passkey…" : "Unlock with Existing Passkey (Zero Passphrase)"}
                </button>
                ${
                  w.savedPrfCredId
                    ? `
                      <button id="btn-wallet-clear-prf" type="button" class="btn btn-secondary" ${w.busy ? "disabled" : ""}>
                        Forget Saved Passkey ID
                      </button>
                    `
                    : ""
                }
              `
              : w.savedPrfCredId
                ? `
                  <button id="btn-wallet-unlock-prf" type="button" class="btn btn-primary" ${prfBlocked ? "disabled" : ""}>
                    ${w.busy === "wallet-unlock-prf" ? "Waiting for Passkey…" : "Unlock with Passkey (Zero Passphrase)"}
                  </button>
                  <button id="btn-wallet-register-prf" type="button" class="btn btn-secondary" ${prfBlocked ? "disabled" : ""}>
                    Create New Passkey
                  </button>
                  <button id="btn-wallet-clear-prf" type="button" class="btn btn-secondary" ${w.busy ? "disabled" : ""}>
                    Forget Saved Passkey ID
                  </button>
                `
                : `
                  <button id="btn-wallet-unlock-prf" type="button" class="btn btn-primary" ${prfBlocked ? "disabled" : ""}>
                    ${w.busy === "wallet-unlock-prf" ? "Waiting for Passkey…" : "Unlock / Create Passkey (Zero Passphrase)"}
                  </button>
                  <button id="btn-wallet-use-existing-prf" type="button" class="btn btn-secondary" ${prfBlocked ? "disabled" : ""}>
                    Use Existing Passkey
                  </button>
                `
          }
        </div>
        <details class="witness-details" id="wallet-passphrase-fallback" ${w.passphraseFallbackOpen ? "open" : ""}>
          <summary>No Passkey PRF / Cross-Domain Portable Fallback (PQ Passphrase)</summary>
          <div class="callout">
            <strong>Portable Fallback Notice:</strong> Post-Q-Day, classical Ed25519 is assumed broken
            — in Passphrase mode, your <strong>PQ Passphrase</strong> (<code>&gt;= 12</code> chars)
            is your sole quantum-resistant factor. It is never stored or transmitted; re-enter it
            with the same wallet, network, and slot anywhere to recover your keys.
          </div>
          <form id="wallet-unlock-form" class="wallet-form-grid">
            <div class="field-group">
              <label for="wallet-pq-passphrase">Vault PQ Passphrase (min 12 characters)</label>
              <input
                id="wallet-pq-passphrase"
                type="password"
                autocomplete="off"
                minlength="12"
                required
                placeholder="Use a strong diceware or password-manager phrase"
              />
            </div>
            <div class="btn-cluster">
              <button type="submit" class="btn btn-secondary" ${unlockBlocked ? "disabled" : ""}>
                ${w.busy === "wallet-unlock" ? "Deriving in RAM…" : "Sign Challenge & Unlock with Passphrase"}
              </button>
            </div>
          </form>
        </details>
      </div>
    `
    : renderUnlockedWorkspaceHtml(w, signingBlocked || wasmMismatch, vaultExists);

  return `${renderWalletBannerHtml(w)}<div class="wallet-stack">${connectionCard}${unlockCard}</div>`;
}

function renderWalletSnapshotKpis(w) {
  if (w.snapshotLoading) {
    return `<p class="muted-text">Checking live ${escapeHtml(w.network)} state for ${escapeHtml(shortStr(w.predictedVaultId, 8, 8))}…</p>`;
  }
  if (w.snapshotError) {
    return `<div class="monitor-error" role="alert"><strong>Vault RPC check failed (${escapeHtml(w.network)}):</strong> ${escapeHtml(w.snapshotError)} — click Refresh to retry.</div>`;
  }
  if (!w.snapshot) {
    return `<p class="muted-text">No vault deployed yet at <code>${escapeHtml(shortStr(w.predictedVaultId || "", 10, 8))}</code> on ${escapeHtml(w.network)}. Unlock your PQ suite below to deploy for <code>&lt; 0.5 XLM</code> using the cached <code>${PINNED_WASM_BYTES.toLocaleString("en-US")} B</code> WASM.</p>`;
  }
  const s = w.snapshot;
  const postureBadge = s.pqOnlyMode
    ? `<span class="badge badge-crimson">LOCKED (PQ-Only)</span>`
    : `<span class="badge badge-amber">HYBRID MODE</span>`;
  const wasmBadge = s.matchesPinnedWasm
    ? `<span class="badge badge-emerald">✓ Pinned Match</span>`
    : `<span class="badge badge-crimson">UNVERIFIED WASM</span>`;
  const validAssets = (s.assets || []).filter((a) => !a.error);
  const balText =
    validAssets.length > 0
      ? validAssets.map((a) => `${formatStroops(a.sacBalance)} ${a.symbol}`).join(" / ")
      : "—";
  const unallocText =
    validAssets.length > 0
      ? validAssets.map((a) => `${formatStroops(a.unallocated)} ${a.symbol}`).join(" / ")
      : "0";
  const unverifiedWarn = !s.matchesPinnedWasm
    ? `<div class="callout callout-crimson" role="alert"><strong>UNVERIFIED WASM:</strong> Bytecode hash does not match pinned <code>mux204</code> (<code>${escapeHtml(shortStr(PINNED_WASM_SHA256, 10, 8))}</code>). Signing is disabled.</div>`
    : "";

  return `
    ${unverifiedWarn}
    <div class="kpi-grid">
      <div class="kpi-card">
        <span class="kpi-label">Vault Posture &amp; Epoch</span>
        <div class="kpi-value">${postureBadge}</div>
        <span class="mono-meta">Epoch ${s.signerEpoch} • ${s.sovereignCount} sovereign(s)</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">On-Chain WASM</span>
        <div class="kpi-value">${wasmBadge}</div>
        <span class="mono-meta">sha256: ${escapeHtml(shortStr(s.wasmHashHex || "", 10, 8))}</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Vault SAC Balances</span>
        <div class="kpi-value num">${escapeHtml(balText)}</div>
        <span class="mono-meta">Unallocated: ${escapeHtml(unallocText)}</span>
      </div>
      <div class="kpi-card">
        <span class="kpi-label">Instance TTL</span>
        <div class="kpi-value num">${s.ttlLedgers != null ? `~${Math.floor((s.ttlLedgers * 5) / 86_400)}d` : "—"}</div>
        <span class="mono-meta">${s.ttlLedgers != null ? `${formatInt(s.ttlLedgers)} ledgers` : "unavailable"}</span>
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
  const opBadge = check
    ? check.hasOperatorPq44
      ? `<span class="badge badge-emerald">✓ Operator Registered</span>`
      : `<span class="badge badge-amber">Operator Not Set</span>`
    : `<span class="badge badge-neutral">Pending Deploy</span>`;

  const suiteSummary = `
    <div class="step-card">
      <div class="step-card-header">
        <div>
          <span class="step-tag">RAM PQ SUITE • DOMAIN: ${escapeHtml(s.entropyDomain)}</span>
          <h3>Sovereign &amp; Operator Key Posture</h3>
        </div>
        <div class="btn-cluster">
          ${sovBadge}
          ${opBadge}
          <button id="btn-wallet-lock-ram" type="button" class="btn btn-secondary btn-compact">
            Lock &amp; Zeroize RAM
          </button>
        </div>
      </div>
      <div class="mono-meta">
        ML-DSA-65 Hash: <code>${escapeHtml(shortStr(s.pq65HashHex, 12, 10))}</code> •
        Operator ML-DSA-44 ID: <code>${escapeHtml(shortStr(s.opPq44IdHex, 12, 10))}</code> •
        Cold ML-DSA-87 Hash: <code>${escapeHtml(shortStr(s.cold87HashHex, 12, 10))}</code>
        ${s.externalColdHash ? " (external)" : ""}
      </div>
    </div>
  `;

  if (!vaultExists) {
    return `
      ${suiteSummary}
      <div class="step-card">
        <div class="step-card-header">
          <div>
            <span class="step-tag">STEP 3 • ONE-TX DEPLOY FROM CACHED WASM</span>
            <h3>Deploy Your Personal mux204 Vault</h3>
          </div>
          <span class="badge badge-emerald">&lt; 0.5 XLM</span>
        </div>
        <p class="muted-text">
          Instantiates the cached <code>${PINNED_WASM_BYTES.toLocaleString("en-US")} B</code>
          <code>mux204</code> bytecode (<code>${escapeHtml(shortStr(PINNED_WASM_SHA256, 10, 8))}</code>)
          with Hybrid AND authorization (<code>Ed25519 + ML-DSA-65</code>), your <code>ML-DSA-87</code>
          cold recovery hash, and <code>reconciler = None</code>.
        </p>
        ${
          w.network === "mainnet" && !s.externalColdHash
            ? `
              <div class="callout" role="note">
                <strong>Hot-Derived Cold Recovery Notice:</strong> Leaving External Cold Hash blank
                derives your <code>ML-DSA-87</code> recovery root from the same wallet + Passkey PRF
                (or PQ Passphrase).
                For higher-value Mainnet vaults, generate an offline air-gapped root with
                <code>npm run vault:ops -- keygen-cold</code> and paste its 64-hex hash before deploying.
              </div>
            `
            : ""
        }
        <div class="btn-cluster">
          <button id="btn-wallet-deploy" type="button" class="btn btn-primary" ${txBlocked ? "disabled" : ""}>
            ${w.busy === "wallet-deploy" ? "Deploying Vault…" : `Deploy Vault on ${w.network === "mainnet" ? "Mainnet" : "Testnet"}`}
          </button>
        </div>
      </div>
    `;
  }

  if (check && !check.sovereignReady) {
    return `
      ${suiteSummary}
      <div class="callout callout-crimson" role="alert">
        <strong>DERIVED KEY MISMATCH:</strong> These derived keys do not match this vault's active
        on-chain Epoch ${check.epoch} signers. Check your PQ Passphrase, Slot, or wallet unlock
        method (Varial vs LOBSTR). Signing is blocked to avoid wasted fees.
      </div>
    `;
  }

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
                  <span class="num"><strong>#${escapeHtml(d.muxId.toString())}</strong> • ${escapeHtml(formatStroops(d.amount))} ${escapeHtml(d.symbol)} • <code>${escapeHtml(shortStr(d.txHash, 8, 6))}</code></span>
                  <button type="button" class="btn btn-primary btn-compact" data-reconcile-idx="${idx}" ${txBlocked ? "disabled" : ""}>
                    Reconcile
                  </button>
                </div>
              `,
            )
            .join("")}
        </div>
      `
      : `<p class="muted-text">${w.depositsScanned ? "No unattributed CAP-0067 deposits found in recent ledgers." : "Click Scan Deposits after sending XLM or USDC to a W... address."}</p>`;

  const bucketRows = (w.snapshot?.buckets || [])
    .map((b) => {
      const xlm = w.snapshot?.assets?.[0] ? b.balances[w.snapshot.assets[0].sacId] : null;
      const usdc = w.snapshot?.assets?.[1] ? b.balances[w.snapshot.assets[1].sacId] : null;
      return `
        <tr>
          <th scope="row" class="num">#${escapeHtml(b.muxId.toString())}</th>
          <td class="num">${xlm != null ? escapeHtml(formatStroops(xlm)) : "—"} XLM</td>
          <td class="num">${usdc != null ? escapeHtml(formatStroops(usdc)) : "—"} USDC</td>
        </tr>
      `;
    })
    .join("");

  const last6 = w.predictedVaultId.slice(-6).toUpperCase();
  const netTag = w.network === "mainnet" ? "MAINNET" : "TESTNET";
  const expectedLockPhrase = `LOCKDOWN ${netTag} ${last6}`;
  const expectedRecoverPhrase = `RECOVER ${netTag} ${last6}`;

  return `
    ${suiteSummary}

    ${
      !check?.hasOperatorPq44
        ? `
          <div class="step-card">
            <div class="step-card-header">
              <div>
                <span class="step-tag">OPTIONAL • BOUNDED DAILY OPERATOR</span>
                <h3>Register Operator ML-DSA-44 &amp; Spend Caps</h3>
              </div>
              <span class="badge badge-amber">Separate 1-Click Step</span>
            </div>
            <div class="wallet-inline-grid">
              <div class="field-group">
                <label for="wallet-op-xlm-tx">XLM Per-Tx Cap</label>
                <input id="wallet-op-xlm-tx" type="text" value="${escapeHtml(w.opXlmPerTx)}" />
              </div>
              <div class="field-group">
                <label for="wallet-op-xlm-day">XLM 24h Cap</label>
                <input id="wallet-op-xlm-day" type="text" value="${escapeHtml(w.opXlmDaily)}" />
              </div>
              <div class="field-group">
                <label for="wallet-op-usdc-tx">USDC Per-Tx Cap</label>
                <input id="wallet-op-usdc-tx" type="text" value="${escapeHtml(w.opUsdcPerTx)}" />
              </div>
              <div class="field-group">
                <label for="wallet-op-usdc-day">USDC 24h Cap</label>
                <input id="wallet-op-usdc-day" type="text" value="${escapeHtml(w.opUsdcDaily)}" />
              </div>
            </div>
            <div class="btn-cluster">
              <button id="btn-wallet-register-op" type="button" class="btn btn-secondary" ${txBlocked ? "disabled" : ""}>
                ${w.busy === "wallet-register-op" ? "Registering Operator…" : "Register Operator ML-DSA-44 & Caps"}
              </button>
            </div>
          </div>
        `
        : ""
    }

    <div class="wallet-ops-grid">
      <div class="step-card">
        <div class="step-card-header">
          <div>
            <span class="step-tag">INBOUND • CAP-0084 W...</span>
            <h3>Receive &amp; 1-Click SAC Deposit</h3>
          </div>
        </div>
        <div class="qr-row">
          <div class="qr-frame">${qrSvg}</div>
          <div class="qr-meta">
            <div class="field-group">
              <label for="wallet-receive-mux">Sub-Account mux_id</label>
              <input id="wallet-receive-mux" type="text" inputmode="numeric" value="${escapeHtml(muxVal)}" />
            </div>
            <p class="muted-text">
              Raw CAP-0084 <code>W...</code> StrKey — requires Soroban SAC <code>transfer</code>
              (do not paste into legacy classic-payment forms).
            </p>
            <div class="monitor-w-cell">
              <code class="w-full-code">${escapeHtml(activeW)}</code>
              <button type="button" class="btn btn-secondary btn-compact" data-copy-value="${escapeHtml(activeW)}">Copy W...</button>
            </div>
          </div>
        </div>
        <form id="wallet-deposit-form" class="wallet-inline-grid">
          <div class="field-group">
            <label for="wallet-dep-asset">Asset</label>
            <select id="wallet-dep-asset">
              <option value="XLM" ${w.depositAsset === "XLM" ? "selected" : ""}>XLM</option>
              <option value="USDC" ${w.depositAsset === "USDC" ? "selected" : ""}>USDC</option>
            </select>
          </div>
          <div class="field-group">
            <label for="wallet-dep-amount">Amount</label>
            <input id="wallet-dep-amount" type="text" value="${escapeHtml(w.depositAmount)}" />
          </div>
          <div class="field-group field-action">
            <button type="submit" class="btn btn-primary" ${txBlocked ? "disabled" : ""}>
              ${w.busy === "wallet-deposit" ? "Depositing…" : "Deposit from Wallet"}
            </button>
          </div>
        </form>
      </div>

      <div class="step-card">
        <div class="step-card-header">
          <div>
            <span class="step-tag">RECONCILE • CAP-0067</span>
            <h3>Attribute Pending Deposits</h3>
          </div>
          <button id="btn-wallet-scan-deposits" type="button" class="btn btn-secondary btn-compact" ${w.busy ? "disabled" : ""}>
            ${w.busy === "wallet-scan" ? "Scanning…" : "Scan Deposits"}
          </button>
        </div>
        ${pendingHtml}
        <table class="monitor-table compact-buckets">
          <thead>
            <tr>
              <th scope="col">Bucket</th>
              <th scope="col">XLM</th>
              <th scope="col">USDC</th>
            </tr>
          </thead>
          <tbody>${bucketRows || `<tr><td colspan="3" class="muted-text">No buckets loaded.</td></tr>`}</tbody>
        </table>
      </div>
    </div>

    <div class="wallet-ops-grid">
      <div class="step-card">
        <div class="step-card-header">
          <div>
            <span class="step-tag">INTERNAL • ZERO-SAC MOVE</span>
            <h3>Transfer Between Sub-Accounts</h3>
          </div>
        </div>
        <form id="wallet-transfer-form" class="wallet-form-grid">
          <div class="wallet-inline-grid">
            <div class="field-group">
              <label for="wallet-xfer-from">From mux_id</label>
              <input id="wallet-xfer-from" type="text" inputmode="numeric" value="${escapeHtml(w.xferFromMux)}" />
            </div>
            <div class="field-group">
              <label for="wallet-xfer-to">To mux_id</label>
              <input id="wallet-xfer-to" type="text" inputmode="numeric" value="${escapeHtml(w.xferToMux)}" />
            </div>
            <div class="field-group">
              <label for="wallet-xfer-asset">Asset</label>
              <select id="wallet-xfer-asset">
                <option value="XLM" ${w.xferAsset === "XLM" ? "selected" : ""}>XLM</option>
                <option value="USDC" ${w.xferAsset === "USDC" ? "selected" : ""}>USDC</option>
              </select>
            </div>
            <div class="field-group">
              <label for="wallet-xfer-amount">Amount</label>
              <input id="wallet-xfer-amount" type="text" value="${escapeHtml(w.xferAmount)}" />
            </div>
          </div>
          <button type="submit" class="btn btn-secondary" ${txBlocked ? "disabled" : ""}>
            ${w.busy === "wallet-transfer" ? "Transferring…" : "Execute transfer_sub"}
          </button>
        </form>
      </div>

      <div class="step-card">
        <div class="step-card-header">
          <div>
            <span class="step-tag">OUTBOUND • FIPS 204 ML-DSA</span>
            <h3>Withdraw From Sub-Account</h3>
          </div>
        </div>
        <form id="wallet-withdraw-form" class="wallet-form-grid">
          <div class="wallet-inline-grid">
            <div class="field-group">
              <label for="wallet-wd-mux">From mux_id</label>
              <input id="wallet-wd-mux" type="text" inputmode="numeric" value="${escapeHtml(w.wdMux)}" />
            </div>
            <div class="field-group">
              <label for="wallet-wd-asset">Asset</label>
              <select id="wallet-wd-asset">
                <option value="XLM" ${w.wdAsset === "XLM" ? "selected" : ""}>XLM</option>
                <option value="USDC" ${w.wdAsset === "USDC" ? "selected" : ""}>USDC</option>
              </select>
            </div>
            <div class="field-group">
              <label for="wallet-wd-amount">Amount</label>
              <input id="wallet-wd-amount" type="text" value="${escapeHtml(w.wdAmount)}" />
            </div>
            <div class="field-group">
              <label for="wallet-wd-signer">Signer</label>
              <select id="wallet-wd-signer">
                <option value="auto" ${w.wdSigner === "auto" ? "selected" : ""}>Auto (${w.snapshot?.pqOnlyMode ? "ML-DSA-65" : "Hybrid AND"})</option>
                <option value="operator44" ${w.wdSigner === "operator44" ? "selected" : ""} ${!check?.hasOperatorPq44 ? "disabled" : ""}>Operator ML-DSA-44</option>
              </select>
            </div>
          </div>
          <div class="field-group">
            <label for="wallet-wd-to">Destination (G... / M... / C... / W...)</label>
            <input id="wallet-wd-to" type="text" placeholder="${escapeHtml(w.walletAddress)}" value="${escapeHtml(w.wdTo)}" />
          </div>
          <button type="submit" class="btn btn-primary" ${txBlocked ? "disabled" : ""}>
            ${w.busy === "wallet-withdraw" ? "Withdrawing…" : "Sign & Withdraw"}
          </button>
        </form>
      </div>
    </div>

    <div class="step-card danger-zone">
      <div class="step-card-header">
        <div>
          <span class="step-tag">DANGER ZONE • IRREVERSIBLE GUARD</span>
          <h3>Q-Day Lockdown &amp; Emergency ML-DSA-87 Cold Recovery</h3>
        </div>
        <span class="badge badge-crimson">Typed Confirmation Required</span>
      </div>
      <div class="wallet-ops-grid">
        <form id="wallet-lockdown-form" class="wallet-form-grid">
          <div class="field-group">
            <label for="wallet-lockdown-confirm">Type <code>${escapeHtml(expectedLockPhrase)}</code> to permanently disable classical Ed25519 signers</label>
            <input id="wallet-lockdown-confirm" type="text" autocomplete="off" placeholder="${escapeHtml(expectedLockPhrase)}" value="${escapeHtml(w.lockdownConfirm)}" />
          </div>
          <button type="submit" class="btn btn-danger" ${txBlocked || w.snapshot?.pqOnlyMode || w.lockdownConfirm.trim() !== expectedLockPhrase ? "disabled" : ""}>
            ${w.snapshot?.pqOnlyMode ? "Already PQ-Only Locked" : "Activate 1-Tx Q-Day Lockdown"}
          </button>
        </form>

        <form id="wallet-recover-form" class="wallet-form-grid">
          <div class="field-group">
            <label for="wallet-recover-confirm">Type <code>${escapeHtml(expectedRecoverPhrase)}</code> to execute epoch-wiping ML-DSA-87 recovery</label>
            <input id="wallet-recover-confirm" type="text" autocomplete="off" placeholder="${escapeHtml(expectedRecoverPhrase)}" value="${escapeHtml(w.recoverConfirm)}" />
          </div>
          ${
            !s.externalColdHash
              ? `<p class="muted-text">Browser recovery wipes prior-epoch operators, reconcilers, and pending upgrades (<code>epoch → epoch + 1</code>) while keeping the same derived sovereign keys.</p>`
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
