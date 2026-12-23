# Security Policy & Threat Model

`mux204` is open-source reference software targeting Stellar Protocol 30 (`soroban-sdk 30.0.0`, `wasm32v1-none`), dual-licensed under MIT and Apache-2.0. **Notice:** `mux204` has not undergone a third-party external security audit; treat all crates, SDK modules, and demo tools in this repository as unaudited prototype software.

## Scope

- [`crates/mux204`](crates/mux204) — Protocol 30 smart-account omnibus vault contract (`39,753` B compiled WASM).
- [`crates/mux204-verifier`](crates/mux204-verifier) — Standalone `#![no_std]` FIPS 204 `ML-DSA` verification, `Hybrid AND`, `CAP-0088-safe` cap math, and `CAP-0067` helpers (`#![deny(clippy::unwrap_used)]`).
- [`packages/sdk`](packages/sdk) — `@mux204/sdk` two-pass enforcing simulator, W-address StrKey codec, `CAP-0067` event classifier, and XDR error decoder.
- [`apps/web`](apps/web) — Static browser mux204 Web App supporting both the ephemeral Testnet walkthrough and Zero-Keyfile Browser Wallet Mode (Testnet & Mainnet).

## Protocol 30 Boundary & Outer Fee-Payers

Under Stage 1 of Stellar's post-quantum rollout (Protocol 30 / `CAP-0087`), `ML-DSA` verification runs inside Soroban smart-account `__check_auth`, whereas outer Layer-1 transaction envelopes, fee-payer accounts, asset issuers, and SCP consensus remain classical Ed25519:

- **Fee-Payer Risk Bound:** A compromised Ed25519 fee-payer or relayer can spend only its own small XLM fee float or temporarily withhold relaying. Because `ADDRESS_V2` Soroban authorization binds strictly to the vault contract and nonce rather than the outer `sourceAccount`, any transaction can be re-submitted through a permissionless fee-payer.
- **No Principal Forgery:** An outer fee-payer cannot forge `mux204`'s FIPS 204 `ML-DSA` `__check_auth` signature or move vaulted funds.
- **4-Tier Key Isolation & Stateless Relayer:** Operators can run with zero plaintext vault keys on disk via `scripts/lib/keystore.mjs` (`scrypt` `N=131072, r=8, p=1` + `AES-256-GCM` with AAD bound to `role:network:vaultContractId` and canonical `public` metadata digest), strict role separation (`operator-ml-dsa-44` keystores cannot authorize sovereign actions), offline `ML-DSA-87` root generation (`keygen-cold` + `--cold-recovery-hash`), hardware/off-box Ed25519 support (`--external-ed25519-pubkey`), and the optional least-privilege stateless fee-payer Worker in `examples/gas-relayer/` (which requires a `>= 32`-char Bearer token, finite `timeBounds`, strict `sorobanCredentialsAddress / sorobanCredentialsAddressV2` allowlist targeting `ALLOWED_VAULT_IDS`, rejects `sorobanCredentialsSourceAccount`, empty auth, pre-signed envelopes, FeeBumps, multi-op txs, and fees above cap).

## Enforced On-Chain Invariants

- **Self-Contract Auth Only (`#4 DirectExternalCallForbidden`):** `__check_auth` rejects `Context::CreateContractHostFn` and any external `Context::Contract` call whose target contract is not the vault itself, blocking `SAC.transfer(vault, ...)` bypasses and preserving pool solvency.
- **Mandatory `Hybrid AND` Default & One-Way PQ-Only Mode (`#8 PqOnlyModeActive`):** Fresh vaults enforce both Ed25519 and `ML-DSA-65` (`AND`, never `OR`) for Sovereign actions. Invoking `activate_pq_only_mode` atomically retires all classical Ed25519 sovereigns and operators while keeping bounded `OperatorMlDsa44` signers active.
- **`81×` Hash-Committed Cold Recovery & `O(1)` Epoch Wipe (`#6 InvalidSigner`):** Only the 32-byte SHA-256 digest of the offline `ML-DSA-87` root public key (`2,592` B) sits on-chain (`ColdRecoveryPkHash`). Executing `execute_cold_recovery` verifies the root signature against role context `mux204:v1:cold_recovery` and increments `SignerEpoch`, invalidating all prior epoch keys, operators, reconcilers, and pending upgrades in `O(1)`.
- **7-Day Timelocked Upgrades (`#37 UpgradeTimelocked`):** WASM upgrades require `propose_upgrade` (`604,800s` delay) before `execute_upgrade` and can be disabled irreversibly via `freeze_upgrades`.
- **`CAP-0088-Safe` Persistent Rate Caps (`#13 PerTxCapExceeded`):** Operator per-asset caps (`per_tx_cap`, 24h rolling `daily_cap`, and per-ledger burst totals) live in persistent storage keyed by `(epoch, op_id, gen, token)` and use timestamp rollover math resilient to sub-5-second ledgers.
- **Fail-Closed `CAP-0067` Accounting & Regulated Assets:** Passive W-address deposit attribution verifies trusted SAC contract IDs, excludes self-transfers and failed calls, deduplicates by `sha256(txHash:eventId)`, and enforces `sac.balance(self) - total_allocated >= amount`. Issuer clawbacks are settled monotonically via deficit-bounded `reconcile_clawback`.

## Browser Key Lifecycle (`apps/web`)

The zero-wallet web terminal generates ephemeral Ed25519 and `ML-DSA-44/65/87` keys via browser WebCrypto CSPRNG strictly in volatile memory (`session.keys`), never writes secret keys to `localStorage`, `sessionStorage`, or any backend server, and zeroes seed/secret buffers via `zeroizeSessionKeys` on vault relaunch and `pagehide`. Do not load Mainnet funds into ephemeral browser test keys.

In **Zero-Keyfile Browser Wallet Mode** (Testnet & Mainnet), post-quantum keys are deterministically derived solely in volatile module-closure RAM — zero files on disk, zero secrets in `localStorage`. Two unlock modes are supported:
- **Primary — WebAuthn `PRF` Passkey (zero passphrase):** Combines a wallet signature — Varial/Freighter SEP-0053 `signMessage` or LOBSTR Signer triple-layer unbroadcastable `manageData` (`seq = 0`, `fee = 0`, expired 1970) — with a 32-byte W3C WebAuthn `PRF` (`HMAC-SHA-256`) authenticator output via `HKDF-SHA-256` (`~128`-bit Grover PQ security, phishing-resistant via `rpId` domain pinning). Only the public `credentialId` is cached in `localStorage`. Hardware-bound keys (e.g. YubiKey 5 `hmac-secret`) keep the PRF secret off-cloud; cloud-synced passkeys trade silicon isolation for multi-device convenience and inherit vendor backup security. Because `PRF` is bound to `rpId`, Mainnet vaults should attach an offline `ML-DSA-87` cold recovery hash (`npm run vault:ops -- keygen-cold`) so recovery never depends on domain longevity.
- **Portable Fallback — PQ Passphrase:** Combines the verified wallet signature with a `>= 12`-character user PQ Passphrase stretched via `PBKDF2-SHA-512` (`600,000` iterations) and `HKDF-SHA-256` for bare-Linux / non-PRF devices or cross-domain recovery. Plaintext passphrases are never persisted or echoed into DOM `innerHTML`. Because classical Ed25519 is assumed broken if Ed25519 is compromised, the PQ Passphrase is the sole post-quantum factor in Passphrase mode.

Derived secret buffers are zeroized on explicit lock/disconnect, 5-minute inactivity auto-lock, network/slot/account switch, and unconditional `pagehide`.

## Vulnerability Reporting

Please do **not** open public issues for unpatched vulnerabilities. Report suspected contract, verifier, SDK, or terminal security bugs privately via **GitHub Security Advisories** (`Security` tab -> `Report a vulnerability`) on [`AdamBuzzard/mux204`](https://github.com/AdamBuzzard/mux204).

Please include exact reproduction steps, affected crate/module paths, expected vs. observed contract error codes or XDR traces, and whether any live Testnet/Mainnet deployments are impacted. Confirmed issues affecting frozen bytecode will be triaged and documented transparently alongside updated proofs and advisories.
