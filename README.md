# mux204

**Stellar Protocol 30 omnibus treasury: zero-rent `W...` sub-accounts (`CAP-0084`/`67`) with native NIST FIPS 204 `ML-DSA` authorization (`CAP-0087`) and 1-tx Q-Day Lockdown.**

Isolated `ml_dsa_65_verify` executes in **`~2.54M` Soroban host CPU** (vs. `3.00M` for `secp256r1` passkeys) with a **`+5,434`-stroop (`+0.0005434 XLM`)** live PQ operator delta over Ed25519, letting treasuries support `100k+` users at **`0 XLM` per-sub-account reserve** (vs. `>= 150,000 XLM` locked in `1.5 XLM` per-user `G...` account + 1 trustline reserves). One `< 40 KB` contract (`wasm32v1-none`) enforces FIPS 204 threshold policies inside `__check_auth` while `@mux204/sdk` handles `3.3–7.2 KB` witnesses via two-pass enforcing simulation.

---

## Live Mainnet & Testnet Proofs & Quickstart

| Artifact | Verified Value |
| --- | --- |
| Mainnet Canary Vault (`0` TVL) | [`CDBZIZTRQHT4BGSKD6A3UQPKHGHAZTKBSPCAK3NHDDJT4OVAGTEAO3PB`](https://stellar.expert/explorer/public/contract/CDBZIZTRQHT4BGSKD6A3UQPKHGHAZTKBSPCAK3NHDDJT4OVAGTEAO3PB) (Deploy: [`cbd32144…25d60`](https://stellar.expert/explorer/public/tx/cbd321447a53c3b86d88d806d67271a73ed10bdf0cf2ccff60f839bd09025d60), WASM Upload: [`d26d9673…9215`](https://stellar.expert/explorer/public/tx/d26d967395e34d79fb1603cf13f1ec0a50ea2dd431172885ed74eafd019b9215)) |
| Mainnet Canary Final `ML-DSA-65` Sweep | [`f7706b00…cead`](https://stellar.expert/explorer/public/tx/f7706b00bfdc79e338f174d62cc3d97a1c9af2466727d386238dc174be61cead) (XLM, `0.0022606 XLM`) / [`947c256f…e123`](https://stellar.expert/explorer/public/tx/947c256f0052d5adad22554ed517dcbc9e711030778f43b649664592afede123) (USDC, `0.0022831 XLM`, `0` TVL exact) |
| Vault Contract (`Testnet`) | [`CBCEB6UUPGNKZ45XH7MGD5THC45ZFVR4IZE5OYBYK73PZXZ5WRCQEXTS`](https://stellar.expert/explorer/testnet/contract/CBCEB6UUPGNKZ45XH7MGD5THC45ZFVR4IZE5OYBYK73PZXZ5WRCQEXTS) |
| Deploy Transaction | [`7716f879…ef17d`](https://stellar.expert/explorer/testnet/tx/7716f879f8ebf453eeddab18e5a9590e3290d983019226396a38bf8e0b7ef17d) |
| Sample `W...` (`mux_id = 1042`) | `WBCEB6UUPGNKZ45XH7MGD5THC45ZFVR4IZE5OYBYK73PZXZ5WRCQEAAAAAAAAAAECKWYY` |
| Compiled WASM (`wasm32v1-none`) | `39,753` bytes (`30.3%` of `131,072` B cap) • SHA-256 `0e1d36894303d89a38e2acc9c82986593405b23ea84948a08c3932c5fa1242e5` |

```bash
git clone https://github.com/AdamBuzzard/mux204.git && cd mux204
npm install                 # Requires Node.js >= 22.12 (only Node is needed below unless rebuilding WASM)
npm run verify:proofs       # Verifies on-chain WASM hash, Testnet solvency, CAP-0088 clock, & 13 txs (deploy + 12 proofs)
npm run test:sdk            # Runs offline @mux204/sdk + FIPS 204 cross-test unit suite
npm run typecheck:sdk       # Checks strict NodeNext TypeScript definitions against @mux204/sdk
cargo test --workspace      # Optional: runs Rust contract unit + proptest invariant suite (Rust 1.93.0)
npm run dev:web             # Starts the local Zero-Wallet Q-Day Treasury Terminal (http://localhost:4173)
```

---

## Target Users & Drop-In Usage

- **Who integrates `mux204`:** Stellar anchors, OTC desks, exchanges, payout apps, and DAO treasuries migrating from classic `G...`/`M...` omnibus accounts onto Protocol 30 `C...` smart-contract vaults without paying per-customer XLM account + trustline reserves (`100k` per-user `G...` accounts lock `>= 150k XLM`; `mux204` sub-accounts lock `0 XLM`).
- **Why Protocol 30:** Native `CAP-0087` `ML-DSA` host verification runs inside Soroban smart accounts today, and `CAP-0084` `W...` StrKeys restore zero-rent deposit multiplexing directly onto `C...` contracts.

```js
import {
  CTX_SOVEREIGN,
  encodeMuxedContractAddress,
  encodeSovereignMlDsaSig,
  parseCap67DepositEvents,
  prepareAndSignPqTransaction,
  signMlDsa,
} from "@mux204/sdk";

const depositAddr = encodeMuxedContractAddress(VAULT_ID, 1042n); // Zero-rent W... invoice/deposit address
const inbound = await parseCap67DepositEvents(rpcEvents, { vaultContractId: VAULT_ID, allowedSacIds: [XLM_SAC_ID] });
const prepared = await prepareAndSignPqTransaction({
  server, tx, vaultContractId: VAULT_ID, networkPassphrase, feePayerKeypair,
  signPayload: (hash32) =>
    // Post-lockdown (pq_only_mode = true); fresh Hybrid vaults use encodeHybridSig(...) (#9 HybridRequired)
    encodeSovereignMlDsaSig(pqPkHash, signMlDsa("MlDsa65", hash32, pqSecretKey, CTX_SOVEREIGN)),
});
```

### Adopt Modularly

Every primitive in `mux204` is independently reusable across Protocol 30 teams:

| Component | Standalone Capability | Target Builders |
| --- | --- | --- |
| [`crates/mux204-verifier`](crates/mux204-verifier) | `#![no_std]` FIPS 204 `ML-DSA` host verification, `Hybrid AND` combinator, and `CAP-0088-safe` rate-cap math | Custom Soroban wallets, multisigs, and DAO vaults |
| [`packages/sdk`](packages/sdk) | `@mux204/sdk` two-pass enforcing simulation, `DiagnosticEvent` XDR unwrapper, `W...` StrKey + `CAP-0067`/`88` helpers, and Draft SEP-43 `submitOperations` | Anchors, indexers, and Stellar Wallets Kit integrators |
| [`docs/adr/`](docs/adr) & [`SECURITY.md`](SECURITY.md) | 1-tx Q-Day Lockdown, `81x` hash-compressed cold recovery, `O(1)` epoch/gen wipes, and adaptive `max_ttl()` patterns | Protocol 30 security engineers and institutional auditors |

---

## Architecture

```mermaid
flowchart LR
  IN["Deposit into W... (CAP-0084)<br/>SAC transfer or issuer mint"] --> EV["CAP-0067 Event Filter &<br/>Trusted-SAC Allowlist"]
  EV -->|"sha256(txHash:eventId)"| ATTR["attribute_unallocated()<br/>Enforces sac.balance - total_allocated >= amount"]
  ATTR --> SUB["Persistent SubBalance(mux_id, token)<br/>Zero sub-account receive rent"]

  CALL["Application / CLI / Browser<br/>Draft SEP-43 submitOperations()"] --> SIM["@mux204/sdk Two-Pass Simulation<br/>1: record -> Sign ML-DSA -> 2: enforce"]
  SIM --> AUTH["Mux204::__check_auth"]
  AUTH -->|"Hybrid / PQ-Only"| SOV["Sovereign (Ed25519+ML-DSA-65 or ML-DSA-65)<br/>& 81x Hash-Committed ML-DSA-87 Cold Recovery"]
  AUTH -->|"Daily Ops"| OP["Operator (ML-DSA-44 / Ed25519 pre-lockdown)<br/>CAP-0088-safe 24h + Per-Ledger Caps & O(1) Wipe"]
  SOV --> PAY["withdraw_from_sub() -> External G/M/C/W"]
  OP --> PAY
```

1. **Sub-Account Multiplexing (`CAP-0084` + `CAP-0067`):** External senders pay `W...` addresses (`0xB0` + 32B contract hash + 8B big-endian `mux_id` + CRC16) via standard SAC `transfer` or classic issuer `mint`. Attribution requires allowlisted SAC events and strict on-chain solvency (`sac.balance(self) - total_allocated >= amount`).
2. **Mandatory Hybrid Authorization -> 1-Tx Q-Day Lockdown:** Vaults initialize with `Hybrid AND` (`Ed25519 + ML-DSA-65`) so neither a pre-audit PQ bug nor classical compromise alone can move funds. One monotonic call (`activate_pq_only_mode`) retires all classical Ed25519 sovereigns and operators in one transaction.
3. **`81×` Compressed Cold Recovery (`ColdRecoveryPkHash`):** An offline `ML-DSA-87` root public key (`2,592` B) is stored on-chain solely as a `32` B SHA-256 commitment until emergency execution, cutting idle key footprint by `81×` (`2,592 B -> 32 B`). `execute_cold_recovery` increments `SignerEpoch` (`O(1)` wipe of hot keys, reconcilers, and pending upgrades).
4. **7-Day Timelocked Upgrades & Governance:** Contract WASM upgrades require `propose_upgrade` (`604,800s` delay) before `execute_upgrade` (`#37 UpgradeTimelocked` prior to maturity) and can be permanently disabled via `freeze_upgrades`.
5. **Two-Pass Enforcing Simulation (`@mux204/sdk`):** Pass 1 records auth entries and ledger height; Pass 2 runs `simulateTransaction(signedTx, undefined, "enforce")` through real WASM `__check_auth` ML-DSA verification before fee assembly without subtracting inclusion headroom. Draft SEP-43 `submitOperations` computes and returns `txHash` prior to broadcast so RPC timeouts never double-spend.

---

## Live Protocol 30 Metering (Testnet)

> **Headline Benchmark:** Per Protocol 30's `CAP-0087` host cost model, isolated `ml_dsa_65_verify` executes in **`~2.54M` CPU** (`~2.72M` with `Val` deserialization, vs. `3.00M` for `secp256r1` passkeys), and a full end-to-end `Hybrid AND` (`Ed25519 + ML-DSA-65`) payout uses **just `1.53%`** of Soroban's `400,000,000` CPU limit (`23,130` stroops / `0.0023130 XLM`).

All rows below measure **full end-to-end Pass-2 enforcing transactions** (`400,000,000` CPU / `132,096` byte caps):

| Proof | Action & Cryptographic Path | Outcome | Full-Tx CPU (`% cap`) | Post-Sign Bytes (`% cap`) | Fee Charged (Stroops / XLM) | Live Tx / Error |
| --- | --- | --- | --- | --- | --- | --- |
| `1a–1c` | Passive `W...` XLM transfer + `TUSD` mint + CAP-0067 & CAP-0088 attribution | Confirmed | — | — | — | [`235cfeef…`](https://stellar.expert/explorer/testnet/tx/235cfeef76f553c9a0d267c4b1072a0505740e9c292fe51f00d2993ba4b46bee) / [`202bf9a6…`](https://stellar.expert/explorer/testnet/tx/202bf9a6f3fc495489f0c21c45d5db54ea3bb881e8f7c21c2a8bbe057601d1ac) |
| `2` | Hybrid `AND` (`Ed25519 + ML-DSA-65`) via `submitOperations` | Confirmed | `6,117,853` (`1.53%`) | `4,980` (`3.77%`) | `23,130` (`0.0023130`) | [`fff627c0…`](https://stellar.expert/explorer/testnet/tx/fff627c0d69fb532b5f38eab484236951539cf3ee63867ad2b4dff4927fbf4a6) |
| `3` | Direct external `SAC.transfer(vault, ...)` bypass | Blocked | — | — | — | `Error(Contract, #4)` `DirectExternalCallForbidden` |
| `4a` | **Classical `OperatorEd25519` Baseline** (first `OperatorSpend` write) | Confirmed | `3,476,270` (`0.87%`) | `1,976` (`1.50%`) | `888,487` (`0.0888487`) | [`a266f663…`](https://stellar.expert/explorer/testnet/tx/a266f663e995e91072e1f1708a34188358b3ec27c92c0f57100527c8657730e4) |
| `4b` | 1-Tx Q-Day Lockdown (`activate_pq_only_mode`) | Confirmed | `5,719,331` (`1.43%`) | `4,308` (`3.26%`) | `16,218` (`0.0016218`) | [`49f5e133…`](https://stellar.expert/explorer/testnet/tx/49f5e133f62e4118886ce4d17f33528fd67d888d5df28ca9e9152f4738be35a7) |
| `5` | Post-lockdown classical `OperatorEd25519` | Blocked | — | — | — | `Error(Contract, #8)` `PqOnlyModeActive` |
| `6a` | **Post-lockdown `OperatorMlDsa44` XLM** (first `OperatorSpend` write) | Confirmed | `4,468,208` (`1.12%`) | `4,332` (`3.28%`) | `893,921` (`0.0893921`) | [`d4af2898…`](https://stellar.expert/explorer/testnet/tx/d4af289839c7262334ceba26c4825f6acac9bcf510cf31dfe38312d3c971a020) |
| `6b` | Post-lockdown `OperatorMlDsa44` `TUSD` | Confirmed | `4,499,283` (`1.12%`) | `4,376` (`3.31%`) | `894,145` (`0.0894145`) | [`ae4cffcb…`](https://stellar.expert/explorer/testnet/tx/ae4cffcb285f68f63bc49c7302bc8962bdd776dbcdb20d012b58fc8b5c83b93a) |
| `6c` | `OperatorMlDsa44` above `per_tx_cap` | Blocked | — | — | — | `Error(Contract, #13)` `PerTxCapExceeded` |
| `6d` | Pure `SovereignMlDsa(ML-DSA-65)` withdrawal | Confirmed | `5,185,669` (`1.30%`) | `4,740` (`3.59%`) | `22,326` (`0.0022326`) | [`c7ca13e4…`](https://stellar.expert/explorer/testnet/tx/c7ca13e4622d1d0b05437e69fb128960a1df476a0ccbd4a9cb9c06e311c97a88) |
| `6e` | 7-day `propose_upgrade` + premature `execute_upgrade` | Proposed / Blocked | — | — | — | [`d9a812ae…`](https://stellar.expert/explorer/testnet/tx/d9a812aebc8bcf59af1fad00c7c029065f81b615c698ec7971c0bf39d06fa2da) / `#37` |
| `7` | `81x` compressed `ML-DSA-87` `execute_cold_recovery` + `epoch 0->1` | Confirmed / Old Blocked | `7,168,035` (`1.79%`) | `11,924` (`9.03%`) | `5,425,108` (`0.5425108`) | [`6ce86865…`](https://stellar.expert/explorer/testnet/tx/6ce8686565ceb014b3e0073c96f77f48f152ee8b593e32d9097adc6d7f0ea94a) / `#6` |

- **Fee Variance Note:** Proofs `4a`, `6a`, `6b`, and `7` allocate new persistent ledger entries (`OperatorSpend` / rotated `1,952`-byte epoch sovereign), accounting for one-time rent fees, whereas state-updating transactions (`2`, `4b`, `6d`) cost `0.0016–0.0023 XLM`. Comparing identical first-write paths (`#4a` vs `#6a`), post-quantum `OperatorMlDsa44` adds only **`+991,938` CPU (`+0.25%`)** and **`+5,434` stroops (`+0.0005434 XLM`)** over classical `OperatorEd25519`.

---

## Workspace Structure

| Path | Role |
| --- | --- |
| [`crates/mux204-verifier`](crates/mux204-verifier) | Standalone `no_std` FIPS 204 `ML-DSA` verifier, Hybrid `AND` combinator, `CAP-0088-safe` sliding/per-ledger cap math, & context guards (`#![deny(clippy::unwrap_used)]`). |
| [`crates/mux204`](crates/mux204) | Core Protocol 30 omnibus treasury contract (`39,753` B compiled WASM), XDR freeze snapshot & `proptest` stateful model. |
| [`packages/sdk`](packages/sdk) | `@mux204/sdk`: two-pass enforcing simulator, `DiagnosticEvent` XDR error unwrapper, `ML-DSA` keygen/signing, `W...` CAP-0067 allowlist filters, CAP-0088 ms clock decoder, Draft SEP-43 `submitOperations`, & TypeScript definitions. |
| [`apps/web`](apps/web) | Zero-wallet Vite SPA (`Q-Day Treasury Terminal` + 3-mode read-only Mainnet/Testnet Vault Monitor) running ephemeral in-browser `ML-DSA-44/65/87` signing against Stellar Testnet. |

### Read-Only Vault Monitor & Local Operator CLI

- **Web Monitor (`apps/web`):** Switch between `Testnet Proof (Pinned)`, `Mainnet Canary`, and `Inspect Any Vault (Mainnet / Testnet)` to query `pq_only_mode`, `signer_epoch`, on-chain WASM hash, TTL ledgers, `CAP-0088` ms clocks, solvency invariants, unallocated balances, and `W...` sub-account buckets with zero wallet extensions. Any vault view is bookmarkable via query parameters (`?mode=inspect&network=mainnet&vault=C...&mux=1042,2001`). Mainnet browser views remain strictly read-only.
- **Local Operator CLI (`scripts/vault-ops.mjs`):** Run `npm run vault:ops -- --help` for role-separated encrypted keyfile operations (`status`, `w-address`, `reconcile`, `transfer-sub`, `withdraw`, `set-operator`, `extend-ttl`, `keygen-cold`, `seal`, and gated `lockdown`). Keystores live outside the repository using `scrypt` + `AES-256-GCM` (`mux204-keystore-v1`, POSIX mode `0600`), read-only commands require zero passphrase, and secret buffers are zeroized in memory before exit.
- **4-Tier Production Key Isolation & Stateless Gas Relayer (`examples/gas-relayer/`):** Separate the outer Ed25519 gas float (optional Cloudflare Worker relayer that rejects `SOURCE_ACCOUNT` Soroban auth, non-allowlisted contracts, FeeBumps, and fees above cap), daily capped `OperatorMlDsa44` keystore, `Hybrid AND` sovereign keystore (or hardware Ed25519 pubkey via `--external-ed25519-pubkey`), and air-gapped `ML-DSA-87` cold recovery root (`npm run vault:ops -- keygen-cold`, passing only the 32-byte SHA-256 commitment via `--cold-recovery-hash`). Run `npm run test:ops` to execute the keystore and relayer security test suite.

---

## Threat Model & Protocol 30 Boundary

- **Outer Fee-Payer Boundary:** Stellar Layer-1 transaction envelopes and fee-payer accounts remain classical Ed25519 under Protocol 30. **A compromised Ed25519 fee-payer/relayer can spend only its small XLM gas float or temporarily delay relaying (bypassed by submitting through any permissionless fee-payer, since `ADDRESS_V2` auth binds to `mux204`, not the outer `sourceAccount`) — it cannot forge `mux204`'s FIPS 204 `ML-DSA` `__check_auth` signature or move treasury principal.**
- **Self-Contract Auth Only (`#4 DirectExternalCallForbidden`):** `__check_auth` restricts invocations strictly to `mux204`'s own contract address, blocking direct external `SAC.transfer(vault, ...)` or sub-contract calls that bypass sub-account accounting.
- **Fail-Closed CAP-0067 & Regulated Assets:** Passive deposit attribution rejects unallowlisted SAC contracts (`UNTRUSTED_CONTRACT_ID`), failed calls, self-transfers, missing `txHash`/`eventId`, and out-of-range mux IDs, while `reconcile_clawback` settles regulated-asset issuer clawbacks bounded by actual pool deficit (`total_allocated - sac.balance`).
- **Prototype Status:** `mux204` targets `soroban-sdk 30.0.0` (`wasm32v1-none`) and has **not** undergone a third-party external security audit. See [`SECURITY.md`](SECURITY.md) for the full threat model and vulnerability disclosure process.

---

## Design Records & License

- Security Policy & Threat Model: [`SECURITY.md`](SECURITY.md)
- Telemetry & Proof Matrix: [`docs/SPIKE_RESULTS.md`](docs/SPIKE_RESULTS.md)
- ADR-001: [`Hybrid AND & 81x Compressed Cold Storage`](docs/adr/001-hybrid-and-and-81x-cold-storage.md)
- ADR-002: [`Timelocked Upgrades, Epoch Wipe & Adaptive TTLs`](docs/adr/002-timelocked-upgrades-and-adaptive-ttl.md)
- ADR-003: [`Two-Pass Enforcing Simulation & CAP-0067/CAP-0088 Tooling`](docs/adr/003-two-pass-enforcing-simulation.md)

Dual-licensed under [MIT](./LICENSE-MIT) or [Apache-2.0](./LICENSE-APACHE).
