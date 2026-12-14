# AGENTS.md — mux204 Workspace Guide

Operational rules for coding agents and maintainers working in `mux204`.

## Architecture & Module Map

- `crates/mux204-verifier`: Pure `#![no_std]` FIPS 204 `ML-DSA`, Hybrid `AND`, CAP-0067 mux-id, and `CAP-0088-safe` sliding/per-ledger cap verification helpers.
- `crates/mux204`: Core Soroban omnibus treasury (`__check_auth`, `W...` accounting, timelocked upgrades, cold recovery, operator generation wipes).
- `packages/sdk`: `@mux204/sdk` browser/Node ESM library + `types/index.d.ts` + `test/sdk.test.mjs`.
- `apps/web`: Zero-wallet Vite terminal serving static assets plus pinned `apps/web/public/mux204.wasm`.
- `scripts/verify-proofs.mjs` & `scripts/testnet-spike.mjs`: Live Stellar Testnet verification and proof scripts.

## Pinned Toolchain

- Rust: `1.93.0` (`rust-toolchain.toml`, target `wasm32v1-none`)
- Stellar CLI: `>= 30.0.1` (`soroban-sdk v30.0.0` mandates `stellar contract build` for spec shaking; raw `cargo build --target wasm32v1-none` exits non-zero without `STELLAR_CLI_VERSION`)
- Node.js: `>= 22.12.0` (required by `@stellar/stellar-sdk@^17.5.0`)

## Mandatory Verification Commands

```bash
cargo test --workspace
cargo clippy --workspace --lib -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic -W clippy::arithmetic_side_effects
cargo clippy --workspace --all-targets -- -D warnings
stellar contract build --package mux204 --meta source_repo=github:AdamBuzzard/mux204
npm run test:sdk
npm run build:web
npm run verify:proofs
```

## Contract & Protocol 30 SDK Invariants

1. **Frozen Contract Scope:** Do not alter `Error` discriminants (`1..=40`), `VaultSignature` tuple ordering, or `DataKey` variants in `crates/mux204/src/types.rs`; `test_xdr_discriminant_freeze_snapshot` enforces XDR parity.
2. **CAP-0084 Storage Key Ban:** Never store serialized `MuxedAddress` (`W...`) keys in persistent storage; always split `(mux_id: u64, token: Address)` into `DataKey::SubBalance`.
3. **Two-Pass Enforcing Simulation (`packages/sdk/src/sim.js`):** Build `signedTx` without Pass 1 `sorobanData` before calling public `server.simulateTransaction(signedTx, undefined, "enforce")`, use `extractContractErrorCode` to unwrap `DiagnosticEvent` XDR `__check_auth` errors, and preserve `txHash` prior to broadcast in `submitOperations`.
4. **CAP-0067 Allowlist Filters (`packages/sdk/src/cap67.js`):** Always filter events via `buildCap67DepositFilters` and fail closed on untrusted SACs (`UNTRUSTED_CONTRACT_ID`).
5. **WASM Parity & No Unwraps:** Keep `apps/web/public/mux204.wasm` synced (`npm run sync:wasm`) and preserve `#![cfg_attr(not(test), deny(clippy::unwrap_used))]`.

## Web Terminal & Browser Policy

- **Browser Support:** Target Baseline Widely Available APIs. Pair progressive enhancements (`focusgroup`, `hidden="until-found"`, `light-dark()`) with lightweight native fallbacks (`apps/web/src/main.js`).
- **Accessibility Floor (WCAG 2.1 AA):** Enforce `>= 0.8125rem` (`13px`) font size, `>= 44px` interactive controls/inputs, `4.5:1` light/dark contrast, `prefers-reduced-motion`, and non-color indicators.

## Security & Privacy Hygiene

- **Ephemeral Keys Only:** Generate signing keys via WebCrypto CSPRNG or `Keypair.random()` in RAM; never log seeds, persist keys, or attach signing material to `window`.
- **No Hardcoded `G...` Literals:** Never commit literal Stellar account public keys in `apps/web/src` or `docs/`; derive canonical dummy accounts via `StrKey.encodeEd25519PublicKey(new Uint8Array(32))`.
- **Protocol 30 Honesty:** Separate isolated host verify (`~2.54M` CPU per CAP-0087 cost model) from full-tx CPU (`~5.19M`), disclose the Ed25519 outer fee-payer boundary, and state explicitly that `mux204` is an unaudited prototype.
