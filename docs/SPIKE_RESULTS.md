# Protocol 30 Live Testnet Spike Results (Verified Build)

Measured end-to-end on live Stellar Testnet (`https://soroban-testnet.stellar.org`) on `2026-12-14` via `scripts/testnet-spike.mjs`.

## Deployed Artifacts

| Item | Value |
| --- | --- |
| Vault Contract ID | `CBCEB6UUPGNKZ45XH7MGD5THC45ZFVR4IZE5OYBYK73PZXZ5WRCQEXTS` |
| Contract Version / Meta | `binver = 0.1.0`, `source_repo = github:AdamBuzzard/mux204` |
| Optimized WASM Size | `39,753` bytes (`wasm32v1-none`) |
| WASM SHA-256 | `0e1d36894303d89a38e2acc9c82986593405b23ea84948a08c3932c5fa1242e5` |
| Deploy Tx Hash | `7716f879f8ebf453eeddab18e5a9590e3290d983019226396a38bf8e0b7ef17d` |
| Native XLM SAC | `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` |
| Classic Testnet `TUSD` SAC | `CBWYGDDKPT6AN4GHYWU574QSWCBIXHXWX5KYRIWF2MKSYK55FWRHDATZ` |

## Network Reference Limits & Microbenchmark Context

Verified from live Mainnet settings (`stellar network settings --network mainnet`):

- Max transaction instructions: `400,000,000`
- Max transaction envelope size: `132,096` bytes
- Max contract binary size: `131,072` bytes

**Isolated host crypto vs. full end-to-end transaction cost:** Per Protocol 30's CAP-0087 host cost model, isolated verification (`ml_dsa_65_verify`) executes in ~`2.54M` CPU (`~2.72M` with host `Val` deserialization, vs. `3.00M` for `secp256r1` passkeys). All table values below report **full end-to-end Pass-2 enforcing transaction CPU**, **post-sign broadcast envelope bytes**, and **actual stroops charged on live Testnet** (including WASM load, `__check_auth` validation, persistent storage reads/writes, and SAC `transfer`).

## Live Proof Matrix (Verified Build)

| Proof | Action & Cryptographic Path | Outcome | Full-Tx CPU (`% of 400M`) | Post-Sign Bytes (`% of 132,096 B`) | Fee Charged (Stroops / XLM) | Live Testnet Tx Hash / Error |
| --- | --- | --- | --- | --- | --- | --- |
| 1a | Passive XLM SAC `transfer` -> W-address (`mux_id = 1042`) | Confirmed | — | — | — | `235cfeef76f553c9a0d267c4b1072a0505740e9c292fe51f00d2993ba4b46bee` |
| 1b | Classic `TUSD` issuer `transfer` -> W-address (CAP-0067 `mint`) | Confirmed | — | — | — | `202bf9a6f3fc495489f0c21c45d5db54ea3bb881e8f7c21c2a8bbe057601d1ac` |
| 1c | CAP-0067 Fake-SAC filter + CAP-0088 `closeTimeMs` + `attribute_unallocated` (XLM & TUSD) | Confirmed | — | — | — | XLM `001b3dc988884e73a602188e6c443aaeb86281dbd2c730ab458c738c7a7e38e4` / TUSD `6a1613217ce9e5e683cac0e8e547819a64ebe48fcb7b4d3bf36ac71a25799e29` |
| 2 | Hybrid `AND` (`Ed25519` + `ML-DSA-65`) `withdraw_from_sub` via `submitOperations` | Confirmed | `6,117,853` (`1.53%`) | `4,980` (`3.77%`) | `23,130` (`0.0023130`) | `fff627c0d69fb532b5f38eab484236951539cf3ee63867ad2b4dff4927fbf4a6` |
| 3 | Direct external `XLM_SAC.transfer(vault, recipient)` bypass with valid Hybrid key | Rejected (`enforce`) | — | — | — | `Error(Contract, #4)` (`DirectExternalCallForbidden`) |
| 4a | **Classical `OperatorEd25519` Baseline** `withdraw_from_sub` (first persistent `OperatorSpend` write) | Confirmed | `3,476,270` (`0.87%`) | `1,976` (`1.50%`) | `888,487` (`0.0888487`) | `a266f663e995e91072e1f1708a34188358b3ec27c92c0f57100527c8657730e4` |
| 4b | One-way PQ-only mode (`activate_pq_only_mode`) via Hybrid `AND` | Confirmed | `5,719,331` (`1.43%`) | `4,308` (`3.26%`) | `16,218` (`0.0016218`) | `49f5e133f62e4118886ce4d17f33528fd67d888d5df28ca9e9152f4738be35a7` |
| 5 | Post-lockdown classical `OperatorEd25519` `withdraw_from_sub` | Rejected (`enforce`) | — | — | — | `Error(Contract, #8)` (`PqOnlyModeActive`) |
| 6a | Post-lockdown `OperatorMlDsa44` XLM `withdraw_from_sub` (first persistent `OperatorSpend` write) | Confirmed | `4,468,208` (`1.12%`) | `4,332` (`3.28%`) | `893,921` (`0.0893921`) | `d4af289839c7262334ceba26c4825f6acac9bcf510cf31dfe38312d3c971a020` |
| 6b | Post-lockdown `OperatorMlDsa44` `TUSD` `withdraw_from_sub` (independent token cap) | Confirmed | `4,499,283` (`1.12%`) | `4,376` (`3.31%`) | `894,145` (`0.0894145`) | `ae4cffcb285f68f63bc49c7302bc8962bdd776dbcdb20d012b58fc8b5c83b93a` |
| 6c | Post-lockdown `OperatorMlDsa44` over `per_tx_cap` | Rejected (`enforce`) | — | — | — | `Error(Contract, #13)` (`PerTxCapExceeded`) |
| 6d | Post-lockdown pure `SovereignMlDsa` (`ML-DSA-65`) `withdraw_from_sub` | Confirmed | `5,185,669` (`1.30%`) | `4,740` (`3.59%`) | `22,326` (`0.0022326`) | `c7ca13e4622d1d0b05437e69fb128960a1df476a0ccbd4a9cb9c06e311c97a88` |
| 6e | 7-day timelocked `propose_upgrade` + premature `execute_upgrade` attempt | Proposed / Rejected | — | — | — | `d9a812aebc8bcf59af1fad00c7c029065f81b615c698ec7971c0bf39d06fa2da` / `Error(Contract, #37)` |
| 7 | `81×` hash-committed `ML-DSA-87` `execute_cold_recovery` + epoch `0 -> 1` wipe + old key check | Confirmed / Old key rejected | `7,168,035` (`1.79%`) | `11,924` (`9.03%`) | `5,425,108` (`0.5425108`) | `6ce8686565ceb014b3e0073c96f77f48f152ee8b593e32d9097adc6d7f0ea94a` / Old key: `Error(Contract, #6)` |

### Apples-to-Apples Cryptographic Deltas (Live Testnet)

1. **`OperatorEd25519` vs. `OperatorMlDsa44` (Proof 4a vs. Proof 6a, identical first-write XLM path):**
   - CPU delta: `+991,938` instructions (`3.48M -> 4.47M`, `+0.25%` of the 400M cap).
   - Size delta: `+2,356` bytes (`1,976 B -> 4,332 B`).
   - Fee delta: **`+5,434` stroops (`+0.0005434 XLM`)**. Post-quantum operator signing adds only `+5,434` stroops (`+0.0005434 XLM`) in bandwidth and compute overhead over classical Ed25519.
2. **`SovereignMlDsa(65)` vs. `Hybrid(Ed25519 + ML-DSA-65)` (Proof 6d vs. Proof 2):**
   - Fee delta: `+804` stroops (`0.0022326 -> 0.0023130 XLM`).
3. **`81×` Cold Key Rent Compression (`ColdRecoveryPkHash`):**
   - Keeping the `2,592`-byte `ML-DSA-87` public key off instance storage as a `32`-byte SHA-256 digest reduces idle on-chain key footprint by `81×` (`2,592 B -> 32 B`) until emergency recovery is invoked (`Proof 7`).

Note on fee variance: Proofs `2` (`0.0023130 XLM`), `4b` (`0.0016218 XLM`), and `6d` (`0.0022326 XLM`) update existing state. Proofs `4a` (`0.0888487 XLM`), `6a/6b` (`~0.0894 XLM`), and `7` (`0.5425108 XLM`) create new persistent ledger entries (`OperatorSpend` per `(epoch, op_id, gen, token)` and the new epoch `Sovereign` `1,952`-byte public key).

## Protocol 30 Feature Verification Notes

- **CAP-0067 Event Parsing & Allowlist Filtering**: Verified both native XLM SAC `"transfer"` events (`topics = ["transfer", from, to, "native"]`) and Classic wrapped `TUSD` SAC `"mint"` events (`topics = ["mint", to, "TUSD:<issuer-G-address>"]`) carrying `{ amount, to_muxed_id: 1042 }`, while failing closed on untrusted SACs (`UNTRUSTED_CONTRACT_ID`), failed calls, self-transfers, missing txHash/eventId, and malformed XDR.
- **CAP-0088 Millisecond Ledger Header Precision**: Verified against live Testnet ledger `6249118` (`closeTimeMs = 1797269243169`, `hasMillisecondPrecision = true`), with unit-tested support for both `stellarValueSignedMs` and `stellarValueEmptyTxSetMs`.

## Protocol 30 Boundary (Outer Fee-Payers vs. Contract Authorization)

`mux204` secures smart-contract treasury authorization inside `__check_auth` using NIST FIPS 204 `ML-DSA` host verification. Stellar outer transaction envelopes and fee-payer accounts remain classical Ed25519 at the Layer-1 protocol boundary. A compromised fee-payer can exhaust only its own XLM fee float or temporarily delay relaying (defeated by switching to any permissionless fee-payer, since `ADDRESS_V2` auth binds to `mux204`, not the outer `sourceAccount`); it cannot satisfy `__check_auth` or move treasury principal without the required `mux204` sovereign or bounded operator signatures.

This prototype targets `soroban-sdk 30.0.0` (`wasm32v1-none`) and has not undergone a third-party external security audit.
