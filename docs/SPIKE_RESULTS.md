# Protocol 30 Live Testnet Spike Results

Measured end-to-end on live Stellar Testnet (`https://soroban-testnet.stellar.org`) on `2026-12-14` via `scripts/testnet-spike.mjs`.

## Deployed Artifacts

| Item | Value |
| --- | --- |
| Vault Contract ID | `CA3X5ELS2M7SJWVPDBZNZQUI4VWM27SYPZPGX6AAPZROUX4HRCOUPLWL` |
| Optimized WASM Size | `32,496` bytes (`wasm32v1-none`) |
| WASM SHA-256 | `0ca7d880385b59482cc1a7035ea25370b7df3095274104ac1e6914fb806f7e33` |
| Deploy Tx Hash | `931cea51bbaebf013ad64ab0ee08a5eab931fe2acffcd99fa6cd3c88bb6f22a3` |
| Native XLM SAC | `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` |
| Classic Testnet `TUSD` SAC | `CDOT3ABZIZ42C43HIVMHMOLDY6T7PKHTTZQYS5POBAPCZKVVD4Y3EW57` |

## Network Reference Limits

Verified from live Mainnet settings (`stellar network settings --network mainnet`):

- Max transaction instructions: `400,000,000`
- Max transaction envelope size: `132,096` bytes
- Max contract binary size: `131,072` bytes

## Live Proof Matrix (7 / 7 Passed)

| Proof | Action & Cryptographic Path | Outcome | Pass-2 Enforcing CPU (`% of 400M`) | Envelope Bytes (`% of 132,096 B`) | Fee Charged (Stroops / XLM) | Live Testnet Tx Hash / Error |
| --- | --- | --- | --- | --- | --- | --- |
| 1a | Passive XLM SAC `transfer` -> `W...` (`mux_id = 1042`) | Confirmed | — | — | — | `8a521e5f7a25a1f4a3dc3cafa042b3def81483e0a0027ae8e5650a3b5908cb1c` |
| 1b | Classic `TUSD` issuer `transfer` -> `W...` (CAP-0067 `mint`) | Confirmed | — | — | — | `298d7502c465fc1a131638a80c494acd7c5f99f973363f05e9141d21e7af0c48` |
| 1c | CAP-0067 Fake-SAC filter + CAP-0088 `closeTimeMs` + `attribute_unallocated` (XLM & TUSD) | Confirmed | — | — | — | XLM `f50dececff6aad9f4a78c90bae61ddf0568c671c6395fdd58ed49546cda8a24a` / TUSD `39677d84969185ae57c39801bc5287bd3e4a701055075a0ff9890f284ea4cbd7` |
| 2 | Hybrid `AND` (`Ed25519` + `ML-DSA-65`) `withdraw_from_sub` via `submitOperations` | Confirmed | `5,835,705` (`1.46%`) | `4,908` (`3.72%`) | `23,044` (`0.0023044`) | `258502c722133cc59f465f82358287098ff12e1bd4e57ba2c768950248a95276` |
| 3 | `[CRIT-02]` Direct external `XLM_SAC.transfer(vault, recipient)` with valid Hybrid key | Rejected (`enforce`) | — | — | — | `Error(Contract, #4)` (`DirectExternalCallForbidden`) |
| 4 | 1-tx Q-Day Lockdown (`activate_pq_only_mode`) via Hybrid `AND` | Confirmed | `5,456,286` (`1.36%`) | `4,236` (`3.21%`) | `16,119` (`0.0016119`) | `0f80770175a8c72fadf8a9f99127cf7057197ef25616d1c57e53d9e4afd00360` |
| 5 | Post-lockdown classical `OperatorEd25519` `withdraw_from_sub` | Rejected (`enforce`) | — | — | — | `Error(Contract, #8)` (`PqOnlyModeActive`) |
| 6a | Post-lockdown `OperatorMlDsa44` XLM `withdraw_from_sub` (first persistent spend window write) | Confirmed | `4,103,329` (`1.03%`) | `4,116` (`3.12%`) | `677,353` (`0.0677353`) | `d216c31677dc735bdaee38dba4e8099ae6ee0fe8de275169667426910dc2f5d2` |
| 6b | Post-lockdown `OperatorMlDsa44` `TUSD` `withdraw_from_sub` (independent token cap) | Confirmed | `4,134,405` (`1.03%`) | `4,160` (`3.15%`) | `677,577` (`0.0677577`) | `707e2387e5a7028d0618342d9ab7c97ee47117defa4b59eaa42584bbee5618b9` |
| 6c | Post-lockdown `OperatorMlDsa44` over `per_tx_cap` | Rejected (`enforce`) | — | — | — | `Error(Contract, #13)` (`PerTxCapExceeded`) |
| 6d | Post-lockdown pure `SovereignMlDsa` (`ML-DSA-65`) `withdraw_from_sub` | Confirmed | `4,963,177` (`1.24%`) | `4,668` (`3.53%`) | `22,258` (`0.0022258`) | `e6814e546cdce63c580eb4d300405f61a9bc072307f94069714bdd26736a5db7` |
| 7 | `81×` hash-committed `ML-DSA-87` `execute_cold_recovery` + epoch `0 -> 1` wipe + old key check | Confirmed / Old key rejected | `6,905,095` (`1.73%`) | `11,852` (`8.97%`) | `5,355,976` (`0.5355976`) | `c86c98a7c5b96b8c6666a4975cecfca163c908a663fd09759785ac28ca3ae199` / Old key: `Error(Contract, #6)` |

Note on fee variance: `Proof 2` (`0.0023044 XLM`), `Proof 4` (`0.0016119 XLM`), and `Proof 6d` (`0.0022258 XLM`) update existing state. `Proof 6a/6b` (`~0.0677 XLM`) and `Proof 7` (`0.5356 XLM`) allocate new persistent storage entries (`OperatorSpend` for each `(epoch, op_id, token)` and the new epoch `Sovereign` `1,952`-byte public key).

## Protocol 30 Feature Verification Notes

- **CAP-0067 Event Parsing & Allowlist Filtering**: Verified both native XLM SAC `"transfer"` events (`topics = ["transfer", from, to, "native"]`) and Classic wrapped `TUSD` SAC `"mint"` events (`topics = ["mint", to, "TUSD:G..."]`) carrying `{ amount, to_muxed_id: 1042 }`, while rejecting spoofed contract IDs with `UNTRUSTED_CONTRACT_ID`.
- **CAP-0088 Millisecond Ledger Header Precision**: Verified against live Testnet ledger `6248414` (`closeTimeMs = 1797265723156`, `hasMillisecondPrecision = true`) decoded from `StellarValueExtSignedMs`.

## Stage-1 Protocol Boundary

`mux204` secures smart-contract treasury authorization inside `__check_auth` using NIST FIPS 204 `ML-DSA` host verification. Stellar outer transaction envelopes and fee-payer gas accounts remain classical Ed25519 at the Layer-1 protocol boundary. A compromised fee-payer can exhaust only its own XLM gas float; it cannot satisfy `__check_auth` or move treasury principal without the required `mux204` sovereign or bounded operator signatures.

This prototype targets `soroban-sdk 30.0.0` (`wasm32v1-none`) and has not undergone a third-party external security audit.
