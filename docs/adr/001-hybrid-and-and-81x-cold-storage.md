# ADR-001: Mandatory Hybrid AND Default Authorization and 81x Cold Recovery Compression

- **Status**: Accepted and verified on live Stellar Testnet (`2026-12-14`)
- **Context**: Protocol 30 ("Bell") introduces native FIPS 204 `ML-DSA-44/65/87` verification (`CAP-0087`), but NIST post-quantum algorithms carry newer cryptanalytic and side-channel maturity profiles than battle-tested `Ed25519`, while `ML-DSA-87` public keys occupy `2,592` bytes apiece.

## Decision

1. **Mandatory `Hybrid AND` Default Authorization (`PqOnlyMode == false`)**:
   - While `PqOnlyMode == false`, `SovereignMlDsa` is rejected (`Error::HybridRequired`) and all sovereign calls require `VaultSignature::Hybrid(ed_pk, ed_sig, pq_pk_hash, pq_sig)`, verifying **both** `Ed25519` and `ML-DSA` before modifying state.
   - Pre-validating PQ key and signature lengths before verifying `Ed25519` ensures malformed PQ payloads fail cheaply, while an attacker must break both schemes to forge sovereign authority pre-lockdown.
   - Daily spend-capped operators use explicit `OperatorScheme::Ed25519` or `OperatorScheme::MlDsa44` variants constrained to single `withdraw_from_sub` contexts (`CAP-0088-safe` timestamp rolling 24h caps).

2. **One-Transaction PQ-Only Transition (`activate_pq_only_mode`)**:
   - Once triggered by Sovereign `Hybrid` (or `ColdRecoveryWitness`), `PqOnlyMode` flips permanently to `true` (requiring `SovereignCount >= 1`), rejecting all classical `OperatorEd25519` (`Error::PqOnlyModeActive`) and `Hybrid` signatures, requiring pure `SovereignMlDsa` / `OperatorMlDsa44`, and blocking classical-account reconcilers until cleared or replaced by a contract reconciler.

3. **32-Byte Cold Recovery Commitment (`81x` Storage Savings)**:
   - Emergency recovery stores only `sha256(cold_pk)` (`32` bytes in `DataKey::ColdRecoveryPkHash`) instead of a `2,592`-byte `ML-DSA-87` key (`2592 / 32 = 81`).
   - When `execute_cold_recovery` is invoked via `VaultSignature::ColdRecoveryWitness(scheme, raw_pk, pq_sig)`, `__check_auth` restricts the context strictly to `execute_cold_recovery` or `activate_pq_only_mode`, verifies `sha256(raw_pk) == ColdRecoveryPkHash`, verifies the `ML-DSA` signature over `CTX_COLD_RECOVERY`, increments `SignerEpoch` (`O(1)` instant invalidation of all prior sovereign and operator keys), and writes the replacement epoch authority.
   - Routine rotation of `ColdRecoveryPkHash` enforces a 7-day (`604,800`-second) timelock with sovereign cancellation (`propose_cold_rotation` / `cancel_cold_rotation` / `execute_cold_rotation`).

## Measured Verification (`CBCEB6UUPGNKZ45XH7MGD5THC45ZFVR4IZE5OYBYK73PZXZ5WRCQEXTS`)

- `OperatorEd25519` baseline: `3,476,270` CPU (`0.87%` of `400M`), `1,976` B post-sign tx, `888,487` stroops charged (first write).
- `OperatorMlDsa44` withdrawal: `4,468,208`–`4,499,283` CPU (`1.12%`), `4,332`–`4,376` B post-sign tx (`+5,434` stroops / `+0.0005434 XLM` over Ed25519 baseline).
- `SovereignMlDsa` (`ML-DSA-65`) post-lockdown withdrawal: `5,185,669` CPU (`1.30%`), `4,740` B post-sign tx, `22,326` stroops charged (`0.0022326 XLM`).
- `Hybrid` (`Ed25519 + ML-DSA-65`) withdrawal: `6,117,853` CPU (`1.53%`), `4,980` B post-sign tx, `23,130` stroops charged (`0.0023130 XLM`).
- `ML-DSA-87` `execute_cold_recovery`: `7,168,035` CPU (`1.79%`), `11,924` B post-sign tx, old epoch-0 signer rejected with `Error(Contract, #6)`.
