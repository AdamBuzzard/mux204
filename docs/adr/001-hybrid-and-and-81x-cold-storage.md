# ADR-001: Mandatory Hybrid AND Default Custody and 81x Cold Recovery Compression

- **Status**: Accepted and verified on live Stellar Testnet (`2026-12-14`)
- **Context**: Protocol 30 ("Bell") introduces native FIPS 204 `ML-DSA-44/65/87` verification (`CAP-0087`), but NIST post-quantum algorithms carry newer cryptanalytic and side-channel maturity profiles than battle-tested `Ed25519`, while `ML-DSA-87` public keys occupy `2,592` bytes apiece.

## Decision

1. **Mandatory `Hybrid AND` Default Custody (`PqOnlyMode == false`)**:
   - While `PqOnlyMode == false`, `SovereignMlDsa` is rejected (`Error::HybridRequired`) and all sovereign calls require `VaultSignature::Hybrid(ed_pk, ed_sig, pq_pk_hash, pq_sig)`, verifying **both** `Ed25519` and `ML-DSA` before modifying state.
   - Pre-validating PQ key and signature lengths before verifying `Ed25519` ensures malformed PQ payloads fail cheaply, while an attacker must break both schemes to forge sovereign authority pre-lockdown.
   - Daily spend-capped operators use explicit `OperatorScheme::Ed25519` or `OperatorScheme::MlDsa44` variants constrained to single `withdraw_from_sub` contexts (`CAP-0088` timestamp rolling 24h caps).

2. **One-Transaction Q-Day Lockdown (`activate_pq_only_mode`)**:
   - Once triggered by Sovereign `Hybrid` (or `ColdRecoveryWitness`), `PqOnlyMode` flips permanently to `true` (requiring `SovereignCount >= 1`), rejecting all classical `OperatorEd25519` (`Error::PqOnlyModeActive`) and `Hybrid` signatures, requiring pure `SovereignMlDsa` / `OperatorMlDsa44`, and blocking classical-account reconcilers until cleared or replaced by a contract reconciler.

3. **32-Byte Cold Recovery Commitment (`81x` Storage Savings)**:
   - Emergency recovery stores only `sha256(cold_pk)` (`32` bytes in `DataKey::ColdRecoveryPkHash`) instead of a `2,592`-byte `ML-DSA-87` key (`2592 / 32 = 81`).
   - When `execute_cold_recovery` is invoked via `VaultSignature::ColdRecoveryWitness(scheme, raw_pk, pq_sig)`, `__check_auth` restricts the context strictly to `execute_cold_recovery` or `activate_pq_only_mode`, verifies `sha256(raw_pk) == ColdRecoveryPkHash`, verifies the `ML-DSA` signature over `CTX_COLD_RECOVERY`, increments `SignerEpoch` (`O(1)` instant invalidation of all prior sovereign and operator keys), and writes the replacement epoch authority.
   - Routine rotation of `ColdRecoveryPkHash` enforces a 7-day (`604,800`-second) timelock with sovereign cancellation (`propose_cold_rotation` / `cancel_cold_rotation` / `execute_cold_rotation`).

## Measured Verification (`CA3X5ELS2M7SJWVPDBZNZQUI4VWM27SYPZPGX6AAPZROUX4HRCOUPLWL`)

- `Hybrid` withdrawal: `5,835,705` CPU (`1.46%` of `400M`), `4,908` B tx, `23,044` stroops charged.
- `OperatorMlDsa44` withdrawal: `4,103,329`–`4,134,405` CPU (`1.03%`), `4,116`–`4,160` B tx.
- `SovereignMlDsa` (`ML-DSA-65`) post-lockdown withdrawal: `4,963,177` CPU (`1.24%`), `4,668` B tx, `22,258` stroops charged.
- `ML-DSA-87` `execute_cold_recovery`: `6,905,095` CPU (`1.73%`), `11,852` B tx, old epoch-0 signer rejected with `Error(Contract, #6)`.
