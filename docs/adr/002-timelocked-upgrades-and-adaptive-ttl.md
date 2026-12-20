# ADR-002: Timelocked Upgrades, Monotonic PQ-Only Transition, Operator Generations, and Adaptive TTLs

- **Status**: Accepted and verified on live Stellar Testnet (`2026-12-14`)
- **Context**: An early Day-1 security review of `mux204` identified four systemic treasury risks if deployed unchanged to production: un-timelocked `upgrade()` bypassing cold-key recovery protections, stale `Reconciler` survival / potential lockdown downgrade during recovery, persistent storage archival accelerated by Protocol 30 `CAP-0088` fast ledger speeds, and policy resurrection or multi-entry `per_tx_cap` bursting for delegated operators.

## Decisions

1. **7-Day Timelocked WASM Upgrades & Irreversible `freeze_upgrades()`**:
   - Instant `upgrade()` was removed. Contract upgrades now follow `propose_upgrade(new_wasm_hash)` -> `TIMELOCK_DELAY_SECS` (`604,800`s) -> `execute_upgrade()`, with `cancel_upgrade()` for sovereign response.
   - `execute_cold_recovery()` automatically clears any `PendingUpgrade`, `PendingColdRotation`, and `Reconciler` from instance storage so an attacker compromising hot keys cannot front-run cold recovery with an unvetted upgrade or sub-account misattribution.
   - Institutional deployments requiring immutability can call `freeze_upgrades()`, permanently setting `DataKey::UpgradesFrozen` (`Error::UpgradesFrozen = #38`).

2. **Monotonic PQ-Only Transition & Zero-Key Guards**:
   - Once `PqOnlyMode == true`, `add_sovereign_ed25519` and `set_operator(OperatorScheme::Ed25519, ...)` reject with `Error::PqOnlyModeActive` (`#8`).
   - `execute_cold_recovery()` computes `effective_pq_only = pq_only_mode() || lock_pq_only`, preventing `lock_pq_only = false` from ever downgrading a locked vault back to classical signatures.
   - All 32-byte Ed25519 keys, cold-recovery hashes, and upgrade hashes reject `[0u8; 32]` (`Error::ZeroKeyOrHashNotAllowed = #39`).

3. **O(1) `OperatorGen` Policy Wipe & Per-Ledger Burst Protection**:
   - Calling `revoke_operator(op_id)` removes `Operator(epoch, op_id)` and increments `DataKey::OperatorGen(epoch, op_id)` (`gen -> gen + 1`), invalidating all prior `OperatorPolicy(epoch, op_id, gen, token)` and `OperatorSpend` records in O(1) without iteration. Re-adding the same public key starts cleanly with zero permissions.
   - `SpendWindow` tracks `(last_ledger_seq, spent_in_ledger)` alongside the 24-hour rolling `CAP-0088-safe` timestamp window (`window_start_ts, spent`), blocking atomic multi-entry `BatchCaller` smurfing above `per_tx_cap` within a single ledger.

4. **Adaptive `max_ttl()` Extension & Zero-Balance Cleanup**:
   - Instead of static ledger constants calibrated for 5-second ledgers, `adaptive_ttl()` derives `(target / 2, target)` dynamically from `env.storage().max_ttl().saturating_sub(1)` (`<= 1,036,800` ledgers) so TTL extensions scale properly across CAP-0088 variable close speeds.
   - Instance TTL is extended on every `__check_auth` and state mutation, active signers extend on verification, permissionless helpers cover all keys (`extend_ttl`, `extend_operator_ttl`, `extend_sub_ttl`), and zeroed `SubBalance` / `TotalAllocated` keys are removed to minimize rent bloat.

## Verification

- Verified via 30 Rust workspace tests (27 in `mux204` + 3 in `mux204-verifier`, including stateful `proptest` invariants, isolated/E2E budget metering, XDR discriminant freeze snapshot, timelock upgrade execution on a minimal WASM module, and zero-key rejections), strict Clippy (`-D clippy::unwrap_used -D clippy::expect_used -D clippy::panic -W clippy::arithmetic_side_effects`), and live Testnet execution on contract `CBCEB6UUPGNKZ45XH7MGD5THC45ZFVR4IZE5OYBYK73PZXZ5WRCQEXTS` (`propose_upgrade` tx `d9a812ae...`, premature `execute_upgrade` blocked with `Error(Contract, #37)`, `execute_cold_recovery` wiping `PendingUpgrade` in tx `6ce86865...`).
