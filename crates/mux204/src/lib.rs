#![no_std]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! `mux204`: Protocol 30 ("Bell") post-quantum (FIPS 204 ML-DSA) omnibus smart-contract treasury.
//!
//! Combines unlimited zero-rent `W...` virtual sub-accounts (`CAP-0084` + `CAP-0067`)
//! with FIPS 204 `ML-DSA-44/65/87` (`CAP-0087`) Hybrid AND authorization, 1-tx Q-Day
//! Lockdown, 81x compressed cold recovery, and CAP-0088 persistent operator caps.

mod types;

#[cfg(test)]
mod test;

use mux204_verifier::{
    cap88::check_and_advance_window,
    hybrid::{verify_cold_recovery_witness, verify_hybrid_and},
    mldsa::{
        context_bytes, validate_pk_len, verify_ml_dsa, PqScheme, CTX_COLD_RECOVERY, CTX_OPERATOR,
        CTX_SOVEREIGN, ML_DSA_44_PK_LEN,
    },
};
use soroban_sdk::{
    auth::{Context, ContractContext, CustomAccountInterface},
    contract, contractimpl, contractmeta,
    crypto::Hash,
    token, Address, Bytes, BytesN, ContractExecutable, Env, Executable, MuxedAddress, Symbol,
    TryFromVal, Vec,
};

pub use types::{
    ClawbackReconciledEvent, ColdRecoveryEvent, DataKey, Error, MuxDepositEvent, OperatorKey,
    OperatorPolicy, OperatorScheme, PendingColdRotation, PendingUpgrade, PqLockdownEvent,
    PqSignerRecord, SpendWindow, SubReallocatedEvent, SubTransferEvent, SubWithdrawEvent,
    UnallocatedAttributedEvent, UnallocatedSweepEvent, UpgradeCancelledEvent,
    UpgradeExecutedEvent, UpgradeProposedEvent, UpgradesFrozenEvent, VaultSignature,
};

contractmeta!(key = "binver", val = env!("CARGO_PKG_VERSION"));
contractmeta!(
    key = "desc",
    val = "Protocol 30 omnibus treasury: CAP-0084 W... sub-accounts and CAP-0087 FIPS 204 ML-DSA"
);

const TIMELOCK_DELAY_SECS: u64 = 604_800; // 7 days
const TARGET_TTL_LEDGERS: u32 = 1_036_800;

#[contract]
pub struct Mux204;

#[contractimpl]
impl Mux204 {
    /// Initializes the omnibus treasury with mandatory Hybrid AND custody (`Ed25519 + ML-DSA`)
    /// and a 32-byte SHA-256 commitment to an emergency cold recovery key.
    pub fn __constructor(
        env: Env,
        init_ed_pk: BytesN<32>,
        init_pq_scheme: PqScheme,
        init_pq_pk: Bytes,
        cold_recovery_hash: BytesN<32>,
        reconciler: Option<Address>,
    ) -> Result<(), Error> {
        if env.storage().instance().has(&DataKey::Initialized) {
            return Err(Error::AlreadyInitialized);
        }
        require_non_zero_32(&init_ed_pk)?;
        require_non_zero_32(&cold_recovery_hash)?;
        validate_pk_len(init_pq_scheme, &init_pq_pk)?;

        let now = env.ledger().timestamp();
        let pq_hash = env.crypto().sha256(&init_pq_pk).to_bytes();

        let inst = env.storage().instance();
        inst.set(&DataKey::Initialized, &true);
        inst.set(&DataKey::PqOnlyMode, &false);
        inst.set(&DataKey::SignerEpoch, &0_u64);
        inst.set(&DataKey::SovereignCount, &1_u32);
        inst.set(&DataKey::ClassicalCount, &1_u32);
        inst.set(&DataKey::ColdRecoveryPkHash, &cold_recovery_hash);
        inst.set(&DataKey::UpgradesFrozen, &false);
        if let Some(rec) = reconciler {
            inst.set(&DataKey::Reconciler, &rec);
        }
        bump_instance(&env);

        set_persistent(
            &env,
            &DataKey::Sovereign(0, pq_hash),
            &PqSignerRecord {
                scheme: init_pq_scheme,
                pub_key: init_pq_pk,
                added_at: now,
            },
        );
        set_persistent(&env, &DataKey::ClassicalSovereign(0, init_ed_pk), &true);
        Ok(())
    }

    /// Atomic SAC deposit into a `W...` virtual sub-account.
    ///
    /// Passes the un-muxed contract address to `SAC.transfer` so passive `CAP-0067`
    /// reconciliation (`attribute_unallocated`) can never double-count atomic deposits.
    pub fn deposit_muxed(
        env: Env,
        from: Address,
        to: MuxedAddress,
        token: Address,
        amount: i128,
    ) -> Result<(), Error> {
        require_initialized(&env)?;
        bump_instance(&env);

        let self_addr = env.current_contract_address();
        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        if from == self_addr {
            return Err(Error::InvalidDeposit);
        }
        if to.address() != self_addr {
            return Err(Error::InvalidMuxTarget);
        }
        let mux_id = to.id().ok_or(Error::MissingMuxId)?;
        require_sac(&token)?;

        from.require_auth();

        let sac = token::Client::new(&env, &token);
        let bal_before = sac.balance(&self_addr);
        sac.transfer(&from, &self_addr, &amount);
        let bal_after = sac.balance(&self_addr);
        let received = bal_after
            .checked_sub(bal_before)
            .ok_or(Error::FeeOnTransferNotSupported)?;
        if received != amount {
            return Err(Error::FeeOnTransferNotSupported);
        }

        credit_sub_account(&env, mux_id, &token, received)?;
        MuxDepositEvent {
            from,
            token,
            mux_id,
            amount: received,
        }
        .publish(&env);
        Ok(())
    }

    /// Attributes passive external `W...` SAC transfers (`CAP-0067`) under a strict
    /// on-chain solvency invariant (`sac.balance(self) - total_allocated >= amount`).
    pub fn attribute_unallocated(
        env: Env,
        token: Address,
        mux_id: u64,
        amount: i128,
        ref_hash: BytesN<32>,
    ) -> Result<(), Error> {
        require_initialized(&env)?;
        bump_instance(&env);
        let self_addr = env.current_contract_address();

        if let Some(rec) = env
            .storage()
            .instance()
            .get::<_, Address>(&DataKey::Reconciler)
        {
            let pq_only: bool = env
                .storage()
                .instance()
                .get(&DataKey::PqOnlyMode)
                .unwrap_or(false);
            if pq_only && !matches!(rec.executable(), Some(Executable::Wasm(_))) {
                return Err(Error::ReconcilerBlockedInPqMode);
            }
            rec.require_auth();
        } else {
            self_addr.require_auth();
        }

        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        require_sac(&token)?;

        let ref_key = DataKey::AttributedRef(ref_hash.clone());
        if env.storage().persistent().has(&ref_key) {
            return Err(Error::AlreadyAttributed);
        }

        let sac_bal = token::Client::new(&env, &token).balance(&self_addr);
        let allocated = read_total_allocated(&env, &token);
        let unallocated = sac_bal
            .checked_sub(allocated)
            .ok_or(Error::InsolventPool)?;
        if unallocated < amount {
            return Err(Error::InsolventPool);
        }

        set_persistent(&env, &ref_key, &true);
        credit_sub_account(&env, mux_id, &token, amount)?;
        UnallocatedAttributedEvent {
            token,
            mux_id,
            amount,
            ref_hash,
        }
        .publish(&env);
        Ok(())
    }

    /// Withdraws tokens from `mux_id` to an external `G...`, `M...`, `C...`, or `W...` destination.
    pub fn withdraw_from_sub(
        env: Env,
        mux_id: u64,
        token: Address,
        to: MuxedAddress,
        amount: i128,
    ) -> Result<(), Error> {
        let self_addr = env.current_contract_address();
        self_addr.require_auth();
        require_initialized(&env)?;
        bump_instance(&env);

        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        if to.address() == self_addr {
            return Err(Error::SelfTransferNotAllowed);
        }
        require_sac(&token)?;

        debit_sub_account(&env, mux_id, &token, amount)?;
        token::Client::new(&env, &token).transfer(&self_addr, &to, &amount);

        SubWithdrawEvent {
            token,
            mux_id,
            to,
            amount,
        }
        .publish(&env);
        Ok(())
    }

    /// Internal ledger transfer between virtual sub-accounts without moving SAC custody.
    pub fn transfer_sub(
        env: Env,
        from_mux_id: u64,
        to_mux_id: u64,
        token: Address,
        amount: i128,
    ) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        require_initialized(&env)?;
        bump_instance(&env);
        move_sub_balance(&env, from_mux_id, to_mux_id, &token, amount)?;

        SubTransferEvent {
            token,
            from_mux_id,
            to_mux_id,
            amount,
        }
        .publish(&env);
        Ok(())
    }

    /// Sweeps unallocated pool surplus (`sac.balance - TotalAllocated`) under Sovereign auth.
    pub fn sweep_unallocated(
        env: Env,
        token: Address,
        to: MuxedAddress,
        amount: i128,
    ) -> Result<(), Error> {
        let self_addr = env.current_contract_address();
        self_addr.require_auth();
        require_initialized(&env)?;
        bump_instance(&env);

        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        if to.address() == self_addr {
            return Err(Error::SelfTransferNotAllowed);
        }
        require_sac(&token)?;

        let sac = token::Client::new(&env, &token);
        let unallocated = sac
            .balance(&self_addr)
            .checked_sub(read_total_allocated(&env, &token))
            .ok_or(Error::InsolventPool)?;
        if unallocated < amount {
            return Err(Error::InsolventPool);
        }

        sac.transfer(&self_addr, &to, &amount);
        UnallocatedSweepEvent { token, to, amount }.publish(&env);
        Ok(())
    }

    /// Reallocates attributed sub-account balance under Sovereign auth.
    pub fn reallocate_sub(
        env: Env,
        from_mux_id: u64,
        to_mux_id: u64,
        token: Address,
        amount: i128,
    ) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        require_initialized(&env)?;
        bump_instance(&env);
        move_sub_balance(&env, from_mux_id, to_mux_id, &token, amount)?;

        SubReallocatedEvent {
            token,
            from_mux_id,
            to_mux_id,
            amount,
        }
        .publish(&env);
        Ok(())
    }

    /// Reconciles an external regulated-asset issuer clawback bounded strictly by the on-chain deficit.
    pub fn reconcile_clawback(
        env: Env,
        token: Address,
        mux_id: u64,
        amount: i128,
    ) -> Result<(), Error> {
        let self_addr = env.current_contract_address();
        self_addr.require_auth();
        require_initialized(&env)?;
        bump_instance(&env);

        if amount <= 0 {
            return Err(Error::InvalidAmount);
        }
        require_sac(&token)?;

        let sac_bal = token::Client::new(&env, &token).balance(&self_addr);
        let allocated = read_total_allocated(&env, &token);
        let deficit = allocated.saturating_sub(sac_bal);
        if amount > deficit {
            return Err(Error::InvalidClawbackReconcile);
        }

        debit_sub_account(&env, mux_id, &token, amount)?;
        ClawbackReconciledEvent {
            token,
            mux_id,
            amount,
        }
        .publish(&env);
        Ok(())
    }

    /// Adds a post-quantum Sovereign signer in persistent storage (keyed by `sha256(pq_pk)`).
    pub fn add_sovereign_pq(
        env: Env,
        scheme: PqScheme,
        pq_pk: Bytes,
    ) -> Result<BytesN<32>, Error> {
        env.current_contract_address().require_auth();
        require_initialized(&env)?;
        bump_instance(&env);
        validate_pk_len(scheme, &pq_pk)?;

        let epoch = read_epoch(&env);
        let pk_hash = env.crypto().sha256(&pq_pk).to_bytes();
        let key = DataKey::Sovereign(epoch, pk_hash.clone());
        if !env.storage().persistent().has(&key) {
            let count: u32 = env
                .storage()
                .instance()
                .get(&DataKey::SovereignCount)
                .unwrap_or(0);
            let next = count.checked_add(1).ok_or(Error::Overflow)?;
            env.storage().instance().set(&DataKey::SovereignCount, &next);
        }
        set_persistent(
            &env,
            &key,
            &PqSignerRecord {
                scheme,
                pub_key: pq_pk,
                added_at: env.ledger().timestamp(),
            },
        );
        Ok(pk_hash)
    }

    /// Removes a post-quantum Sovereign signer while preventing self-lockout.
    pub fn remove_sovereign_pq(env: Env, pq_pk_hash: BytesN<32>) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        require_initialized(&env)?;
        bump_instance(&env);

        let epoch = read_epoch(&env);
        let key = DataKey::Sovereign(epoch, pq_pk_hash);
        if !env.storage().persistent().has(&key) {
            return Err(Error::InvalidSigner);
        }
        let count: u32 = env
            .storage()
            .instance()
            .get(&DataKey::SovereignCount)
            .unwrap_or(0);
        if count <= 1 {
            return Err(Error::CannotRemoveLastSovereign);
        }

        env.storage().persistent().remove(&key);
        env.storage()
            .instance()
            .set(&DataKey::SovereignCount, &count.saturating_sub(1));
        Ok(())
    }

    /// Adds a classical Ed25519 co-signer for Hybrid AND authorization (blocked post-lockdown).
    pub fn add_sovereign_ed25519(env: Env, ed_pk: BytesN<32>) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        require_initialized(&env)?;
        bump_instance(&env);

        if Mux204::pq_only_mode(env.clone()) {
            return Err(Error::PqOnlyModeActive);
        }
        require_non_zero_32(&ed_pk)?;

        let epoch = read_epoch(&env);
        let key = DataKey::ClassicalSovereign(epoch, ed_pk);
        if !env.storage().persistent().has(&key) {
            let count: u32 = env
                .storage()
                .instance()
                .get(&DataKey::ClassicalCount)
                .unwrap_or(0);
            let next = count.checked_add(1).ok_or(Error::Overflow)?;
            env.storage().instance().set(&DataKey::ClassicalCount, &next);
        }
        set_persistent(&env, &key, &true);
        Ok(())
    }

    /// Removes a classical Ed25519 co-signer, protecting Hybrid mode from self-lockout.
    pub fn remove_sovereign_ed25519(env: Env, ed_pk: BytesN<32>) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        require_initialized(&env)?;
        bump_instance(&env);

        let epoch = read_epoch(&env);
        let key = DataKey::ClassicalSovereign(epoch, ed_pk);
        if !env.storage().persistent().has(&key) {
            return Err(Error::InvalidSigner);
        }
        let pq_only = Mux204::pq_only_mode(env.clone());
        let count: u32 = env
            .storage()
            .instance()
            .get(&DataKey::ClassicalCount)
            .unwrap_or(0);
        if !pq_only && count <= 1 {
            return Err(Error::CannotRemoveLastSovereign);
        }

        env.storage().persistent().remove(&key);
        env.storage()
            .instance()
            .set(&DataKey::ClassicalCount, &count.saturating_sub(1));
        Ok(())
    }

    /// Registers a daily operator key (`Ed25519` or `MlDsa44`) and returns `op_id = sha256(pub_key)`.
    pub fn set_operator(
        env: Env,
        scheme: OperatorScheme,
        pub_key: Bytes,
    ) -> Result<BytesN<32>, Error> {
        env.current_contract_address().require_auth();
        require_initialized(&env)?;
        bump_instance(&env);

        match scheme {
            OperatorScheme::Ed25519 => {
                if Mux204::pq_only_mode(env.clone()) {
                    return Err(Error::PqOnlyModeActive);
                }
                let pk32 = BytesN::<32>::try_from(&pub_key).map_err(|_| Error::InvalidKeyLength)?;
                require_non_zero_32(&pk32)?;
            }
            OperatorScheme::MlDsa44 => {
                if pub_key.len() != ML_DSA_44_PK_LEN {
                    return Err(Error::InvalidKeyLength);
                }
            }
        }

        let epoch = read_epoch(&env);
        let op_id = env.crypto().sha256(&pub_key).to_bytes();
        set_persistent(
            &env,
            &DataKey::Operator(epoch, op_id.clone()),
            &OperatorKey { scheme, pub_key },
        );
        Ok(op_id)
    }

    /// Revokes an operator and increments its generation counter (`O(1)` policy/spend wipe).
    pub fn revoke_operator(env: Env, op_id: BytesN<32>) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        require_initialized(&env)?;
        bump_instance(&env);

        let epoch = read_epoch(&env);
        env.storage()
            .persistent()
            .remove(&DataKey::Operator(epoch, op_id.clone()));
        let next_gen = read_operator_gen(&env, epoch, &op_id)
            .checked_add(1)
            .ok_or(Error::Overflow)?;
        set_persistent(&env, &DataKey::OperatorGen(epoch, op_id), &next_gen);
        Ok(())
    }

    /// Configures per-token per-ledger and 24-hour CAP-0088 timestamp limits for an operator.
    pub fn set_operator_policy(
        env: Env,
        op_id: BytesN<32>,
        token: Address,
        per_tx_cap: i128,
        daily_cap: i128,
        valid_until_ts: u64,
    ) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        require_initialized(&env)?;
        bump_instance(&env);

        if per_tx_cap < 0 || daily_cap < 0 {
            return Err(Error::InvalidAmount);
        }
        if per_tx_cap > daily_cap {
            return Err(Error::InvalidCapRange);
        }
        require_sac(&token)?;

        let epoch = read_epoch(&env);
        if !env
            .storage()
            .persistent()
            .has(&DataKey::Operator(epoch, op_id.clone()))
        {
            return Err(Error::InvalidSigner);
        }

        let gen = read_operator_gen(&env, epoch, &op_id);
        set_persistent(
            &env,
            &DataKey::OperatorPolicy(epoch, op_id, gen, token),
            &OperatorPolicy {
                per_tx_cap,
                daily_cap,
                valid_until_ts,
            },
        );
        Ok(())
    }

    /// Removes a specific token allowance from an active operator.
    pub fn remove_operator_policy(
        env: Env,
        op_id: BytesN<32>,
        token: Address,
    ) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        require_initialized(&env)?;
        bump_instance(&env);

        let epoch = read_epoch(&env);
        let gen = read_operator_gen(&env, epoch, &op_id);
        env.storage()
            .persistent()
            .remove(&DataKey::OperatorPolicy(epoch, op_id, gen, token));
        Ok(())
    }

    /// Sets or clears the non-withdrawing `Reconciler` account for passive `W...` attributions.
    pub fn set_reconciler(env: Env, reconciler: Option<Address>) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        require_initialized(&env)?;
        bump_instance(&env);

        let inst = env.storage().instance();
        match reconciler {
            Some(addr) => inst.set(&DataKey::Reconciler, &addr),
            None => inst.remove(&DataKey::Reconciler),
        }
        Ok(())
    }

    /// Engages irreversible Q-Day Lockdown in one transaction, retiring classical Ed25519 signers.
    pub fn activate_pq_only_mode(env: Env) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        require_initialized(&env)?;
        bump_instance(&env);

        let count: u32 = env
            .storage()
            .instance()
            .get(&DataKey::SovereignCount)
            .unwrap_or(0);
        if count == 0 {
            return Err(Error::SovereignRequired);
        }

        env.storage().instance().set(&DataKey::PqOnlyMode, &true);

        PqLockdownEvent {
            epoch: read_epoch(&env),
            timestamp: env.ledger().timestamp(),
        }
        .publish(&env);
        Ok(())
    }

    /// Initiates a 7-day timelocked rotation of `ColdRecoveryPkHash`.
    pub fn propose_cold_rotation(env: Env, new_hash: BytesN<32>) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        require_initialized(&env)?;
        bump_instance(&env);
        require_non_zero_32(&new_hash)?;

        let execute_after_ts = env
            .ledger()
            .timestamp()
            .saturating_add(TIMELOCK_DELAY_SECS);
        env.storage().instance().set(
            &DataKey::PendingColdRotation,
            &PendingColdRotation {
                new_hash,
                execute_after_ts,
            },
        );
        Ok(())
    }

    /// Finalizes a cold recovery hash rotation once the 7-day timelock has elapsed.
    pub fn execute_cold_rotation(env: Env) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        require_initialized(&env)?;
        bump_instance(&env);

        let inst = env.storage().instance();
        let pending: PendingColdRotation = inst
            .get(&DataKey::PendingColdRotation)
            .ok_or(Error::ColdRotationNotPending)?;
        if env.ledger().timestamp() < pending.execute_after_ts {
            return Err(Error::ColdRotationTimelocked);
        }

        inst.set(&DataKey::ColdRecoveryPkHash, &pending.new_hash);
        inst.remove(&DataKey::PendingColdRotation);
        Ok(())
    }

    /// Cancels a pending cold recovery hash rotation under Sovereign auth.
    pub fn cancel_cold_rotation(env: Env) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        require_initialized(&env)?;
        bump_instance(&env);

        env.storage()
            .instance()
            .remove(&DataKey::PendingColdRotation);
        Ok(())
    }

    /// Emergency cold recovery: increments `SignerEpoch` (O(1) wipe of all hot signers & reconcilers),
    /// clears pending upgrades/rotations, preserves monotonic Q-Day lockdown, and installs fresh authority.
    pub fn execute_cold_recovery(
        env: Env,
        new_ed_pk: Option<BytesN<32>>,
        new_pq_scheme: PqScheme,
        new_pq_pk: Bytes,
        new_cold_hash: Option<BytesN<32>>,
        lock_pq_only: bool,
    ) -> Result<BytesN<32>, Error> {
        env.current_contract_address().require_auth();
        require_initialized(&env)?;
        bump_instance(&env);
        validate_pk_len(new_pq_scheme, &new_pq_pk)?;

        let effective_pq_only = Mux204::pq_only_mode(env.clone()) || lock_pq_only;
        if effective_pq_only && new_ed_pk.is_some() {
            return Err(Error::PqOnlyModeActive);
        }
        if !effective_pq_only && new_ed_pk.is_none() {
            return Err(Error::SovereignRequired);
        }
        if let Some(ref ed) = new_ed_pk {
            require_non_zero_32(ed)?;
        }
        if let Some(ref hash) = new_cold_hash {
            require_non_zero_32(hash)?;
        }

        let new_epoch = read_epoch(&env).checked_add(1).ok_or(Error::Overflow)?;
        let now = env.ledger().timestamp();
        let pq_hash = env.crypto().sha256(&new_pq_pk).to_bytes();

        let inst = env.storage().instance();
        inst.set(&DataKey::SignerEpoch, &new_epoch);
        inst.set(&DataKey::SovereignCount, &1_u32);
        inst.set(&DataKey::PqOnlyMode, &effective_pq_only);
        inst.remove(&DataKey::PendingColdRotation);
        inst.remove(&DataKey::PendingUpgrade);
        inst.remove(&DataKey::Reconciler);
        if let Some(hash) = new_cold_hash {
            inst.set(&DataKey::ColdRecoveryPkHash, &hash);
        }

        set_persistent(
            &env,
            &DataKey::Sovereign(new_epoch, pq_hash.clone()),
            &PqSignerRecord {
                scheme: new_pq_scheme,
                pub_key: new_pq_pk,
                added_at: now,
            },
        );
        if let Some(ed) = new_ed_pk {
            inst.set(&DataKey::ClassicalCount, &1_u32);
            set_persistent(&env, &DataKey::ClassicalSovereign(new_epoch, ed), &true);
        } else {
            inst.set(&DataKey::ClassicalCount, &0_u32);
        }

        ColdRecoveryEvent {
            new_epoch,
            pq_only: effective_pq_only,
            timestamp: now,
        }
        .publish(&env);
        Ok(pq_hash)
    }

    /// Proposes a 7-day timelocked contract WASM upgrade (mirrors cold-rotation watchtower safety).
    pub fn propose_upgrade(env: Env, new_wasm_hash: BytesN<32>) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        require_initialized(&env)?;
        bump_instance(&env);

        if Mux204::upgrades_frozen(env.clone()) {
            return Err(Error::UpgradesFrozen);
        }
        require_non_zero_32(&new_wasm_hash)?;

        let execute_after_ts = env
            .ledger()
            .timestamp()
            .saturating_add(TIMELOCK_DELAY_SECS);
        env.storage().instance().set(
            &DataKey::PendingUpgrade,
            &PendingUpgrade {
                new_wasm_hash: new_wasm_hash.clone(),
                execute_after_ts,
            },
        );
        UpgradeProposedEvent {
            new_wasm_hash,
            execute_after_ts,
        }
        .publish(&env);
        Ok(())
    }

    /// Executes a proposed WASM upgrade after the 7-day timelock has elapsed.
    pub fn execute_upgrade(env: Env) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        require_initialized(&env)?;
        bump_instance(&env);

        if Mux204::upgrades_frozen(env.clone()) {
            return Err(Error::UpgradesFrozen);
        }
        let inst = env.storage().instance();
        let pending: PendingUpgrade = inst
            .get(&DataKey::PendingUpgrade)
            .ok_or(Error::UpgradeNotPending)?;
        let now = env.ledger().timestamp();
        if now < pending.execute_after_ts {
            return Err(Error::UpgradeTimelocked);
        }

        inst.remove(&DataKey::PendingUpgrade);
        env.deployer()
            .update_current_contract(ContractExecutable::Wasm(pending.new_wasm_hash.clone()));
        UpgradeExecutedEvent {
            new_wasm_hash: pending.new_wasm_hash,
            timestamp: now,
        }
        .publish(&env);
        Ok(())
    }

    /// Cancels a pending WASM upgrade under Sovereign auth.
    pub fn cancel_upgrade(env: Env) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        require_initialized(&env)?;
        bump_instance(&env);

        env.storage().instance().remove(&DataKey::PendingUpgrade);
        UpgradeCancelledEvent {
            timestamp: env.ledger().timestamp(),
        }
        .publish(&env);
        Ok(())
    }

    /// Permanently freezes WASM upgrades for immutable institutional vaults.
    pub fn freeze_upgrades(env: Env) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        require_initialized(&env)?;
        bump_instance(&env);

        let inst = env.storage().instance();
        inst.set(&DataKey::UpgradesFrozen, &true);
        inst.remove(&DataKey::PendingUpgrade);
        UpgradesFrozenEvent {
            timestamp: env.ledger().timestamp(),
        }
        .publish(&env);
        Ok(())
    }

    /// Permissionlessly extends instance TTL plus listed Sovereign & TotalAllocated entries.
    pub fn extend_ttl(
        env: Env,
        pq_key_ids: Vec<BytesN<32>>,
        ed_keys: Vec<BytesN<32>>,
        tokens: Vec<Address>,
    ) {
        if !env.storage().instance().has(&DataKey::Initialized) {
            return;
        }
        bump_instance(&env);
        let epoch = read_epoch(&env);

        for pk_hash in pq_key_ids.iter() {
            bump_persistent(&env, &DataKey::Sovereign(epoch, pk_hash));
        }
        for ed_pk in ed_keys.iter() {
            bump_persistent(&env, &DataKey::ClassicalSovereign(epoch, ed_pk));
        }
        for tok in tokens.iter() {
            bump_persistent(&env, &DataKey::TotalAllocated(tok));
        }
    }

    /// Permissionlessly extends persistent TTLs for an operator, its generation, policies, and spend windows.
    pub fn extend_operator_ttl(env: Env, op_id: BytesN<32>, tokens: Vec<Address>) {
        if !env.storage().instance().has(&DataKey::Initialized) {
            return;
        }
        bump_instance(&env);
        let epoch = read_epoch(&env);
        let gen = read_operator_gen(&env, epoch, &op_id);

        bump_persistent(&env, &DataKey::Operator(epoch, op_id.clone()));
        bump_persistent(&env, &DataKey::OperatorGen(epoch, op_id.clone()));
        for tok in tokens.iter() {
            bump_persistent(
                &env,
                &DataKey::OperatorPolicy(epoch, op_id.clone(), gen, tok.clone()),
            );
            bump_persistent(&env, &DataKey::OperatorSpend(epoch, op_id.clone(), gen, tok));
        }
    }

    /// Permissionlessly extends persistent TTLs for a `W...` virtual sub-account across listed tokens.
    pub fn extend_sub_ttl(env: Env, mux_id: u64, tokens: Vec<Address>) {
        if !env.storage().instance().has(&DataKey::Initialized) {
            return;
        }
        bump_instance(&env);
        for tok in tokens.iter() {
            bump_persistent(&env, &DataKey::SubBalance(mux_id, tok));
        }
    }

    // ── Pure Read-Only Views (never mutate storage or extend TTLs) ──

    pub fn sub_balance(env: Env, mux_id: u64, token: Address) -> i128 {
        env.storage()
            .persistent()
            .get(&DataKey::SubBalance(mux_id, token))
            .unwrap_or(0)
    }

    pub fn total_allocated(env: Env, token: Address) -> i128 {
        read_total_allocated(&env, &token)
    }

    pub fn unallocated_balance(env: Env, token: Address) -> i128 {
        let sac_bal = token::Client::new(&env, &token).balance(&env.current_contract_address());
        sac_bal.saturating_sub(read_total_allocated(&env, &token))
    }

    pub fn pq_only_mode(env: Env) -> bool {
        env.storage()
            .instance()
            .get(&DataKey::PqOnlyMode)
            .unwrap_or(false)
    }

    pub fn upgrades_frozen(env: Env) -> bool {
        env.storage()
            .instance()
            .get(&DataKey::UpgradesFrozen)
            .unwrap_or(false)
    }

    pub fn signer_epoch(env: Env) -> u64 {
        read_epoch(&env)
    }

    pub fn sovereign_count(env: Env) -> u32 {
        env.storage()
            .instance()
            .get(&DataKey::SovereignCount)
            .unwrap_or(0)
    }

    pub fn operator_spent(env: Env, op_id: BytesN<32>, token: Address) -> SpendWindow {
        let epoch = read_epoch(&env);
        let gen = read_operator_gen(&env, epoch, &op_id);
        env.storage()
            .persistent()
            .get(&DataKey::OperatorSpend(epoch, op_id, gen, token))
            .unwrap_or(SpendWindow {
                window_start_ts: 0,
                spent: 0,
                last_ledger_seq: 0,
                spent_in_ledger: 0,
            })
    }

    pub fn is_attributed(env: Env, ref_hash: BytesN<32>) -> bool {
        env.storage()
            .persistent()
            .has(&DataKey::AttributedRef(ref_hash))
    }
}

#[contractimpl]
impl CustomAccountInterface for Mux204 {
    type Signature = VaultSignature;
    type Error = Error;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        signature: Self::Signature,
        auth_contexts: Vec<Context>,
    ) -> Result<(), Self::Error> {
        require_initialized(&env)?;
        bump_instance(&env);
        let self_addr = env.current_contract_address();

        // Strict self-contract-only authorization blocks direct SAC.transfer/approve/burn
        // and any CreateContract host call that could bypass pool solvency.
        let contexts = extract_self_contract_contexts(&self_addr, &auth_contexts)?;
        if contexts.is_empty() {
            return Err(Error::UnauthorizedContext);
        }

        let pq_only = Mux204::pq_only_mode(env.clone());
        let epoch = read_epoch(&env);

        match signature {
            VaultSignature::OperatorEd25519(op_id, ed_sig) => {
                if pq_only {
                    return Err(Error::PqOnlyModeActive);
                }
                check_operator_auth(
                    &env,
                    &self_addr,
                    epoch,
                    op_id,
                    &contexts,
                    &signature_payload,
                    OperatorScheme::Ed25519,
                    Some(&ed_sig),
                    None,
                )
            }
            VaultSignature::OperatorMlDsa44(op_id, pq_sig) => check_operator_auth(
                &env,
                &self_addr,
                epoch,
                op_id,
                &contexts,
                &signature_payload,
                OperatorScheme::MlDsa44,
                None,
                Some(&pq_sig),
            ),
            VaultSignature::SovereignMlDsa(pq_pk_hash, pq_sig) => {
                if !pq_only {
                    return Err(Error::HybridRequired);
                }
                check_sovereign_contexts(&env, &contexts)?;
                let key = DataKey::Sovereign(epoch, pq_pk_hash);
                let signer: PqSignerRecord = env
                    .storage()
                    .persistent()
                    .get(&key)
                    .ok_or(Error::InvalidSigner)?;
                let ctx = context_bytes(&env, CTX_SOVEREIGN)?;
                let msg: Bytes = signature_payload.to_bytes().into();
                verify_ml_dsa(&env, signer.scheme, &signer.pub_key, &msg, &pq_sig, &ctx)?;
                bump_persistent(&env, &key);
                Ok(())
            }
            VaultSignature::Hybrid(ed_pk, ed_sig, pq_pk_hash, pq_sig) => {
                if pq_only {
                    return Err(Error::PqOnlyModeActive);
                }
                check_sovereign_contexts(&env, &contexts)?;
                let ed_key = DataKey::ClassicalSovereign(epoch, ed_pk.clone());
                let ed_ok: bool = env.storage().persistent().get(&ed_key).unwrap_or(false);
                if !ed_ok {
                    return Err(Error::InvalidSigner);
                }
                let pq_key = DataKey::Sovereign(epoch, pq_pk_hash);
                let signer: PqSignerRecord = env
                    .storage()
                    .persistent()
                    .get(&pq_key)
                    .ok_or(Error::InvalidSigner)?;
                let ctx = context_bytes(&env, CTX_SOVEREIGN)?;
                verify_hybrid_and(
                    &env,
                    &ed_pk,
                    &ed_sig,
                    signer.scheme,
                    &signer.pub_key,
                    &pq_sig,
                    &signature_payload,
                    &ctx,
                )?;
                bump_persistent(&env, &ed_key);
                bump_persistent(&env, &pq_key);
                Ok(())
            }
            VaultSignature::ColdRecoveryWitness(scheme, raw_pk, pq_sig) => {
                if contexts.len() != 1 {
                    return Err(Error::UnauthorizedContext);
                }
                let first_ctx = contexts.get(0).ok_or(Error::UnauthorizedContext)?;
                if first_ctx.fn_name != Symbol::new(&env, "execute_cold_recovery")
                    && first_ctx.fn_name != Symbol::new(&env, "activate_pq_only_mode")
                {
                    return Err(Error::UnauthorizedContext);
                }
                let expected_hash: BytesN<32> = env
                    .storage()
                    .instance()
                    .get(&DataKey::ColdRecoveryPkHash)
                    .ok_or(Error::NotInitialized)?;
                let ctx = context_bytes(&env, CTX_COLD_RECOVERY)?;
                verify_cold_recovery_witness(
                    &env,
                    &expected_hash,
                    scheme,
                    &raw_pk,
                    &pq_sig,
                    &signature_payload,
                    &ctx,
                )?;
                Ok(())
            }
        }
    }
}

// ── Internal Helpers ──

fn require_initialized(env: &Env) -> Result<(), Error> {
    if !env.storage().instance().has(&DataKey::Initialized) {
        return Err(Error::NotInitialized);
    }
    Ok(())
}

fn require_sac(token: &Address) -> Result<(), Error> {
    if !matches!(token.executable(), Some(Executable::StellarAsset)) {
        return Err(Error::UnsupportedToken);
    }
    Ok(())
}

fn require_non_zero_32(bytes: &BytesN<32>) -> Result<(), Error> {
    if bytes.to_array() == [0u8; 32] {
        return Err(Error::ZeroKeyOrHashNotAllowed);
    }
    Ok(())
}

fn read_epoch(env: &Env) -> u64 {
    env.storage()
        .instance()
        .get(&DataKey::SignerEpoch)
        .unwrap_or(0)
}

fn read_operator_gen(env: &Env, epoch: u64, op_id: &BytesN<32>) -> u32 {
    env.storage()
        .persistent()
        .get(&DataKey::OperatorGen(epoch, op_id.clone()))
        .unwrap_or(0)
}

fn read_total_allocated(env: &Env, token: &Address) -> i128 {
    env.storage()
        .persistent()
        .get(&DataKey::TotalAllocated(token.clone()))
        .unwrap_or(0)
}

fn adaptive_ttl(env: &Env) -> Option<(u32, u32)> {
    let max_ext = env.storage().max_ttl().saturating_sub(1);
    if max_ext == 0 {
        return None;
    }
    let target = TARGET_TTL_LEDGERS.min(max_ext);
    Some((target / 2, target))
}

fn bump_instance(env: &Env) {
    if let Some((threshold, extend_to)) = adaptive_ttl(env) {
        env.storage().instance().extend_ttl(threshold, extend_to);
    }
}

fn set_persistent<V: soroban_sdk::IntoVal<Env, soroban_sdk::Val>>(
    env: &Env,
    key: &DataKey,
    val: &V,
) {
    let pers = env.storage().persistent();
    pers.set(key, val);
    if let Some((threshold, extend_to)) = adaptive_ttl(env) {
        pers.extend_ttl(key, threshold, extend_to);
    }
}

fn bump_persistent(env: &Env, key: &DataKey) {
    let pers = env.storage().persistent();
    if pers.has(key) {
        if let Some((threshold, extend_to)) = adaptive_ttl(env) {
            pers.extend_ttl(key, threshold, extend_to);
        }
    }
}

fn credit_sub_account(env: &Env, mux_id: u64, token: &Address, amount: i128) -> Result<(), Error> {
    let sub_key = DataKey::SubBalance(mux_id, token.clone());
    let prev_sub: i128 = env.storage().persistent().get(&sub_key).unwrap_or(0);
    let next_sub = prev_sub.checked_add(amount).ok_or(Error::Overflow)?;

    let total_key = DataKey::TotalAllocated(token.clone());
    let prev_total: i128 = env.storage().persistent().get(&total_key).unwrap_or(0);
    let next_total = prev_total.checked_add(amount).ok_or(Error::Overflow)?;

    set_persistent(env, &sub_key, &next_sub);
    set_persistent(env, &total_key, &next_total);
    Ok(())
}

fn debit_sub_account(env: &Env, mux_id: u64, token: &Address, amount: i128) -> Result<(), Error> {
    let sub_key = DataKey::SubBalance(mux_id, token.clone());
    let prev_sub: i128 = env.storage().persistent().get(&sub_key).unwrap_or(0);
    if prev_sub < amount {
        return Err(Error::InsufficientSubBalance);
    }

    let total_key = DataKey::TotalAllocated(token.clone());
    let prev_total: i128 = env.storage().persistent().get(&total_key).unwrap_or(0);
    if prev_total < amount {
        return Err(Error::InsolventPool);
    }

    let next_sub = prev_sub
        .checked_sub(amount)
        .ok_or(Error::InsufficientSubBalance)?;
    if next_sub == 0 {
        env.storage().persistent().remove(&sub_key);
    } else {
        set_persistent(env, &sub_key, &next_sub);
    }

    let next_total = prev_total
        .checked_sub(amount)
        .ok_or(Error::InsolventPool)?;
    if next_total == 0 {
        env.storage().persistent().remove(&total_key);
    } else {
        set_persistent(env, &total_key, &next_total);
    }
    Ok(())
}

fn move_sub_balance(
    env: &Env,
    from_mux_id: u64,
    to_mux_id: u64,
    token: &Address,
    amount: i128,
) -> Result<(), Error> {
    if amount <= 0 {
        return Err(Error::InvalidAmount);
    }
    if from_mux_id == to_mux_id {
        return Err(Error::SameSubAccount);
    }
    require_sac(token)?;

    let from_key = DataKey::SubBalance(from_mux_id, token.clone());
    let from_bal: i128 = env.storage().persistent().get(&from_key).unwrap_or(0);
    if from_bal < amount {
        return Err(Error::InsufficientSubBalance);
    }

    let to_key = DataKey::SubBalance(to_mux_id, token.clone());
    let to_bal: i128 = env.storage().persistent().get(&to_key).unwrap_or(0);
    let new_to = to_bal.checked_add(amount).ok_or(Error::Overflow)?;

    let next_from = from_bal
        .checked_sub(amount)
        .ok_or(Error::InsufficientSubBalance)?;
    if next_from == 0 {
        env.storage().persistent().remove(&from_key);
    } else {
        set_persistent(env, &from_key, &next_from);
    }
    set_persistent(env, &to_key, &new_to);
    Ok(())
}

fn extract_self_contract_contexts(
    self_addr: &Address,
    auth_contexts: &Vec<Context>,
) -> Result<Vec<ContractContext>, Error> {
    let env = auth_contexts.env().clone();
    let mut out = Vec::new(&env);
    for ctx in auth_contexts.iter() {
        match ctx {
            Context::Contract(c) => {
                if &c.contract != self_addr {
                    return Err(Error::DirectExternalCallForbidden);
                }
                out.push_back(c);
            }
            Context::CreateContractHostFn(_) | Context::CreateContractWithCtorHostFn(_) => {
                return Err(Error::DirectExternalCallForbidden);
            }
        }
    }
    Ok(out)
}

fn check_sovereign_contexts(env: &Env, contexts: &Vec<ContractContext>) -> Result<(), Error> {
    let allowed = [
        Symbol::new(env, "withdraw_from_sub"),
        Symbol::new(env, "transfer_sub"),
        Symbol::new(env, "sweep_unallocated"),
        Symbol::new(env, "attribute_unallocated"),
        Symbol::new(env, "reallocate_sub"),
        Symbol::new(env, "reconcile_clawback"),
        Symbol::new(env, "add_sovereign_pq"),
        Symbol::new(env, "remove_sovereign_pq"),
        Symbol::new(env, "add_sovereign_ed25519"),
        Symbol::new(env, "remove_sovereign_ed25519"),
        Symbol::new(env, "set_operator"),
        Symbol::new(env, "revoke_operator"),
        Symbol::new(env, "set_operator_policy"),
        Symbol::new(env, "remove_operator_policy"),
        Symbol::new(env, "set_reconciler"),
        Symbol::new(env, "activate_pq_only_mode"),
        Symbol::new(env, "propose_cold_rotation"),
        Symbol::new(env, "execute_cold_rotation"),
        Symbol::new(env, "cancel_cold_rotation"),
        Symbol::new(env, "propose_upgrade"),
        Symbol::new(env, "execute_upgrade"),
        Symbol::new(env, "cancel_upgrade"),
        Symbol::new(env, "freeze_upgrades"),
    ];
    for c in contexts.iter() {
        if !allowed.contains(&c.fn_name) {
            return Err(Error::UnauthorizedContext);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn check_operator_auth(
    env: &Env,
    self_addr: &Address,
    epoch: u64,
    op_id: BytesN<32>,
    contexts: &Vec<ContractContext>,
    payload: &Hash<32>,
    expected_scheme: OperatorScheme,
    ed_sig: Option<&BytesN<64>>,
    pq_sig: Option<&Bytes>,
) -> Result<(), Error> {
    if contexts.len() != 1 {
        return Err(Error::MultiContextForbiddenForOperator);
    }
    let c = contexts.get(0).ok_or(Error::UnauthorizedContext)?;
    if c.fn_name != Symbol::new(env, "withdraw_from_sub") || c.args.len() != 4 {
        return Err(Error::UnauthorizedContext);
    }

    let op_key_storage = DataKey::Operator(epoch, op_id.clone());
    let op_key: OperatorKey = env
        .storage()
        .persistent()
        .get(&op_key_storage)
        .ok_or(Error::InvalidSigner)?;
    if op_key.scheme != expected_scheme {
        return Err(Error::InvalidSigner);
    }

    let arg_tok = c.args.get(1).ok_or(Error::UnauthorizedContext)?;
    let arg_to = c.args.get(2).ok_or(Error::UnauthorizedContext)?;
    let arg_amt = c.args.get(3).ok_or(Error::UnauthorizedContext)?;

    let token = Address::try_from_val(env, &arg_tok).map_err(|_| Error::UnauthorizedContext)?;
    let to = MuxedAddress::try_from_val(env, &arg_to).map_err(|_| Error::UnauthorizedContext)?;
    if &to.address() == self_addr {
        return Err(Error::SelfTransferNotAllowed);
    }
    let amount = i128::try_from_val(env, &arg_amt).map_err(|_| Error::UnauthorizedContext)?;

    let gen = read_operator_gen(env, epoch, &op_id);
    let policy_key = DataKey::OperatorPolicy(epoch, op_id.clone(), gen, token.clone());
    let policy: OperatorPolicy = env
        .storage()
        .persistent()
        .get(&policy_key)
        .ok_or(Error::OperatorTokenNotAllowed)?;

    let now = env.ledger().timestamp();
    if now > policy.valid_until_ts {
        return Err(Error::OperatorExpired);
    }

    let spend_key = DataKey::OperatorSpend(epoch, op_id, gen, token);
    let prev_spend: SpendWindow = env
        .storage()
        .persistent()
        .get(&spend_key)
        .unwrap_or(SpendWindow {
            window_start_ts: 0,
            spent: 0,
            last_ledger_seq: 0,
            spent_in_ledger: 0,
        });

    let ledger_seq = env.ledger().sequence();
    let prev_ledger_spent = if prev_spend.last_ledger_seq == ledger_seq {
        prev_spend.spent_in_ledger
    } else {
        0_i128
    };
    let next_ledger_spent = prev_ledger_spent
        .checked_add(amount)
        .ok_or(Error::Overflow)?;
    if next_ledger_spent > policy.per_tx_cap {
        return Err(Error::PerTxCapExceeded);
    }

    let (new_start, new_spent) = check_and_advance_window(
        now,
        prev_spend.window_start_ts,
        prev_spend.spent,
        amount,
        policy.per_tx_cap,
        policy.daily_cap,
    )?;

    // Verify cryptography BEFORE mutating spend state or extending persistent TTLs.
    let msg: Bytes = payload.to_bytes().into();
    match expected_scheme {
        OperatorScheme::Ed25519 => {
            let pk = BytesN::<32>::try_from(&op_key.pub_key).map_err(|_| Error::InvalidKeyLength)?;
            let sig = ed_sig.ok_or(Error::InvalidSigLength)?;
            env.crypto().ed25519_verify(&pk, &msg, sig);
        }
        OperatorScheme::MlDsa44 => {
            let sig = pq_sig.ok_or(Error::InvalidSigLength)?;
            let ctx = context_bytes(env, CTX_OPERATOR)?;
            verify_ml_dsa(env, PqScheme::MlDsa44, &op_key.pub_key, &msg, sig, &ctx)?;
        }
    }

    bump_persistent(env, &op_key_storage);
    bump_persistent(env, &policy_key);
    set_persistent(
        env,
        &spend_key,
        &SpendWindow {
            window_start_ts: new_start,
            spent: new_spent,
            last_ledger_seq: ledger_seq,
            spent_in_ledger: next_ledger_spent,
        },
    );
    Ok(())
}
