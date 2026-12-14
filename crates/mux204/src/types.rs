use mux204_verifier::{mldsa::PqScheme, VerifierError};
use soroban_sdk::{
    contracterror, contractevent, contracttype, Address, Bytes, BytesN, MuxedAddress,
};

/// Contract error codes surfaced deterministically by `Mux204`.
#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    AlreadyInitialized = 1,
    NotInitialized = 2,
    UnauthorizedContext = 3,
    DirectExternalCallForbidden = 4,
    MultiContextForbiddenForOperator = 5,
    InvalidSigner = 6,
    InvalidSignature = 7,
    PqOnlyModeActive = 8,
    HybridRequired = 9,
    SovereignRequired = 10,
    OperatorExpired = 11,
    OperatorTokenNotAllowed = 12,
    PerTxCapExceeded = 13,
    DailyCapExceeded = 14,
    InvalidAmount = 15,
    InvalidDeposit = 16,
    InvalidMuxTarget = 17,
    MissingMuxId = 18,
    UnsupportedToken = 19,
    FeeOnTransferNotSupported = 20,
    InsufficientSubBalance = 21,
    InsolventPool = 22,
    SelfTransferNotAllowed = 23,
    AlreadyAttributed = 24,
    ColdRotationNotPending = 25,
    ColdRotationTimelocked = 26,
    CannotRemoveLastSovereign = 27,
    InvalidKeyLength = 28,
    InvalidSigLength = 29,
    InvalidContextLength = 30,
    InvalidColdHash = 31,
    Overflow = 32,
    InvalidClawbackReconcile = 33,
    ReconcilerBlockedInPqMode = 34,
    SameSubAccount = 35,
    UpgradeNotPending = 36,
    UpgradeTimelocked = 37,
    UpgradesFrozen = 38,
    ZeroKeyOrHashNotAllowed = 39,
    InvalidCapRange = 40,
}

impl From<VerifierError> for Error {
    fn from(err: VerifierError) -> Self {
        match err {
            VerifierError::InvalidKeyLength => Error::InvalidKeyLength,
            VerifierError::InvalidSigLength => Error::InvalidSigLength,
            VerifierError::InvalidContextLength => Error::InvalidContextLength,
            VerifierError::InvalidColdHash => Error::InvalidColdHash,
            VerifierError::InvalidAmount => Error::InvalidAmount,
            VerifierError::InvalidCap => Error::InvalidCapRange,
            VerifierError::PerTxCapExceeded => Error::PerTxCapExceeded,
            VerifierError::DailyCapExceeded => Error::DailyCapExceeded,
            VerifierError::Overflow => Error::Overflow,
        }
    }
}

/// Cryptographic scheme permitted for daily operator session keys.
#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum OperatorScheme {
    Ed25519 = 0,
    MlDsa44 = 1,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PqSignerRecord {
    pub scheme: PqScheme,
    pub pub_key: Bytes,
    pub added_at: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperatorKey {
    pub scheme: OperatorScheme,
    pub pub_key: Bytes,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperatorPolicy {
    pub per_tx_cap: i128,
    pub daily_cap: i128,
    pub valid_until_ts: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpendWindow {
    pub window_start_ts: u64,
    pub spent: i128,
    pub last_ledger_seq: u32,
    pub spent_in_ledger: i128,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingColdRotation {
    pub new_hash: BytesN<32>,
    pub execute_after_ts: u64,
}

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingUpgrade {
    pub new_wasm_hash: BytesN<32>,
    pub execute_after_ts: u64,
}

/// Tuple-variant `__check_auth` credentials avoiding XDR sorted-map serialization edge cases.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VaultSignature {
    /// Classical operator: `(op_id = sha256(ed_pk), ed_sig)`. Blocked after Q-Day Lockdown.
    OperatorEd25519(BytesN<32>, BytesN<64>),
    /// Post-quantum ML-DSA-44 operator: `(op_id = sha256(pq_pk), ml_dsa_44_sig)`.
    OperatorMlDsa44(BytesN<32>, Bytes),
    /// Pure post-quantum Sovereign key (permitted only when `PqOnlyMode == true`): `(pq_pk_hash, pq_sig)`.
    SovereignMlDsa(BytesN<32>, Bytes),
    /// Default Hybrid AND Sovereign auth (permitted when `PqOnlyMode == false`): `(ed_pk, ed_sig, pq_pk_hash, pq_sig)`.
    Hybrid(BytesN<32>, BytesN<64>, BytesN<32>, Bytes),
    /// Cold recovery witness committed via 32-byte SHA-256 hash: `(scheme, raw_pk, pq_sig)`.
    ColdRecoveryWitness(PqScheme, Bytes, Bytes),
}

/// Persistent and instance storage keys. `MuxedAddress` is never stored directly as a key.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataKey {
    // ── Instance storage (< 2 KB bounded) ──
    Initialized,
    PqOnlyMode,
    SignerEpoch,
    SovereignCount,
    ClassicalCount,
    ColdRecoveryPkHash,
    PendingColdRotation,
    Reconciler,
    PendingUpgrade,
    UpgradesFrozen,
    // ── Persistent storage (epoch/generation-scoped signers, CAP-0088 spend windows, W... sub-balances) ──
    Sovereign(u64, BytesN<32>),
    ClassicalSovereign(u64, BytesN<32>),
    Operator(u64, BytesN<32>),
    OperatorGen(u64, BytesN<32>),
    OperatorPolicy(u64, BytesN<32>, u32, Address),
    OperatorSpend(u64, BytesN<32>, u32, Address),
    SubBalance(u64, Address),
    TotalAllocated(Address),
    AttributedRef(BytesN<32>),
}

#[contractevent(topics = ["mux_deposit"])]
pub struct MuxDepositEvent {
    #[topic]
    pub from: Address,
    #[topic]
    pub token: Address,
    pub mux_id: u64,
    pub amount: i128,
}

#[contractevent(topics = ["mux_attr"])]
pub struct UnallocatedAttributedEvent {
    #[topic]
    pub token: Address,
    #[topic]
    pub mux_id: u64,
    pub amount: i128,
    pub ref_hash: BytesN<32>,
}

#[contractevent(topics = ["sub_withdraw"])]
pub struct SubWithdrawEvent {
    #[topic]
    pub token: Address,
    #[topic]
    pub mux_id: u64,
    pub to: MuxedAddress,
    pub amount: i128,
}

#[contractevent(topics = ["sub_transfer"])]
pub struct SubTransferEvent {
    #[topic]
    pub token: Address,
    #[topic]
    pub from_mux_id: u64,
    pub to_mux_id: u64,
    pub amount: i128,
}

#[contractevent(topics = ["unalloc_sweep"])]
pub struct UnallocatedSweepEvent {
    #[topic]
    pub token: Address,
    pub to: MuxedAddress,
    pub amount: i128,
}

#[contractevent(topics = ["sub_reallocate"])]
pub struct SubReallocatedEvent {
    #[topic]
    pub token: Address,
    #[topic]
    pub from_mux_id: u64,
    pub to_mux_id: u64,
    pub amount: i128,
}

#[contractevent(topics = ["clawback_rec"])]
pub struct ClawbackReconciledEvent {
    #[topic]
    pub token: Address,
    #[topic]
    pub mux_id: u64,
    pub amount: i128,
}

#[contractevent(topics = ["pq_lockdown"])]
pub struct PqLockdownEvent {
    pub epoch: u64,
    pub timestamp: u64,
}

#[contractevent(topics = ["cold_recovery"])]
pub struct ColdRecoveryEvent {
    pub new_epoch: u64,
    pub pq_only: bool,
    pub timestamp: u64,
}

#[contractevent(topics = ["upg_prop"])]
pub struct UpgradeProposedEvent {
    pub new_wasm_hash: BytesN<32>,
    pub execute_after_ts: u64,
}

#[contractevent(topics = ["upg_exec"])]
pub struct UpgradeExecutedEvent {
    pub new_wasm_hash: BytesN<32>,
    pub timestamp: u64,
}

#[contractevent(topics = ["upg_cancel"])]
pub struct UpgradeCancelledEvent {
    pub timestamp: u64,
}

#[contractevent(topics = ["upg_freeze"])]
pub struct UpgradesFrozenEvent {
    pub timestamp: u64,
}
