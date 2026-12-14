use soroban_sdk::{crypto::Hash, Bytes, BytesN, Env};

use crate::mldsa::{validate_pk_len, validate_sig_and_ctx, verify_ml_dsa, PqScheme};
use crate::VerifierError;

/// Verifies mandatory Hybrid AND authorization (`Ed25519` AND `ML-DSA`).
///
/// Pre-validates PQ payload bounds first, runs cheap Ed25519 verification next,
/// and invokes host ML-DSA verification last.
#[allow(clippy::too_many_arguments)]
pub fn verify_hybrid_and(
    env: &Env,
    ed_pk: &BytesN<32>,
    ed_sig: &BytesN<64>,
    pq_scheme: PqScheme,
    pq_pk: &Bytes,
    pq_sig: &Bytes,
    payload: &Hash<32>,
    ctx: &Bytes,
) -> Result<(), VerifierError> {
    validate_pk_len(pq_scheme, pq_pk)?;
    validate_sig_and_ctx(pq_scheme, pq_sig, ctx)?;

    let msg: Bytes = payload.to_bytes().into();
    env.crypto().ed25519_verify(ed_pk, &msg, ed_sig);
    verify_ml_dsa(env, pq_scheme, pq_pk, &msg, pq_sig, ctx)
}

/// Verifies an emergency cold-recovery witness committed only as a 32-byte SHA-256 hash.
///
/// Keeping the full public key off instance storage saves 81x on-chain footprint
/// for ML-DSA-87 (`2,592 B` -> `32 B`) until emergency recovery is actually invoked.
pub fn verify_cold_recovery_witness(
    env: &Env,
    expected_pk_hash: &BytesN<32>,
    scheme: PqScheme,
    pk: &Bytes,
    sig: &Bytes,
    payload: &Hash<32>,
    ctx: &Bytes,
) -> Result<(), VerifierError> {
    validate_pk_len(scheme, pk)?;
    validate_sig_and_ctx(scheme, sig, ctx)?;

    let actual_hash = env.crypto().sha256(pk).to_bytes();
    if &actual_hash != expected_pk_hash {
        return Err(VerifierError::InvalidColdHash);
    }

    let msg: Bytes = payload.to_bytes().into();
    verify_ml_dsa(env, scheme, pk, &msg, sig, ctx)
}
