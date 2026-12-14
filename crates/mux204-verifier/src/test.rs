use soroban_sdk::{crypto::Hash, Bytes, BytesN, Env};

use crate::cap88::{check_and_advance_window, SECONDS_PER_DAY};
use crate::hybrid::verify_cold_recovery_witness;
use crate::mldsa::{
    context_bytes, validate_pk_len, validate_sig_and_ctx, PqScheme, CTX_SOVEREIGN,
    ML_DSA_44_PK_LEN, ML_DSA_65_PK_LEN, ML_DSA_87_PK_LEN, ML_DSA_87_SIG_LEN,
};
use crate::VerifierError;

#[test]
fn test_cap88_window_same_second_and_rollover() {
    let start = 1_765_728_000_u64;
    let (s1, spent1) = check_and_advance_window(start, 0, 0, 40, 50, 100).unwrap();
    assert_eq!((s1, spent1), (start, 40));

    // Consecutive sub-second CAP-0088 ledger sharing exact same timestamp accumulates cleanly.
    let (s2, spent2) = check_and_advance_window(start, s1, spent1, 50, 50, 100).unwrap();
    assert_eq!((s2, spent2), (start, 90));

    // Exceeding daily cap fails cleanly.
    assert_eq!(
        check_and_advance_window(start + 100, s2, spent2, 11, 50, 100),
        Err(VerifierError::DailyCapExceeded)
    );

    // Exceeding per-tx cap fails even if daily cap allows it.
    assert_eq!(
        check_and_advance_window(start + 100, s2, 0, 51, 50, 100),
        Err(VerifierError::PerTxCapExceeded)
    );

    // Exactly 86,400 seconds later resets cleanly.
    let (s3, spent3) =
        check_and_advance_window(start + SECONDS_PER_DAY, s2, spent2, 50, 50, 100).unwrap();
    assert_eq!((s3, spent3), (start + SECONDS_PER_DAY, 50));

    // Reject invalid cap range (per_tx_cap > daily_cap) and accumulate correctly at timestamp 0.
    assert_eq!(
        check_and_advance_window(start, 0, 0, 10, 101, 100),
        Err(VerifierError::InvalidCap)
    );
    let (z1, z_spent1) = check_and_advance_window(0, 0, 0, 40, 50, 100).unwrap();
    let (z2, z_spent2) = check_and_advance_window(0, z1, z_spent1, 40, 50, 100).unwrap();
    assert_eq!((z2, z_spent2), (0, 80));
    assert_eq!(
        check_and_advance_window(0, z2, z_spent2, 30, 50, 100),
        Err(VerifierError::DailyCapExceeded)
    );
}

#[test]
fn test_length_and_context_guards() {
    let env = Env::default();
    let bad_pk = Bytes::from_slice(&env, &[7u8; 100]);
    assert_eq!(
        validate_pk_len(PqScheme::MlDsa65, &bad_pk),
        Err(VerifierError::InvalidKeyLength)
    );

    let ok_pk_44 = Bytes::from_slice(&env, &[0u8; ML_DSA_44_PK_LEN as usize]);
    assert_eq!(validate_pk_len(PqScheme::MlDsa44, &ok_pk_44), Ok(()));

    let ok_pk_65 = Bytes::from_slice(&env, &[0u8; ML_DSA_65_PK_LEN as usize]);
    assert_eq!(validate_pk_len(PqScheme::MlDsa65, &ok_pk_65), Ok(()));

    let bad_sig = Bytes::from_slice(&env, &[1u8; 32]);
    let ctx = context_bytes(&env, CTX_SOVEREIGN).unwrap();
    assert_eq!(
        validate_sig_and_ctx(PqScheme::MlDsa65, &bad_sig, &ctx),
        Err(VerifierError::InvalidSigLength)
    );

    let too_long_ctx = Bytes::from_slice(&env, &[9u8; 256]);
    let ok_sig_87 = Bytes::from_slice(&env, &[0u8; ML_DSA_87_SIG_LEN as usize]);
    assert_eq!(
        validate_sig_and_ctx(PqScheme::MlDsa87, &ok_sig_87, &too_long_ctx),
        Err(VerifierError::InvalidContextLength)
    );
}

#[test]
fn test_cold_recovery_hash_mismatch_rejected_before_verify() {
    let env = Env::default();
    let pk = Bytes::from_slice(&env, &[3u8; ML_DSA_87_PK_LEN as usize]);
    let sig = Bytes::from_slice(&env, &[4u8; ML_DSA_87_SIG_LEN as usize]);
    let wrong_hash = BytesN::from_array(&env, &[0xAAu8; 32]);
    let payload: Hash<32> = env.crypto().sha256(&Bytes::from_slice(&env, &[0x11u8; 32]));
    let ctx = context_bytes(&env, CTX_SOVEREIGN).unwrap();

    assert_eq!(
        verify_cold_recovery_witness(
            &env,
            &wrong_hash,
            PqScheme::MlDsa87,
            &pk,
            &sig,
            &payload,
            &ctx
        ),
        Err(VerifierError::InvalidColdHash)
    );
}
