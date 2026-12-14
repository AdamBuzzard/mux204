use soroban_sdk::{contracttype, Bytes, BytesN, Env};

use crate::VerifierError;

/// Maximum FIPS 204 domain separation context length enforced by Soroban host functions.
pub const MAX_FIPS204_CTX_LEN: u32 = 255;

/// FIPS 204 context strings separating roles across mux204 signature domains.
pub const CTX_SOVEREIGN: &[u8] = b"mux204:v1:sovereign";
pub const CTX_OPERATOR: &[u8] = b"mux204:v1:operator";
pub const CTX_COLD_RECOVERY: &[u8] = b"mux204:v1:cold_recovery";

pub const ML_DSA_44_PK_LEN: u32 = 1312;
pub const ML_DSA_44_SIG_LEN: u32 = 2420;
pub const ML_DSA_65_PK_LEN: u32 = 1952;
pub const ML_DSA_65_SIG_LEN: u32 = 3309;
pub const ML_DSA_87_PK_LEN: u32 = 2592;
pub const ML_DSA_87_SIG_LEN: u32 = 4627;

/// Supported NIST FIPS 204 ML-DSA parameter sets on Protocol 30 ("Bell").
#[contracttype]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum PqScheme {
    MlDsa44 = 0,
    MlDsa65 = 1,
    MlDsa87 = 2,
}

/// Validates public key byte length for the declared FIPS 204 parameter set.
pub fn validate_pk_len(scheme: PqScheme, pk: &Bytes) -> Result<(), VerifierError> {
    let expected = match scheme {
        PqScheme::MlDsa44 => ML_DSA_44_PK_LEN,
        PqScheme::MlDsa65 => ML_DSA_65_PK_LEN,
        PqScheme::MlDsa87 => ML_DSA_87_PK_LEN,
    };
    if pk.len() != expected {
        return Err(VerifierError::InvalidKeyLength);
    }
    Ok(())
}

/// Validates signature and context lengths without triggering crypto host traps.
pub fn validate_sig_and_ctx(
    scheme: PqScheme,
    sig: &Bytes,
    ctx: &Bytes,
) -> Result<(), VerifierError> {
    if ctx.len() > MAX_FIPS204_CTX_LEN {
        return Err(VerifierError::InvalidContextLength);
    }
    let expected = match scheme {
        PqScheme::MlDsa44 => ML_DSA_44_SIG_LEN,
        PqScheme::MlDsa65 => ML_DSA_65_SIG_LEN,
        PqScheme::MlDsa87 => ML_DSA_87_SIG_LEN,
    };
    if sig.len() != expected {
        return Err(VerifierError::InvalidSigLength);
    }
    Ok(())
}

/// Builds a Soroban `Bytes` value from a static FIPS 204 domain context slice.
pub fn context_bytes(env: &Env, ctx: &[u8]) -> Result<Bytes, VerifierError> {
    if ctx.len() > MAX_FIPS204_CTX_LEN as usize {
        return Err(VerifierError::InvalidContextLength);
    }
    Ok(Bytes::from_slice(env, ctx))
}

/// Verifies a pure FIPS 204 ML-DSA signature via zero-copy Soroban host handles.
///
/// Pre-validates lengths cleanly so malformed inputs return `VerifierError`
/// before calling host crypto functions (which trap on invalid signatures).
pub fn verify_ml_dsa(
    env: &Env,
    scheme: PqScheme,
    pk: &Bytes,
    msg: &Bytes,
    sig: &Bytes,
    ctx: &Bytes,
) -> Result<(), VerifierError> {
    validate_pk_len(scheme, pk)?;
    validate_sig_and_ctx(scheme, sig, ctx)?;

    match scheme {
        PqScheme::MlDsa44 => {
            let pk_n = BytesN::<1312>::try_from(pk).map_err(|_| VerifierError::InvalidKeyLength)?;
            let sig_n =
                BytesN::<2420>::try_from(sig).map_err(|_| VerifierError::InvalidSigLength)?;
            env.crypto().ml_dsa_44_verify(&pk_n, msg, &sig_n, ctx);
        }
        PqScheme::MlDsa65 => {
            let pk_n = BytesN::<1952>::try_from(pk).map_err(|_| VerifierError::InvalidKeyLength)?;
            let sig_n =
                BytesN::<3309>::try_from(sig).map_err(|_| VerifierError::InvalidSigLength)?;
            env.crypto().ml_dsa_65_verify(&pk_n, msg, &sig_n, ctx);
        }
        PqScheme::MlDsa87 => {
            let pk_n = BytesN::<2592>::try_from(pk).map_err(|_| VerifierError::InvalidKeyLength)?;
            let sig_n =
                BytesN::<4627>::try_from(sig).map_err(|_| VerifierError::InvalidSigLength)?;
            env.crypto().ml_dsa_87_verify(&pk_n, msg, &sig_n, ctx);
        }
    }
    Ok(())
}
