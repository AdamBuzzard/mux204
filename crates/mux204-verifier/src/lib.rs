#![no_std]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

//! Clean-room Soroban Protocol 30 verification and accounting primitives.
//!
//! Intentionally contains zero `#[contract]` macros and zero `DataKey` storage
//! dependencies so contracts can embed FIPS 204 ML-DSA, Hybrid AND, CAP-0067,
//! and CAP-0088 timestamp window checks cleanly.

pub mod cap67;
pub mod cap88;
pub mod hybrid;
pub mod mldsa;

#[cfg(test)]
mod test;

/// Non-contract error enum mapped by host contracts onto their own `#[contracterror]`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum VerifierError {
    InvalidKeyLength = 1,
    InvalidSigLength = 2,
    InvalidContextLength = 3,
    InvalidColdHash = 4,
    InvalidAmount = 5,
    InvalidCap = 6,
    PerTxCapExceeded = 7,
    DailyCapExceeded = 8,
    Overflow = 9,
}
