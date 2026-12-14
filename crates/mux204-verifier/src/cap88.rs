use crate::VerifierError;

/// Fixed 24-hour window in ledger seconds (immune to CAP-0088 variable ledger speed).
pub const SECONDS_PER_DAY: u64 = 86_400;

/// Evaluates per-transaction and rolling 24h spend caps using whole-second timestamps.
///
/// Safe when consecutive CAP-0088 ledgers share the same truncated `timestamp()`.
pub fn check_and_advance_window(
    now_ts: u64,
    window_start: u64,
    spent: i128,
    amount: i128,
    per_tx_cap: i128,
    daily_cap: i128,
) -> Result<(u64, i128), VerifierError> {
    if amount <= 0 {
        return Err(VerifierError::InvalidAmount);
    }
    if per_tx_cap < 0 || daily_cap < 0 || per_tx_cap > daily_cap {
        return Err(VerifierError::InvalidCap);
    }
    if amount > per_tx_cap {
        return Err(VerifierError::PerTxCapExceeded);
    }

    let is_new_window =
        (window_start == 0 && spent == 0) || now_ts >= window_start.saturating_add(SECONDS_PER_DAY);
    let (active_start, active_spent) = if is_new_window {
        (now_ts, 0_i128)
    } else {
        (window_start, spent)
    };

    let new_spent = active_spent
        .checked_add(amount)
        .ok_or(VerifierError::Overflow)?;
    if new_spent > daily_cap {
        return Err(VerifierError::DailyCapExceeded);
    }

    Ok((active_start, new_spent))
}
