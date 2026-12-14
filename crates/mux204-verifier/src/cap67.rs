use soroban_sdk::{Address, Env, MuxedAddress};
use soroban_token_sdk::events::{Transfer, TransferWithAmountOnly};

/// Publishes a CAP-0067 compliant token transfer event preserving `to_muxed_id`.
///
/// Emits map-formatted `Transfer` whenever `to` carries a mux ID (`M...` or `W...`),
/// falling back to `TransferWithAmountOnly` for unmuxed destinations.
pub fn publish_cap67_transfer(env: &Env, from: Address, to: MuxedAddress, amount: i128) {
    let to_addr = to.address();
    let to_muxed_id = to.id();
    if to_muxed_id.is_some() {
        Transfer {
            from,
            to: to_addr,
            to_muxed_id,
            amount,
        }
        .publish(env);
    } else {
        TransferWithAmountOnly {
            from,
            to: to_addr,
            amount,
        }
        .publish(env);
    }
}
