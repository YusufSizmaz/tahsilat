//! The payment domain: what a payment is and which transitions are legal.
//!
//! Pure rules only. Nothing here knows about HTTP, SQL or the network, so
//! every rule can be tested with plain values.

pub mod payment;

use std::time::{SystemTime, UNIX_EPOCH};

/// Seconds since the Unix epoch: the one time source of the server, so record
/// timestamps, token expiry and webhook scheduling agree with each other.
pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default()
}
