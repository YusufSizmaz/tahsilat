//! PosNet's wire formats: the MACs, order ids and amount / currency spellings.

use crate::crypto::sha256_b64;
use crate::error::{Error, Result};
use crate::money::{Amount, Currency};
use crate::types::validate_order_id;

// ---- MAC ----

fn h(data: &str) -> String {
    sha256_b64(data.as_bytes())
}

/// `base64(sha256(encKey;terminalId))`.
pub fn first_hash(enc_key: &str, terminal_id: &str) -> String {
    h(&format!("{enc_key};{terminal_id}"))
}

/// The `mac` of `oosResolveMerchantData` and `oosTranData` requests:
/// `base64(sha256(xid;amount;currency;mid;firstHash))`. `amount` is integer kuruş, `currency` is `TL`.
pub fn request_mac(first_hash: &str, xid: &str, amount: &str, currency: &str, merchant_id: &str) -> String {
    h(&format!("{xid};{amount};{currency};{merchant_id};{first_hash}"))
}

/// The expected `mac` of an `oosResolveMerchantDataResponse`:
/// `base64(sha256(mdStatus;xid;amount;currency;mid;firstHash))`.
pub fn response_mac(
    first_hash: &str,
    md_status: &str,
    xid: &str,
    amount: &str,
    currency: &str,
    merchant_id: &str,
) -> String {
    h(&format!("{md_status};{xid};{amount};{currency};{merchant_id};{first_hash}"))
}

// ---- ids and formats ----

/// The 20-character XID for an order id, left-padded with `0`.
pub fn xid(order_id: &str) -> Result<String> {
    validate_order_id(order_id)?;
    if order_id.len() > 20 {
        return Err(Error::Validation(format!("PosNet order ids are at most 20 characters, got {}", order_id.len())));
    }
    if !order_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(Error::Validation("PosNet order ids may only contain [A-Za-z0-9_] (no `-`)".into()));
    }
    if order_id.starts_with('0') {
        return Err(Error::Validation(
            "PosNet pads order ids with leading zeros, so the order id must not start with `0`".into(),
        ));
    }
    Ok(format!("{order_id:0>20}"))
}

/// The 24-character id for status, cancel and refund of a 3D order: `TDSC` + XID.
pub fn status_order_id(order_id: &str) -> Result<String> {
    Ok(format!("TDSC{}", xid(order_id)?))
}

/// Back from a (padded) XID to the order id.
pub(super) fn order_id_from_xid(xid: &str) -> Option<String> {
    let id = xid.trim_start_matches('0');
    (!id.is_empty()).then(|| id.to_string())
}

/// PosNet's 2-letter currency codes.
pub fn currency_code(c: Currency) -> &'static str {
    match c {
        Currency::Try => "TL",
        Currency::Usd => "US",
        Currency::Eur => "EU",
        Currency::Gbp => "GB",
    }
}

pub(super) fn currency_from_code(code: &str) -> Option<Currency> {
    match code.to_ascii_uppercase().as_str() {
        "US" => Some(Currency::Usd),
        "EU" => Some(Currency::Eur),
        "GB" => Some(Currency::Gbp),
        other => Currency::from_code(other),
    }
}

pub(super) fn installment_field(n: u8) -> String {
    if n <= 1 {
        "00".into()
    } else {
        format!("{n:02}")
    }
}

/// `1.234,56` (dot thousands, comma decimals) to minor units.
pub(super) fn parse_status_amount(s: &str) -> Option<Amount> {
    Amount::parse_rounded(&s.replace('.', "").replace(',', ".")).ok()
}
