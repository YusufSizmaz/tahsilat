//! Garanti request and callback hashes (mews/pos `GarantiPosCrypt`).

use crate::crypto::{sha1_b64, sha1_hex_upper, sha512_hex_upper};
use crate::types::Callback;

/// `UPPER_HEX(SHA1(password + zeropad9(terminal_id)))`.
pub fn security_data(password: &str, terminal_id: &str) -> String {
    sha1_hex_upper(format!("{password}{terminal_id:0>9}").as_bytes())
}

/// The strings the 3D form hash covers, exactly as posted.
#[derive(Clone, Copy, Debug)]
pub struct FormHashParts<'a> {
    pub terminal_id: &'a str,
    pub order_id: &'a str,
    pub amount: &'a str,
    pub currency: &'a str,
    pub success_url: &'a str,
    pub error_url: &'a str,
    pub txn_type: &'a str,
    /// Empty for a single payment.
    pub installment: &'a str,
}

/// `secure3dhash` of the 3D form.
pub fn form_hash(p: &FormHashParts<'_>, store_key: &str, security_data: &str) -> String {
    let s = [
        p.terminal_id,
        p.order_id,
        p.amount,
        p.currency,
        p.success_url,
        p.error_url,
        p.txn_type,
        p.installment,
        store_key,
        security_data,
    ]
    .concat();
    sha512_hex_upper(s.as_bytes())
}

/// `Terminal/HashData` of an API request. `card_number` is empty unless the request carries a card.
pub fn api_hash(
    order_id: &str,
    terminal_id: &str,
    card_number: &str,
    amount: &str,
    currency: &str,
    security_data: &str,
) -> String {
    sha512_hex_upper([order_id, terminal_id, card_number, amount, currency, security_data].concat().as_bytes())
}

/// The fields the callback `hash` covers, in order. mews reads them from the callback's own
/// `hashparams`; pinning them means a forged callback cannot shorten the list.
const CALLBACK_HASH_FIELDS: [&str; 10] =
    ["clientid", "oid", "authcode", "procreturncode", "response", "mdstatus", "cavv", "eci", "md", "rnd"];

fn callback_plaintext(cb: &Callback, store_key: &str) -> String {
    let mut s: String = CALLBACK_HASH_FIELDS.iter().map(|k| cb.get(k).unwrap_or_default()).collect();
    s.push_str(store_key);
    s
}

/// Callback hash for `apiversion` 512: `UPPER_HEX(SHA512(values + store_key))`.
pub fn callback_hash(cb: &Callback, store_key: &str) -> String {
    sha512_hex_upper(callback_plaintext(cb, store_key).as_bytes())
}

/// Callback hash of the legacy `v0.01` API: `base64(SHA1(values + store_key))`.
pub fn callback_hash_legacy(cb: &Callback, store_key: &str) -> String {
    sha1_b64(callback_plaintext(cb, store_key).as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pads_terminal_id_to_nine_digits() {
        assert_eq!(security_data("123qweASD/", "30691298"), security_data("123qweASD/", "030691298"));
    }
}
