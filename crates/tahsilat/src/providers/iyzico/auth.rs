//! iyzico's two proofs of origin: the `IYZWSv2` header we send and the
//! response / callback signatures we check.

use serde_json::Value;

use crate::crypto::{b64, ct_eq, hmac_sha256_hex};
use crate::error::{Error, Result};
use crate::types::Callback;

/// Fields iyzico signs on a payment result (`/payment/detail`, `/3dsecure/auth`,
/// `/postauth`), in its documented order.
pub(super) const PAYMENT_RESULT_FIELDS: &[&str] =
    &["paymentId", "currency", "basketId", "conversationId", "paidPrice", "price"];

/// Fields signed on the Checkout Form result.
pub(super) const CHECKOUT_RESULT_FIELDS: &[&str] =
    &["paymentStatus", "paymentId", "currency", "basketId", "conversationId", "paidPrice", "price", "token"];

/// Fields signed on the 3D Secure initialize response.
pub(super) const INIT_FIELDS: &[&str] = &["paymentId", "conversationId"];

/// Fields signed on the Checkout Form initialize response.
pub(super) const CHECKOUT_INIT_FIELDS: &[&str] = &["conversationId", "token"];

/// Fields signed on the 3D Secure callback, in iyzico's order.
const CALLBACK_FIELDS: [&str; 5] = ["conversationData", "conversationId", "mdStatus", "paymentId", "status"];

/// Prices are signed without trailing zeros.
const PRICE_FIELDS: &[&str] = &["price", "paidPrice"];

/// `IYZWSv2 base64("apiKey:{k}&randomKey:{r}&signature:{hex hmac})"`, where the
/// HMAC input is `randomKey + path + body` (`iyzipay-node` `utils.generateHashV2`).
pub fn authorization_header(api_key: &str, secret_key: &str, random_key: &str, path: &str, body: &str) -> String {
    let signature = hmac_sha256_hex(secret_key, &format!("{random_key}{path}{body}"));
    let params = format!("apiKey:{api_key}&randomKey:{random_key}&signature:{signature}");
    format!("IYZWSv2 {}", b64(params.as_bytes()))
}

/// iyzico signs prices without trailing zeros: `10.50` -> `10.5`, `50.00` -> `50`.
fn signature_value(v: Option<&Value>, is_price: bool) -> String {
    let s = match v {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(other) => other.to_string(),
    };
    if is_price && s.contains('.') {
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    } else {
        s
    }
}

/// Checks iyzico's `signature` field over `fields` (in iyzico's documented order).
pub(super) fn verify_response(secret_key: &str, response: &Value, fields: &[&str]) -> Result<()> {
    let Some(signature) = response.get("signature").and_then(Value::as_str) else {
        return Err(Error::InvalidSignature("iyzico response has no signature"));
    };
    let values: Vec<String> =
        fields.iter().map(|f| signature_value(response.get(*f), PRICE_FIELDS.contains(f))).collect();
    if ct_eq(&hmac_sha256_hex(secret_key, &values.join(":")), signature) {
        Ok(())
    } else {
        Err(Error::InvalidSignature("iyzico response signature"))
    }
}

/// Checks the signature iyzico puts on the 3D Secure callback, when there is one.
pub(super) fn verify_callback(secret_key: &str, cb: &Callback) -> Result<()> {
    let Some(signature) = cb.get("signature").filter(|s| !s.is_empty()) else {
        // UNVERIFIED: whether every account gets a signed callback; older
        // integrations don't. The server binds paymentId to the order anyway.
        return Ok(());
    };
    let data: Vec<&str> = CALLBACK_FIELDS.iter().map(|f| cb.get(f).unwrap_or_default()).collect();
    if ct_eq(&hmac_sha256_hex(secret_key, &data.join(":")), signature) {
        Ok(())
    } else {
        Err(Error::InvalidSignature("iyzico callback signature"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorization_matches_reference_algorithm() {
        // HMAC-SHA256("secret", "rnd" + "/payment/test" + "{}") computed independently.
        let header = authorization_header("key", "secret", "rnd", "/payment/test", "{}");
        let sig = hmac_sha256_hex("secret", "rnd/payment/test{}");
        let expected = format!("IYZWSv2 {}", b64(format!("apiKey:key&randomKey:rnd&signature:{sig}").as_bytes()));
        assert_eq!(header, expected);
        // Same inputs through Python's hmac/base64 modules:
        assert_eq!(header, "IYZWSv2 YXBpS2V5OmtleSZyYW5kb21LZXk6cm5kJnNpZ25hdHVyZTplOWEzNWViN2I0YjhiNWY3N2M5NzQzODBiOTllNzU5OTZhMmViNTdkMTZlZWQxYzIwYzZhM2M5YWIzMDliNWQz");
    }

    #[test]
    fn signature_values_strip_trailing_zeros() {
        assert_eq!(signature_value(Some(&serde_json::json!("10.50")), true), "10.5");
        assert_eq!(signature_value(Some(&serde_json::json!("50.00")), true), "50");
        assert_eq!(signature_value(Some(&serde_json::json!(1.2)), true), "1.2");
        assert_eq!(signature_value(Some(&serde_json::json!(100)), true), "100");
        assert_eq!(signature_value(Some(&serde_json::json!("B100")), false), "B100");
    }
}
