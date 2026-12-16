//! Building blocks shared by the provider implementations, so each provider
//! file holds only what is really specific to that provider: its message
//! formats, hash recipes and status codes.

use std::collections::{BTreeMap, HashMap};

use serde_json::Value;

use crate::error::{Error, Result};
use crate::types::{Callback, Decline, OperationResult};

// ---- 3D Secure --------------------------------------------------------------

/// Whether a bank's `mdStatus` lets the payment go on. `1` is full 3D Secure;
/// `2`-`4` ("half 3D": card or issuer not enrolled) shift chargeback liability
/// to the merchant and pass only when the merchant opted in.
pub(crate) fn md_status_ok(md_status: &str, allow_half_3d: bool) -> bool {
    md_status == "1" || (allow_half_3d && matches!(md_status, "2" | "3" | "4"))
}

/// The usual meaning of an `mdStatus` (the MPI codes most Turkish banks share).
pub(crate) fn md_status_message(md_status: &str) -> &'static str {
    match md_status {
        "1" => "Full 3D Secure authentication",
        "2" | "3" | "4" => "Half 3D Secure: card or issuer not enrolled",
        "5" | "6" | "7" | "8" => "No valid 3D Secure authentication or system error",
        "0" => "3D Secure authentication failed",
        _ => "3D Secure was not completed",
    }
}

/// The decline for a failed 3D Secure step: `mdStatus=<n>` plus the bank's
/// own message, or the generic meaning when it sent none.
pub(crate) fn md_status_decline(md_status: &str, bank_message: Option<&str>) -> Decline {
    Decline {
        code: Some(format!("mdStatus={md_status}")),
        message: Some(
            bank_message.filter(|m| !m.trim().is_empty()).unwrap_or_else(|| md_status_message(md_status)).to_string(),
        ),
    }
}

/// The installment count as most banks post it: empty for a single payment.
pub(crate) fn installment_or_empty(count: u8) -> String {
    if count <= 1 {
        String::new()
    } else {
        count.to_string()
    }
}

// ---- callbacks ----------------------------------------------------------------

/// Field names that can carry card data, lower-cased. Banks don't echo them in
/// callbacks, but nothing card-like may ever reach a stored `raw` value.
const CARD_FIELDS: &[&str] = &[
    "pan",
    "cv2",
    "cvv",
    "cvv2",
    "cvc",
    "cardnumber",
    "card_number",
    "cardcvv2",
    "cardexpiredatemonth",
    "cardexpiredateyear",
    "ecom_payment_card_expdate_month",
    "ecom_payment_card_expdate_year",
    "expiry_month",
    "expiry_year",
    "expirydate",
    "expiry",
    "cc_owner",
];

/// The callback as JSON for `Payment::raw`, with card fields removed.
pub(crate) fn callback_raw(cb: &Callback) -> Value {
    let safe: BTreeMap<&String, &String> =
        cb.fields.iter().filter(|(k, _)| !CARD_FIELDS.contains(&k.to_ascii_lowercase().as_str())).collect();
    serde_json::to_value(safe).unwrap_or_default()
}

// ---- bank API answers ---------------------------------------------------------

/// A bank answer flattened to `path → value` (XML element paths, or `k=v` pairs).
#[derive(Debug, Default)]
pub(crate) struct Fields(pub(crate) HashMap<String, String>);

impl Fields {
    /// The trimmed value, `None` when missing or blank.
    pub(crate) fn get(&self, key: &str) -> Option<String> {
        self.0.get(key).map(|v| v.trim()).filter(|v| !v.is_empty()).map(str::to_string)
    }

    /// The first of `keys` that has a value.
    pub(crate) fn first(&self, keys: &[&str]) -> Option<String> {
        keys.iter().find_map(|k| self.get(k))
    }

    /// Whether `key` holds exactly `expected`.
    pub(crate) fn is(&self, key: &str, expected: &str) -> bool {
        self.get(key).as_deref() == Some(expected)
    }

    pub(crate) fn raw(&self) -> Value {
        let sorted: BTreeMap<&String, &String> = self.0.iter().collect();
        serde_json::to_value(sorted).unwrap_or_default()
    }
}

impl From<HashMap<String, String>> for Fields {
    fn from(map: HashMap<String, String>) -> Self {
        Fields(map)
    }
}

/// What every bank API answer can tell: did it work, and if not, why.
pub(crate) trait BankAnswer {
    fn approved(&self) -> bool;
    fn decline(&self) -> Decline;
    fn raw(&self) -> Value;
    /// The provider's reference for the operation (transaction id).
    fn reference(&self) -> Option<String> {
        None
    }

    /// The answer to a refund / cancel / capture as an [`OperationResult`].
    fn into_operation(self, order_id: &str) -> OperationResult
    where
        Self: Sized,
    {
        let success = self.approved();
        OperationResult {
            success,
            order_id: order_id.to_string(),
            reference: self.reference(),
            decline: (!success).then(|| self.decline()),
            raw: self.raw(),
        }
    }
}

// ---- HTTP -----------------------------------------------------------------------

pub(crate) const FORM: &str = "application/x-www-form-urlencoded";
pub(crate) const XML: &str = "text/xml; charset=UTF-8";

/// POSTs `body` and returns the response bytes, whatever the HTTP status: banks
/// put their error codes in the body.
pub(crate) async fn post(
    http: &reqwest::Client,
    url: &str,
    content_type: Option<&str>,
    body: String,
) -> Result<Vec<u8>> {
    let mut request = http.post(url).body(body);
    if let Some(ct) = content_type {
        request = request.header(reqwest::header::CONTENT_TYPE, ct);
    }
    Ok(request.send().await?.bytes().await?.to_vec())
}

/// POSTs `body` and parses an XML answer into [`Fields`].
#[cfg(feature = "xml")]
pub(crate) async fn post_xml(
    http: &reqwest::Client,
    url: &str,
    content_type: Option<&str>,
    body: String,
) -> Result<Fields> {
    let bytes = post(http, url, content_type, body).await?;
    Ok(Fields(super::xml::parse_xml(&super::xml::decode_body(&bytes))?))
}

/// `application/x-www-form-urlencoded` from pairs; `None` values are left out.
pub(crate) fn form_body<'a>(pairs: impl IntoIterator<Item = (&'a str, Option<&'a str>)>) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        if let Some(v) = v {
            ser.append_pair(k, v);
        }
    }
    ser.finish()
}

/// The provider's own id from a previous step, which some operations need.
pub(crate) fn required_reference<'a>(id: &'a Option<String>, provider: &str, what: &str) -> Result<&'a str> {
    id.as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::Validation(format!("{provider} {what} need provider_payment_id")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_3d_only_when_allowed() {
        assert!(md_status_ok("1", false));
        assert!(!md_status_ok("2", false));
        assert!(md_status_ok("4", true));
        assert!(!md_status_ok("0", true));
    }

    #[test]
    fn card_fields_never_reach_raw() {
        let cb: Callback = [("Pan", "4111"), ("CV2", "123"), ("oid", "O1"), ("Number", "md-token")].into_iter().collect();
        let raw = callback_raw(&cb);
        assert_eq!(raw["oid"], "O1");
        assert_eq!(raw["Number"], "md-token", "NestPay's `Number` is the MD token, not a PAN");
        assert!(raw.get("Pan").is_none() && raw.get("CV2").is_none());
    }

    #[test]
    fn fields_trim_and_fall_back() {
        let f: Fields = HashMap::from([("a".to_string(), " ".to_string()), ("b".to_string(), " 7 ".to_string())]).into();
        assert_eq!(f.get("a"), None);
        assert_eq!(f.first(&["a", "b"]).as_deref(), Some("7"));
        assert!(f.is("b", "7"));
    }

    #[test]
    fn form_body_skips_none() {
        assert_eq!(form_body([("a", Some("x y&z")), ("b", None), ("c", Some(""))]), "a=x+y%26z&c=");
    }
}
