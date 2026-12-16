//! QNB (Finansbank) PayFor virtual POS ("PayForPos", `MbrId` 5).
//!
//! Supported payment models:
//! - [`StoreType::ThreeD`] (`3DModel`): after the bank's 3D Secure page the
//!   callback is verified and the money is captured with an XML
//!   `3DModelPayment` call that only needs the callback's `RequestGuid`.
//! - [`StoreType::ThreeDPay`] (`3DPay`): the bank captures; the verified
//!   callback is the final answer.
//! - [`StoreType::ThreeDHost`] (`3DHost`): same as `3DPay`, but the shopper
//!   types the card on the bank's page, so the form carries no card data.
//!
//! URLs (test / production, host `vpostest.qnb.com.tr` / `vpos.qnb.com.tr`):
//! the 3D form goes to `/Gateway/Default.aspx` (`/Gateway/3DHost.aspx` for
//! 3D host); refund, cancel, status and capture all POST XML to
//! `/Gateway/XMLGate.aspx`.
//!
//! Hashes follow mews/pos: SHA-1, raw digest, base64, empty separator. The form
//! hash is `MbrId OrderId PurchAmount OkUrl FailUrl TxnType InstallmentCount Rnd
//! StoreKey`. The callback `ResponseHash` covers `MerchantId StoreKey OrderId
//! AuthCode ProcReturnCode 3DStatus ResponseRnd UserCode`; it does **not** cover
//! the amount, so compare `Payment.amount` with your own order. SHA-256 is used
//! when `HashType` says so (the bank does that for some early errors). Unlike
//! mews, the callback hash is checked in every model and for every status.

use async_trait::async_trait;

use crate::crypto::{ct_eq, random_alphanumeric, sha1_b64, sha256_b64};
use crate::error::{Error, Result};
use crate::gateway::{CallbackClaims, Gateway, ProviderKind};
use crate::money::{Amount, Currency};
use crate::secret::Secret;
use crate::types::*;

use super::kit::{self, plain_amount, BankAnswer, Echo, Fields, Ids};
use super::xml::tag;

pub use crate::StoreType;

pub const TEST_GATE_URL: &str = "https://vpostest.qnb.com.tr/Gateway/Default.aspx";
pub const TEST_HOST_URL: &str = "https://vpostest.qnb.com.tr/Gateway/3DHost.aspx";
pub const TEST_API_URL: &str = "https://vpostest.qnb.com.tr/Gateway/XMLGate.aspx";
pub const PRODUCTION_GATE_URL: &str = "https://vpos.qnb.com.tr/Gateway/Default.aspx";
pub const PRODUCTION_HOST_URL: &str = "https://vpos.qnb.com.tr/Gateway/3DHost.aspx";
pub const PRODUCTION_API_URL: &str = "https://vpos.qnb.com.tr/Gateway/XMLGate.aspx";

/// Credentials from the bank. `user_code`/`user_pass` are the *API* user.
#[derive(Clone, Debug)]
pub struct PayforConfig {
    pub merchant_id: String,
    pub user_code: String,
    pub user_pass: Secret,
    /// The 3D Secure password ("MerchantPass").
    pub store_key: Secret,
    /// `5` for QNB.
    pub mbr_id: String,
    pub gate_url: String,
    pub host_url: String,
    pub api_url: String,
    pub store_type: StoreType,
    /// Accept `3DStatus` 2, 3, 4 (card not enrolled). Off by default because the
    /// merchant then carries the chargeback risk.
    // UNVERIFIED: mews only accepts `3DStatus == 1` for PayFor; with this flag
    // on we also accept 2, 3 and 4 like the other Turkish banks do.
    pub allow_half_3d: bool,
}

impl PayforConfig {
    /// QNB production URLs.
    pub fn new(
        merchant_id: impl Into<String>,
        user_code: impl Into<String>,
        user_pass: impl Into<Secret>,
        store_key: impl Into<Secret>,
    ) -> Self {
        PayforConfig {
            merchant_id: merchant_id.into(),
            user_code: user_code.into(),
            user_pass: user_pass.into(),
            store_key: store_key.into(),
            mbr_id: "5".into(),
            gate_url: PRODUCTION_GATE_URL.into(),
            host_url: PRODUCTION_HOST_URL.into(),
            api_url: PRODUCTION_API_URL.into(),
            store_type: StoreType::ThreeD,
            allow_half_3d: false,
        }
    }

    /// Same as [`PayforConfig::new`] but pointed at QNB's test environment.
    pub fn new_test(
        merchant_id: impl Into<String>,
        user_code: impl Into<String>,
        user_pass: impl Into<Secret>,
        store_key: impl Into<Secret>,
    ) -> Self {
        let mut c = Self::new(merchant_id, user_code, user_pass, store_key);
        c.gate_url = TEST_GATE_URL.into();
        c.host_url = TEST_HOST_URL.into();
        c.api_url = TEST_API_URL.into();
        c
    }

    pub fn store_type(mut self, t: StoreType) -> Self {
        self.store_type = t;
        self
    }
}

#[derive(Debug)]
pub struct Payfor {
    config: PayforConfig,
    http: reqwest::Client,
}

// ---------------------------------------------------------------- hashes

/// The 3D form hash: `base64(sha1(MbrId + OrderId + PurchAmount + OkUrl +
/// FailUrl + TxnType + InstallmentCount + Rnd + StoreKey))`. `parts` is those
/// eight values in that order, exactly as posted.
pub fn form_hash(parts: [&str; 8], store_key: &str) -> String {
    kit::sha1_form_hash(parts, store_key)
}

/// Algorithm behind a callback `ResponseHash`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashAlgo {
    Sha1,
    Sha256,
}

/// The callback hash: `base64(algo(MerchantId + StoreKey + OrderId + AuthCode +
/// ProcReturnCode + 3DStatus + ResponseRnd + UserCode))`. The first and last
/// three come from your config; the rest are read from `cb`, missing → empty.
pub fn response_hash(algo: HashAlgo, merchant_id: &str, store_key: &str, user_code: &str, cb: &Callback) -> String {
    let f = |k: &str| cb.get(k).unwrap_or_default();
    let plain = [
        merchant_id,
        store_key,
        f("OrderId"),
        f("AuthCode"),
        f("ProcReturnCode"),
        f("3DStatus"),
        f("ResponseRnd"),
        user_code,
    ]
    .concat();
    match algo {
        HashAlgo::Sha1 => sha1_b64(plain.as_bytes()),
        HashAlgo::Sha256 => sha256_b64(plain.as_bytes()),
    }
}

/// Parses a callback/response amount such as `1.01` (a comma is tolerated).
fn parse_amount(s: &str) -> Option<Amount> {
    Amount::parse_rounded(&s.replace(',', ".")).ok()
}

fn installment_field(n: u8) -> String {
    if n <= 1 {
        "0".into()
    } else {
        n.to_string()
    }
}

// ---------------------------------------------------------------- XML API

/// A parsed `PayforResponse`.
#[derive(Debug, Default)]
struct PayforResponse(Fields);

impl PayforResponse {
    fn get(&self, key: &str) -> Option<String> {
        self.0.get(key)
    }
}

impl BankAnswer for PayforResponse {
    fn approved(&self) -> bool {
        self.0.is("ProcReturnCode", "00")
    }

    fn decline(&self) -> Decline {
        Decline { code: self.get("ProcReturnCode"), message: self.get("ErrMsg") }
    }

    fn raw(&self) -> serde_json::Value {
        self.0.raw()
    }

    fn reference(&self) -> Option<String> {
        self.0.first(&["TransId", "HostRefNum"])
    }
}

impl Payfor {
    pub fn new(config: PayforConfig) -> Self {
        Self::with_client(config, crate::default_http_client())
    }

    pub fn with_client(config: PayforConfig, http: reqwest::Client) -> Self {
        Payfor { config, http }
    }

    /// The form the shopper's browser posts to the bank's 3D gate.
    pub fn form(&self, req: &PaymentRequest) -> Result<HtmlForm> {
        self.form_with_rnd(req, &random_alphanumeric(24))
    }

    fn form_with_rnd(&self, req: &PaymentRequest, rnd: &str) -> Result<HtmlForm> {
        req.validate()?;
        let c = &self.config;
        let amount = plain_amount(req.amount);
        let installment = installment_field(req.installment);
        let txn_type = "Auth";
        let hash = form_hash(
            [&c.mbr_id, &req.order_id, &amount, &req.callback_url, &req.callback_url, txn_type, &installment, rnd],
            &c.store_key,
        );
        let mut fields: Vec<(String, String)> = [
            ("MbrId", c.mbr_id.clone()),
            ("MerchantID", c.merchant_id.clone()),
            ("UserCode", c.user_code.clone()),
            ("OrderId", req.order_id.clone()),
            ("Lang", req.locale.as_str().to_ascii_uppercase()),
            ("SecureType", kit::secure_type(c.store_type).into()),
            ("TxnType", txn_type.into()),
            ("PurchAmount", amount),
            ("InstallmentCount", installment),
            ("Currency", req.currency.iso_numeric().into()),
            ("OkUrl", req.callback_url.clone()),
            ("FailUrl", req.callback_url.clone()),
            ("Rnd", rnd.into()),
            ("Hash", hash),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        let action = if c.store_type == StoreType::ThreeDHost {
            c.host_url.clone()
        } else {
            fields.extend(
                [
                    ("CardHolderName", req.card.holder_name.clone()),
                    ("Pan", req.card.number.clone()),
                    ("Expiry", format!("{}{}", req.card.month_2(), req.card.year_2())),
                    ("Cvv2", req.card.cvv.clone()),
                ]
                .map(|(k, v)| (k.to_string(), v)),
            );
            c.gate_url.clone()
        };
        Ok(HtmlForm { action, fields })
    }

    /// Checks the `ResponseHash` the bank put on a callback.
    pub fn verify_callback(&self, cb: &Callback) -> Result<()> {
        let received = cb
            .get("ResponseHash")
            .filter(|h| !h.is_empty())
            .ok_or(Error::InvalidSignature("callback has no ResponseHash"))?;
        let algo = match cb.get("HashType").filter(|t| !t.is_empty()) {
            Some(t) if t.eq_ignore_ascii_case("sha1") => HashAlgo::Sha1,
            Some(t) if t.eq_ignore_ascii_case("sha256") => HashAlgo::Sha256,
            Some(_) => return Err(Error::InvalidSignature("unknown PayFor HashType")),
            // UNVERIFIED: one observed error callback (101310) has no HashType
            // and a 44 character SHA-256 hash; everything else is SHA-1.
            None if received.len() == 44 => HashAlgo::Sha256,
            None => HashAlgo::Sha1,
        };
        let c = &self.config;
        let expected = response_hash(algo, &c.merchant_id, &c.store_key, &c.user_code, cb);
        if ct_eq(&expected, received) {
            Ok(())
        } else {
            Err(Error::InvalidSignature("PayFor callback ResponseHash"))
        }
    }

    /// `<PayforRequest>` with the account block first, then `body`.
    fn request_xml(&self, body: &str, with_account: bool) -> String {
        let c = &self.config;
        let account = if with_account {
            [tag("MerchantId", &c.merchant_id), tag("UserCode", &c.user_code), tag("UserPass", &c.user_pass)].concat()
                + &tag("MbrId", &c.mbr_id)
        } else {
            String::new()
        };
        format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<PayforRequest>{account}{body}</PayforRequest>")
    }

    async fn call(&self, xml: String) -> Result<PayforResponse> {
        Ok(PayforResponse(kit::post_xml(&self.http, &self.config.api_url, Some(kit::XML), xml).await?))
    }
}

#[async_trait]
impl Gateway for Payfor {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Payfor
    }

    fn callback_claims(&self, cb: &Callback) -> CallbackClaims {
        CallbackClaims {
            order_id: cb.get("OrderId").filter(|s| !s.is_empty()).map(Into::into),
            provider_payment_id: None,
        }
    }

    async fn start_3ds(&self, req: &PaymentRequest) -> Result<ThreeDsSession> {
        req.validate()?;
        Ok(ThreeDsSession {
            order_id: req.order_id.clone(),
            provider_payment_id: None,
            next_action: NextAction::Form { form: self.form(req)? },
            resume: None,
        })
    }

    async fn complete_3ds(&self, cb: &Callback) -> Result<Payment> {
        // Checked first, in every model and whatever the 3D status says.
        self.verify_callback(cb)?;
        let echo = Echo {
            order_id: cb.get("OrderId").unwrap_or_default().to_string(),
            amount: cb.get("PurchAmount").and_then(parse_amount),
            currency: cb.get("Currency").and_then(Currency::from_code),
            installment: cb.get("InstallmentCount").and_then(|t| t.parse::<u8>().ok()).map(|n| n.max(1)),
        };
        let raw = kit::callback_raw(cb);
        let filled = |key: &str| cb.get(key).filter(|v| !v.is_empty()).map(String::from);
        let three_d = cb.get("3DStatus").unwrap_or_default();

        if !kit::md_status_ok(three_d, self.config.allow_half_3d) {
            let decline = Decline {
                code: filled("ProcReturnCode").or_else(|| Some(format!("3DStatus={three_d}"))),
                message: kit::md_status_decline(three_d, cb.get("ErrMsg")).message,
            };
            return Ok(echo.declined(decline, None, raw));
        }

        match self.config.store_type {
            StoreType::ThreeDPay | StoreType::ThreeDHost => {
                if cb.get("ProcReturnCode") != Some("00") {
                    let decline = Decline { code: cb.get("ProcReturnCode").map(Into::into), message: filled("ErrMsg") };
                    return Ok(echo.declined(decline, None, raw));
                }
                let ids = Ids { auth_code: filled("AuthCode"), host_reference: filled("HostRefNum"), ..Ids::default() };
                Ok(echo.approved(PaymentStatus::Approved, ids, raw))
            }
            StoreType::ThreeD => {
                // `RequestGuid` is `0` in error callbacks and valid for one use.
                let Some(guid) = filled("RequestGuid").filter(|g| g != "0") else {
                    let decline = Decline {
                        code: cb.get("ProcReturnCode").map(Into::into),
                        message: Some("callback has no RequestGuid".into()),
                    };
                    return Ok(echo.declined(decline, None, raw));
                };
                let body = [
                    tag("RequestGuid", &guid),
                    tag("UserCode", &self.config.user_code),
                    tag("UserPass", &self.config.user_pass),
                    tag("OrderId", &echo.order_id),
                    tag("SecureType", "3DModelPayment"),
                ]
                .concat();
                let r = self.call(self.request_xml(&body, false)).await?;
                let ids = Ids {
                    provider_payment_id: r.get("TransId"),
                    auth_code: r.get("AuthCode"),
                    host_reference: r.get("HostRefNum"),
                };
                Ok(echo.after_answer(PaymentStatus::Approved, &r, ids))
            }
        }
    }

    async fn refund(&self, req: &RefundRequest) -> Result<OperationResult> {
        let body = [
            tag("OrgOrderId", &req.order_id),
            tag("SecureType", "NonSecure"),
            tag("Lang", "TR"),
            tag("TxnType", "Refund"),
            tag("PurchAmount", &plain_amount(req.amount)),
            tag("Currency", req.currency.iso_numeric()),
        ]
        .concat();
        self.operation(&req.order_id, &body).await
    }

    async fn cancel(&self, req: &CancelRequest) -> Result<OperationResult> {
        // UNVERIFIED: the Void request carries a currency; mews always sends 949.
        let body = [
            tag("OrgOrderId", &req.order_id),
            tag("SecureType", "NonSecure"),
            tag("TxnType", "Void"),
            tag("Currency", Currency::Try.iso_numeric()),
            tag("Lang", "TR"),
        ]
        .concat();
        self.operation(&req.order_id, &body).await
    }

    async fn status(&self, req: &StatusRequest) -> Result<Payment> {
        let body = [
            tag("OrgOrderId", &req.order_id),
            tag("SecureType", "Inquiry"),
            tag("Lang", "TR"),
            tag("TxnType", "OrderInquiry"),
        ]
        .concat();
        let r = self.call(self.request_xml(&body, true)).await?;
        if !r.approved() {
            return Err(kit::lookup_error(r.decline()));
        }
        let amount = r.get("PurchAmount").as_deref().and_then(parse_amount);
        let refunded = r.get("RefundedAmount").as_deref().and_then(parse_amount).filter(|a| *a != Amount::ZERO);
        // UNVERIFIED: mews has no sample of a successful inquiry. Only report
        // Approved when the bank says the order is neither voided nor refunded;
        // anything else is Pending.
        let flag = |k: &str| r.get(k).map(|v| v.eq_ignore_ascii_case("true"));
        let status = match (flag("IsVoided"), flag("IsRefunded")) {
            (Some(true), _) => PaymentStatus::Cancelled,
            (_, Some(true)) => match (refunded, amount) {
                (Some(done), Some(total)) if done < total => PaymentStatus::PartiallyRefunded,
                _ => PaymentStatus::Refunded,
            },
            (Some(false), Some(false)) => PaymentStatus::Approved,
            _ => PaymentStatus::Pending,
        };
        Ok(Payment {
            order_id: req.order_id.clone(),
            status,
            amount,
            currency: r.get("Currency").as_deref().and_then(Currency::from_code),
            installment: r.get("InstallmentCount").and_then(|t| t.parse::<u8>().ok()).map(|n| n.max(1)),
            provider_payment_id: r.get("TransId"),
            auth_code: r.get("AuthCode"),
            host_reference: r.get("HostRefNum"),
            decline: None,
            raw: r.raw(),
        })
    }
}

impl Payfor {
    async fn operation(&self, order_id: &str, body: &str) -> Result<OperationResult> {
        Ok(self.call(self.request_xml(body, true)).await?.into_operation(order_id))
    }
}

/// Meaning of a PayFor `3DStatus`: the shared table, where `-1` also means the
/// authentication failed.
pub fn md_status_message(status: &str) -> &'static str {
    match status {
        "-1" => kit::md_status_message("0"),
        other => kit::md_status_message(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gateway() -> Payfor {
        Payfor::new(PayforConfig::new_test("085300000009704", "QNB_API_KULLANICI_3DPAY", "UcBN0", "12345678"))
    }

    #[test]
    fn amounts_print_like_php_floats() {
        for (minor, want) in
            [(10_001, "100.01"), (10_000, "100"), (110, "1.1"), (101, "1.01"), (14_990, "149.9"), (5, "0.05")]
        {
            assert_eq!(plain_amount(Amount::from_minor(minor)), want);
        }
    }

    #[test]
    fn single_payment_installment_is_zero() {
        assert_eq!(installment_field(1), "0");
        assert_eq!(installment_field(0), "0");
        assert_eq!(installment_field(3), "3");
    }

    #[test]
    fn form_hash_is_over_the_posted_fields() {
        let mut req = crate::testing::sample_request("https://shop.example/cb");
        req.installment = 3;
        let form = gateway().form_with_rnd(&req, "ABCDEF").unwrap();
        let get = |k: &str| form.fields.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str()).unwrap();
        let want = form_hash(
            [
                get("MbrId"),
                get("OrderId"),
                get("PurchAmount"),
                get("OkUrl"),
                get("FailUrl"),
                get("TxnType"),
                get("InstallmentCount"),
                get("Rnd"),
            ],
            "12345678",
        );
        assert_eq!(get("Hash"), want);
        assert_eq!(get("InstallmentCount"), "3");
        assert_eq!(get("PurchAmount"), "149.9");
        assert_eq!(get("Expiry"), "1230");
        assert_eq!(get("Lang"), "TR");
        assert_eq!(form.action, TEST_GATE_URL);
    }

    #[test]
    fn host_form_has_no_card() {
        let gw = Payfor::new(PayforConfig::new_test("m", "u", "p", "k").store_type(StoreType::ThreeDHost));
        let form = gw.form_with_rnd(&crate::testing::sample_request("https://shop.example/cb"), "R").unwrap();
        assert_eq!(form.action, TEST_HOST_URL);
        assert!(!form.fields.iter().any(|(k, _)| matches!(k.as_str(), "Pan" | "Cvv2" | "Expiry" | "CardHolderName")));
    }

    #[test]
    fn debug_hides_secrets() {
        let s = format!("{:?}", gateway());
        assert!(!s.contains("12345678") && !s.contains("UcBN0"));
    }

    #[test]
    fn md_status_meanings() {
        assert_eq!(md_status_message("-1"), md_status_message("0"));
        assert!(md_status_message("3").contains("Half"));
    }

    #[test]
    fn parses_response_with_whitespace() {
        let xml = "<?xml version=\"1.0\"?>\r\n<PayforResponse>\r\n  <ProcReturnCode>00</ProcReturnCode>\r\n  <ErrMsg>Onayland\u{131}</ErrMsg>\r\n  <AuthCode></AuthCode>\r\n</PayforResponse>";
        let r = PayforResponse(super::super::xml::parse_xml(xml).unwrap().into());
        assert!(r.approved());
        assert_eq!(r.get("ErrMsg").as_deref(), Some("Onayland\u{131}"));
        assert_eq!(r.get("AuthCode"), None);
    }
}
