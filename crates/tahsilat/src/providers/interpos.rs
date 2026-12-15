//! DenizBank InterVPOS ("InterPos") virtual POS.
//!
//! Supported payment models:
//! - [`StoreType::ThreeD`] (`3DModel`): after the bank's 3D Secure page the
//!   callback is verified and the money is captured with a form POST
//!   (`SecureType=NonSecure`) that forwards `MD`, `PayerTxnId`, `Eci` and
//!   `PayerAuthenticationCode`.
//! - [`StoreType::ThreeDPay`] (`3DPay`): the bank captures; the verified
//!   callback is the final answer.
//! - [`StoreType::ThreeDHost`] (`3DHost`): like `3DPay`, with the card entered
//!   on the bank's page, so the form carries no card data.
//!
//! URLs (test host `test.inter-vpos.com.tr`, production `inter-vpos.com.tr`):
//! the 3D form and every server call (capture, refund, cancel, status) use
//! `/mpi/Default.aspx`; 3D host uses `/mpi/3DHost.aspx`. Server calls are
//! form-urlencoded and answered in `Key=Value;;Key=Value` text, not XML. Like
//! PHP's `http_build_query`, null fields (e.g. `OrderId` on a cancel) are left out.
//!
//! Hashes follow mews/pos: SHA-1, raw digest, base64, empty separator. The form
//! hash is `ShopCode OrderId PurchAmount OkUrl FailUrl TxnType InstallmentCount
//! Rnd MerchantPass`. The callback `HASH` covers the values named in the
//! callback's `HASHPARAMS`, joined, plus the merchant pass. Unlike mews, it is
//! checked in every model.

use std::collections::{BTreeMap, HashMap};

use async_trait::async_trait;

use crate::crypto::{ct_eq, random_alphanumeric, sha1_b64};
use crate::error::{Error, Result};
use crate::gateway::{CallbackClaims, Gateway, ProviderKind};
use crate::money::{Amount, Currency};
use crate::types::*;

pub const TEST_GATE_URL: &str = "https://test.inter-vpos.com.tr/mpi/Default.aspx";
pub const TEST_HOST_URL: &str = "https://test.inter-vpos.com.tr/mpi/3DHost.aspx";
pub const TEST_API_URL: &str = "https://test.inter-vpos.com.tr/mpi/Default.aspx";
pub const PRODUCTION_GATE_URL: &str = "https://inter-vpos.com.tr/mpi/Default.aspx";
pub const PRODUCTION_HOST_URL: &str = "https://inter-vpos.com.tr/mpi/3DHost.aspx";
pub const PRODUCTION_API_URL: &str = "https://inter-vpos.com.tr/mpi/Default.aspx";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum StoreType {
    /// `3DModel`: you capture with a form POST after 3D Secure.
    #[default]
    ThreeD,
    /// `3DPay`: the bank captures; the callback carries the result.
    ThreeDPay,
    /// `3DHost`: like `3DPay`, with the card entered on the bank's page.
    ThreeDHost,
}

impl StoreType {
    /// The bank's `SecureType` value.
    pub fn as_str(self) -> &'static str {
        match self {
            StoreType::ThreeD => "3DModel",
            StoreType::ThreeDPay => "3DPay",
            StoreType::ThreeDHost => "3DHost",
        }
    }
}

/// Credentials from the bank. `user_code`/`user_pass` are the *API* user.
#[derive(Clone)]
pub struct InterposConfig {
    pub shop_code: String,
    pub user_code: String,
    pub user_pass: String,
    /// The 3D secret ("MerchantPass").
    pub merchant_pass: String,
    pub gate_url: String,
    pub host_url: String,
    pub api_url: String,
    pub store_type: StoreType,
    /// Accept `mdStatus` 2, 3, 4 (card not enrolled). Off by default because the
    /// merchant then carries the chargeback risk.
    pub allow_half_3d: bool,
}

impl std::fmt::Debug for InterposConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InterposConfig")
            .field("shop_code", &self.shop_code)
            .field("user_code", &self.user_code)
            .field("user_pass", &"***")
            .field("merchant_pass", &"***")
            .field("gate_url", &self.gate_url)
            .field("host_url", &self.host_url)
            .field("api_url", &self.api_url)
            .field("store_type", &self.store_type)
            .field("allow_half_3d", &self.allow_half_3d)
            .finish()
    }
}

impl InterposConfig {
    /// DenizBank production URLs.
    pub fn new(
        shop_code: impl Into<String>,
        user_code: impl Into<String>,
        user_pass: impl Into<String>,
        merchant_pass: impl Into<String>,
    ) -> Self {
        InterposConfig {
            shop_code: shop_code.into(),
            user_code: user_code.into(),
            user_pass: user_pass.into(),
            merchant_pass: merchant_pass.into(),
            gate_url: PRODUCTION_GATE_URL.into(),
            host_url: PRODUCTION_HOST_URL.into(),
            api_url: PRODUCTION_API_URL.into(),
            store_type: StoreType::ThreeD,
            allow_half_3d: false,
        }
    }

    /// Same as [`InterposConfig::new`] but pointed at DenizBank's test environment.
    pub fn new_test(
        shop_code: impl Into<String>,
        user_code: impl Into<String>,
        user_pass: impl Into<String>,
        merchant_pass: impl Into<String>,
    ) -> Self {
        let mut c = Self::new(shop_code, user_code, user_pass, merchant_pass);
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

pub struct Interpos {
    config: InterposConfig,
    http: reqwest::Client,
}

impl std::fmt::Debug for Interpos {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Interpos").field("config", &self.config).finish()
    }
}

// ---------------------------------------------------------------- hashes

/// The 3D form hash: `base64(sha1(ShopCode + OrderId + PurchAmount + OkUrl +
/// FailUrl + TxnType + InstallmentCount + Rnd + MerchantPass))`. `parts` is
/// those eight values in that order, exactly as posted.
pub fn form_hash(parts: [&str; 8], merchant_pass: &str) -> String {
    sha1_b64(format!("{}{merchant_pass}", parts.concat()).as_bytes())
}

/// The callback hash: `base64(sha1(concat(values of the HASHPARAMS names) +
/// MerchantPass))`. Missing fields count as empty; the trailing empty name that
/// `HASHPARAMS` ends with adds nothing.
pub fn callback_hash(hash_params: &str, merchant_pass: &str, cb: &Callback) -> String {
    let values: String = hash_params.split(':').map(|name| cb.get(name).unwrap_or_default()).collect();
    sha1_b64(format!("{values}{merchant_pass}").as_bytes())
}

/// Fields that must be covered by `HASHPARAMS`: without them a replayed hash
/// could vouch for a different order, amount or 3D result.
const REQUIRED_HASH_PARAMS: &[&str] = &["PurchAmount", "Currency", "OrderId", "ProcReturnCode", "mdStatus"];

/// `1`, `1.1`, `100.25`, `10`: the shortest dotted form, as PHP prints floats.
fn plain_amount(a: Amount) -> String {
    let (major, minor) = (a.minor() / 100, a.minor() % 100);
    match minor {
        0 => major.to_string(),
        m if m % 10 == 0 => format!("{major}.{}", m / 10),
        m => format!("{major}.{m:02}"),
    }
}

/// Parses a callback/response amount such as `1,01` or `1.234,56`.
fn parse_amount(s: &str) -> Option<Amount> {
    let s = if s.contains(',') { s.replace('.', "").replace(',', ".") } else { s.to_string() };
    Amount::parse_rounded(&s).ok()
}

fn installment_field(n: u8) -> String {
    if n <= 1 {
        String::new()
    } else {
        n.to_string()
    }
}

/// DenizBank's `CardType`: VISA 0, MASTERCARD 1, AMEX 2, TROY 3, empty if unknown.
fn card_type(pan: &str) -> &'static str {
    let p = |n: usize| pan.get(..n).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    if pan.starts_with("9792") {
        "3"
    } else if pan.starts_with('4') {
        "0"
    } else if (51..=55).contains(&p(2)) || (2221..=2720).contains(&p(4)) {
        "1"
    } else if matches!(p(2), 34 | 37) {
        "2"
    } else {
        ""
    }
}

// ---------------------------------------------------------------- server API

/// `Key=Value;;Key=Value` (sometimes `;;;`) answer, split on the first `=`.
fn parse_response(body: &str) -> Result<HashMap<String, String>> {
    let mut out = HashMap::new();
    for chunk in body.trim().replace(";;;", ";;").split(";;") {
        let chunk = chunk.trim();
        if chunk.is_empty() {
            continue;
        }
        let (k, v) = chunk
            .split_once('=')
            .ok_or_else(|| Error::Protocol(format!("DenizBank response chunk without `=`: {chunk:?}")))?;
        out.insert(k.trim().to_string(), v.trim().to_string());
    }
    if out.is_empty() {
        return Err(Error::Protocol("empty DenizBank response".into()));
    }
    Ok(out)
}

/// Form-urlencoded body. `None` values are dropped, like `http_build_query`
/// drops PHP nulls; empty strings are kept (`Key=`).
fn form_body(fields: &[(&str, Option<&str>)]) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in fields {
        if let Some(v) = v {
            s.append_pair(k, v);
        }
    }
    s.finish()
}

#[derive(Debug, Default)]
struct InterposResponse(HashMap<String, String>);

impl InterposResponse {
    fn get(&self, k: &str) -> Option<String> {
        self.0.get(k).filter(|v| !v.is_empty()).cloned()
    }

    fn approved(&self) -> bool {
        self.0.get("ProcReturnCode").map(String::as_str) == Some("00")
    }

    fn decline(&self) -> Decline {
        Decline {
            code: self.get("ErrorCode").or_else(|| self.get("ProcReturnCode")),
            message: self.get("ErrorMessage"),
        }
    }

    fn raw(&self) -> serde_json::Value {
        serde_json::to_value(&self.0).unwrap_or_default()
    }
}

impl Interpos {
    pub fn new(config: InterposConfig) -> Self {
        Self::with_client(config, crate::default_http_client())
    }

    pub fn with_client(config: InterposConfig, http: reqwest::Client) -> Self {
        Interpos { config, http }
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
            [&c.shop_code, &req.order_id, &amount, &req.callback_url, &req.callback_url, txn_type, &installment, rnd],
            &c.merchant_pass,
        );
        let mut fields: Vec<(String, String)> = [
            ("ShopCode", c.shop_code.clone()),
            ("TxnType", txn_type.into()),
            ("SecureType", c.store_type.as_str().into()),
            ("PurchAmount", amount),
            ("OrderId", req.order_id.clone()),
            ("OkUrl", req.callback_url.clone()),
            ("FailUrl", req.callback_url.clone()),
            ("Rnd", rnd.into()),
            ("Lang", req.locale.as_str().into()),
            ("Currency", req.currency.iso_numeric().into()),
            ("InstallmentCount", installment),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        let action = if c.store_type == StoreType::ThreeDHost {
            c.host_url.clone()
        } else {
            fields.extend(
                [
                    ("CardType", card_type(&req.card.number).to_string()),
                    ("Pan", req.card.number.clone()),
                    ("Expiry", format!("{}{}", req.card.month_2(), req.card.year_2())),
                    ("Cvv2", req.card.cvv.clone()),
                ]
                .map(|(k, v)| (k.to_string(), v)),
            );
            c.gate_url.clone()
        };
        fields.push(("Hash".into(), hash));
        Ok(HtmlForm { action, fields })
    }

    /// Checks the `HASH` the bank put on a callback.
    pub fn verify_callback(&self, cb: &Callback) -> Result<()> {
        let received =
            cb.get("HASH").filter(|h| !h.is_empty()).ok_or(Error::InvalidSignature("callback has no HASH"))?;
        let params = cb.get("HASHPARAMS").filter(|p| !p.is_empty()).ok_or(Error::InvalidSignature("no HASHPARAMS"))?;
        let names: Vec<&str> = params.split(':').collect();
        if !REQUIRED_HASH_PARAMS.iter().all(|r| names.contains(r)) {
            return Err(Error::InvalidSignature("HASHPARAMS does not cover the order, amount and 3D result"));
        }
        let expected = callback_hash(params, &self.config.merchant_pass, cb);
        if ct_eq(&expected, received) {
            Ok(())
        } else {
            Err(Error::InvalidSignature("InterPos callback HASH"))
        }
    }

    fn md_status_ok(&self, md: &str) -> bool {
        md == "1" || (self.config.allow_half_3d && matches!(md, "2" | "3" | "4"))
    }

    /// `UserCode`, `UserPass`, `ShopCode`, then the operation's own fields.
    async fn call(&self, rest: &[(&str, Option<&str>)]) -> Result<InterposResponse> {
        let c = &self.config;
        let mut fields: Vec<(&str, Option<&str>)> =
            vec![("UserCode", Some(&c.user_code)), ("UserPass", Some(&c.user_pass)), ("ShopCode", Some(&c.shop_code))];
        fields.extend_from_slice(rest);
        let response = self
            .http
            .post(&c.api_url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(form_body(&fields))
            .send()
            .await?;
        let bytes = response.bytes().await?;
        // UNVERIFIED: the response charset; mews treats it as UTF-8 and the
        // sampled messages are ASCII.
        Ok(InterposResponse(parse_response(&String::from_utf8_lossy(&bytes))?))
    }

    async fn operation(&self, order_id: &str, rest: &[(&str, Option<&str>)]) -> Result<OperationResult> {
        let r = self.call(rest).await?;
        let ok = r.approved();
        Ok(OperationResult {
            success: ok,
            order_id: order_id.to_string(),
            reference: r.get("TransId").or_else(|| r.get("HostRefNum")),
            decline: (!ok).then(|| r.decline()),
            raw: r.raw(),
        })
    }
}

#[async_trait]
impl Gateway for Interpos {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Interpos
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
            // The callback may not echo the installment count, and the 3D-model
            // capture must repeat it; keep it from the start.
            resume: Some(ResumeState(format!("installment={}", req.installment))),
        })
    }

    async fn complete_3ds(&self, cb: &Callback) -> Result<Payment> {
        self.complete(cb, None).await
    }

    async fn complete_3ds_resumed(&self, cb: &Callback, resume: Option<&ResumeState>) -> Result<Payment> {
        let installment =
            resume.and_then(|r| r.0.strip_prefix("installment=").and_then(|n| n.parse::<u8>().ok())).map(|n| n.max(1));
        self.complete(cb, installment).await
    }

    async fn refund(&self, req: &RefundRequest) -> Result<OperationResult> {
        let amount = plain_amount(req.amount);
        // UNVERIFIED: no currency on a refund; mews sends none.
        self.operation(
            &req.order_id,
            &[
                ("OrderId", None),
                ("orgOrderId", Some(&req.order_id)),
                ("PurchAmount", Some(&amount)),
                ("TxnType", Some("Refund")),
                ("SecureType", Some("NonSecure")),
                ("Lang", Some("tr")),
                ("MOTO", Some("0")),
            ],
        )
        .await
    }

    async fn cancel(&self, req: &CancelRequest) -> Result<OperationResult> {
        self.operation(
            &req.order_id,
            &[
                ("OrderId", None),
                ("orgOrderId", Some(&req.order_id)),
                ("TxnType", Some("Void")),
                ("SecureType", Some("NonSecure")),
                ("Lang", Some("tr")),
            ],
        )
        .await
    }

    async fn status(&self, req: &StatusRequest) -> Result<Payment> {
        let r = self
            .call(&[
                ("OrderId", None),
                ("orgOrderId", Some(&req.order_id)),
                ("TxnType", Some("StatusHistory")),
                ("SecureType", Some("NonSecure")),
                ("Lang", Some("tr")),
            ])
            .await?;
        if !r.approved() {
            let d = r.decline();
            return Err(Error::provider(
                d.code.unwrap_or_default(),
                d.message.unwrap_or_else(|| "order not found".into()),
            ));
        }
        let amount = r.get("PurchAmount").as_deref().and_then(parse_amount);
        let refunded = r.get("RefundedAmount").as_deref().and_then(parse_amount).filter(|a| *a != Amount::ZERO);
        // `1.1.0001 00:00:00` means "never voided".
        let voided = r.get("VoidDate").is_some_and(|d| !d.starts_with("1.1.0001"));
        // UNVERIFIED: mews has no sample of a successful status answer. `TxnStat`
        // `Y`/`N` is assumed to mean captured/not; anything else is Pending.
        let status = match (voided, refunded, r.get("TxnStat").as_deref()) {
            (true, _, _) => PaymentStatus::Cancelled,
            (_, Some(done), _) => match amount {
                Some(total) if done < total => PaymentStatus::PartiallyRefunded,
                _ => PaymentStatus::Refunded,
            },
            (_, None, Some("Y")) => PaymentStatus::Approved,
            (_, None, Some("N")) => PaymentStatus::Declined,
            _ => PaymentStatus::Pending,
        };
        Ok(Payment {
            order_id: req.order_id.clone(),
            status,
            amount,
            currency: None,
            installment: None,
            provider_payment_id: r.get("TransId"),
            auth_code: r.get("AuthCode"),
            host_reference: r.get("HostRefNum"),
            decline: None,
            raw: r.raw(),
        })
    }
}

fn callback_raw(cb: &Callback) -> serde_json::Value {
    // The bank sends a masked `Pan`; drop anything card-like all the same.
    let safe: BTreeMap<&String, &String> = cb
        .fields
        .iter()
        .filter(|(k, _)| !matches!(k.to_ascii_lowercase().as_str(), "pan" | "cvv2" | "expiry" | "cardholdername"))
        .collect();
    serde_json::to_value(safe).unwrap_or_default()
}

/// Meaning of an InterPos `mdStatus`.
pub fn md_status_message(md: &str) -> &'static str {
    match md {
        "1" => "Full 3D Secure authentication",
        "2" | "3" | "4" => "Half 3D Secure: card or issuer not enrolled",
        "0" => "3D Secure authentication failed",
        _ => "3D Secure was not completed",
    }
}

impl Interpos {
    /// The 3D completion; `resume_installment` is the count from `start_3ds`, when known.
    async fn complete(&self, cb: &Callback, resume_installment: Option<u8>) -> Result<Payment> {
        // Checked first, in every model and whatever the 3D status says.
        self.verify_callback(cb)?;
        let oid = cb.get("OrderId").unwrap_or_default().to_string();
        let md_status = cb.get("mdStatus").unwrap_or_default();
        // `3DStatus` is not under the hash but `mdStatus` is, and they carry the
        // same value. A callback where they disagree has been edited.
        // UNVERIFIED: that the two always agree on genuine callbacks.
        if cb.get("3DStatus").is_some_and(|s| !s.is_empty() && s != md_status) {
            return Err(Error::InvalidSignature("3DStatus differs from the hashed mdStatus"));
        }
        let amount = cb.get("PurchAmount").and_then(parse_amount);
        let currency = cb.get("Currency").and_then(Currency::from_code);
        // UNVERIFIED: the callback is not documented to echo `InstallmentCount`.
        // Without it a 3D-model capture falls back to a single payment.
        let installment_raw = cb.get("InstallmentCount").unwrap_or_default();
        let installment =
            resume_installment.or_else(|| installment_raw.parse::<u8>().ok().map(|n| n.max(1))).or(Some(1));
        let declined = |code: Option<String>, message: Option<String>| Payment {
            order_id: oid.clone(),
            status: PaymentStatus::Declined,
            amount,
            currency,
            installment,
            provider_payment_id: None,
            auth_code: None,
            host_reference: None,
            decline: Some(Decline { code, message }),
            raw: callback_raw(cb),
        };
        let filled = |k: &str| cb.get(k).filter(|v| !v.is_empty()).map(String::from);

        if !self.md_status_ok(md_status) {
            let code = filled("ErrorCode")
                .or_else(|| filled("ProcReturnCode"))
                .or_else(|| Some(format!("mdStatus={md_status}")));
            let message = filled("ErrorMessage").or_else(|| Some(md_status_message(md_status).into()));
            return Ok(declined(code, message));
        }

        match self.config.store_type {
            StoreType::ThreeDPay | StoreType::ThreeDHost => {
                if cb.get("ProcReturnCode") != Some("00") {
                    return Ok(declined(
                        filled("ErrorCode").or_else(|| filled("ProcReturnCode")),
                        filled("ErrorMessage"),
                    ));
                }
                Ok(Payment {
                    order_id: oid.clone(),
                    status: PaymentStatus::Approved,
                    amount,
                    currency,
                    installment,
                    provider_payment_id: filled("TransId"),
                    auth_code: filled("AuthCode"),
                    host_reference: filled("HostRefNum"),
                    decline: None,
                    raw: callback_raw(cb),
                })
            }
            StoreType::ThreeD => {
                // Order id, amount and currency are under the callback hash, so
                // they are exactly what the shopper authenticated.
                let amount_str = plain_amount(amount.ok_or_else(|| Error::Protocol("callback PurchAmount".into()))?);
                let currency_code = currency.ok_or_else(|| Error::Protocol("callback Currency".into()))?.iso_numeric();
                let md = cb.require("MD")?;
                let installment_param = installment_field(installment.unwrap_or(1));
                let r = self
                    .call(&[
                        ("TxnType", Some("Auth")),
                        ("SecureType", Some("NonSecure")),
                        ("OrderId", Some(&oid)),
                        ("PurchAmount", Some(&amount_str)),
                        ("Currency", Some(currency_code)),
                        ("InstallmentCount", Some(&installment_param)),
                        ("MD", Some(md)),
                        ("PayerTxnId", Some(cb.get("PayerTxnId").unwrap_or_default())),
                        ("Eci", Some(cb.get("Eci").unwrap_or_default())),
                        ("PayerAuthenticationCode", Some(cb.get("PayerAuthenticationCode").unwrap_or_default())),
                        ("MOTO", Some("0")),
                        ("Lang", Some("tr")),
                    ])
                    .await?;
                let approved = r.approved();
                Ok(Payment {
                    order_id: oid.clone(),
                    status: if approved { PaymentStatus::Approved } else { PaymentStatus::Declined },
                    amount,
                    currency,
                    installment,
                    provider_payment_id: r.get("TransId"),
                    auth_code: r.get("AuthCode"),
                    host_reference: r.get("HostRefNum"),
                    decline: (!approved).then(|| r.decline()),
                    raw: r.raw(),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gateway() -> Interpos {
        Interpos::new(InterposConfig::new_test("3123", "InterTestApi", "3", "gDg1N"))
    }

    #[test]
    fn amounts_print_like_php_floats() {
        for (minor, want) in [(10_025, "100.25"), (1_000, "10"), (12_310, "123.1"), (101, "1.01"), (5, "0.05")] {
            assert_eq!(plain_amount(Amount::from_minor(minor)), want);
        }
    }

    #[test]
    fn callback_amounts_use_a_comma() {
        assert_eq!(parse_amount("1,01"), Some(Amount::from_minor(101)));
        assert_eq!(parse_amount("1.234,56"), Some(Amount::from_minor(123_456)));
        assert_eq!(parse_amount("10"), Some(Amount::from_minor(1000)));
        assert_eq!(parse_amount("x"), None);
    }

    #[test]
    fn single_payment_installment_is_empty() {
        assert_eq!(installment_field(1), "");
        assert_eq!(installment_field(6), "6");
    }

    #[test]
    fn card_types() {
        assert_eq!(card_type("4111111111111111"), "0");
        assert_eq!(card_type("5528790000000008"), "1");
        assert_eq!(card_type("2223000048400011"), "1");
        assert_eq!(card_type("378282246310005"), "2");
        assert_eq!(card_type("9792123412341234"), "3");
        assert_eq!(card_type("6011000000000004"), "");
    }

    #[test]
    fn form_body_drops_nulls_and_encodes() {
        let body = form_body(&[("OrderId", None), ("a", Some("x y&z")), ("InstallmentCount", Some(""))]);
        assert_eq!(body, "a=x+y%26z&InstallmentCount=");
    }

    #[test]
    fn parses_response_text() {
        let m =
            parse_response("OrderId=1;;ProcReturnCode=00;;;AuthCode=a=b;;ErrorMessage=;;TRXDATE=09.08.2024 10:40:34")
                .unwrap();
        assert_eq!(m["AuthCode"], "a=b");
        assert_eq!(m["ErrorMessage"], "");
        assert_eq!(m["TRXDATE"], "09.08.2024 10:40:34");
        assert!(parse_response("garbage").is_err());
        assert!(parse_response("").is_err());
    }

    #[test]
    fn form_hash_is_over_the_posted_fields_and_drops_nothing_null() {
        let mut req = crate::testing::sample_request("https://shop.example/cb");
        req.installment = 3;
        let form = gateway().form_with_rnd(&req, "ABCDEF").unwrap();
        let get = |k: &str| form.fields.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str()).unwrap();
        let want = form_hash(
            [
                get("ShopCode"),
                get("OrderId"),
                get("PurchAmount"),
                get("OkUrl"),
                get("FailUrl"),
                get("TxnType"),
                get("InstallmentCount"),
                get("Rnd"),
            ],
            "gDg1N",
        );
        assert_eq!(get("Hash"), want);
        assert_eq!(get("PurchAmount"), "149.9");
        assert_eq!(get("CardType"), "1");
        assert_eq!(get("Expiry"), "1230");
        assert_eq!(get("Lang"), "tr");
        assert_eq!(form.fields.last().unwrap().0, "Hash");
        assert_eq!(form.action, TEST_GATE_URL);
    }

    #[test]
    fn single_payment_form_posts_an_empty_installment() {
        let form = gateway().form_with_rnd(&crate::testing::sample_request("https://shop.example/cb"), "R").unwrap();
        assert!(form.fields.iter().any(|(k, v)| k == "InstallmentCount" && v.is_empty()));
    }

    #[test]
    fn host_form_has_no_card() {
        let gw = Interpos::new(InterposConfig::new_test("s", "u", "p", "k").store_type(StoreType::ThreeDHost));
        let form = gw.form_with_rnd(&crate::testing::sample_request("https://shop.example/cb"), "R").unwrap();
        assert_eq!(form.action, TEST_HOST_URL);
        assert!(!form.fields.iter().any(|(k, _)| matches!(k.as_str(), "Pan" | "Cvv2" | "Expiry" | "CardType")));
    }

    #[test]
    fn debug_hides_secrets() {
        let s = format!("{:?}", gateway());
        assert!(!s.contains("gDg1N") && !s.contains("\"3\""));
    }
}
