//! PayTR Direct API (<https://dev.paytr.com>).
//!
//! Every token is `base64(HMAC-SHA256(merchant_key, fields… + merchant_salt))`
//! with a per-endpoint field order taken from PayTR's official samples. The
//! callback is the only place the salt is *second*.
//!
//! Flow: [`Gateway::start_3ds`] returns a form the shopper's browser POSTs to
//! PayTR. PayTR runs 3D Secure and then calls your **Bildirim URL** (set in the
//! PayTR panel) server-to-server; pass that request to
//! [`Gateway::complete_3ds`] and answer with the plain text `OK`
//! ([`CALLBACK_RESPONSE`]). The browser return is not authoritative.

use async_trait::async_trait;
use serde_json::Value;

use crate::crypto::{b64, ct_eq, hmac_sha256_b64, random_alphanumeric};
use crate::error::{Error, Result};
use crate::gateway::{CallbackClaims, Completion, Gateway, ProviderKind};
use crate::money::{Amount, Currency};
use crate::types::*;

pub const BASE_URL: &str = "https://www.paytr.com";

/// What the notification endpoint must answer, byte for byte.
pub const CALLBACK_RESPONSE: &str = "OK";

/// From the PayTR panel: Destek & Kurulum → Entegrasyon Bilgileri.
#[derive(Clone)]
pub struct PaytrConfig {
    pub merchant_id: String,
    pub merchant_key: String,
    pub merchant_salt: String,
    /// Sends `test_mode=1`, so a live store can make test transactions.
    pub test_mode: bool,
    /// Sends `debug_on=1`: PayTR shows integration errors on its page.
    pub debug: bool,
    /// [`BASE_URL`] unless you are testing against a mock server.
    pub base_url: String,
}

impl std::fmt::Debug for PaytrConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PaytrConfig")
            .field("merchant_id", &self.merchant_id)
            .field("merchant_key", &"***")
            .field("merchant_salt", &"***")
            .field("test_mode", &self.test_mode)
            .finish()
    }
}

impl PaytrConfig {
    pub fn new(
        merchant_id: impl Into<String>,
        merchant_key: impl Into<String>,
        merchant_salt: impl Into<String>,
    ) -> Self {
        PaytrConfig {
            merchant_id: merchant_id.into(),
            merchant_key: merchant_key.into(),
            merchant_salt: merchant_salt.into(),
            test_mode: false,
            debug: false,
            base_url: BASE_URL.into(),
        }
    }

    pub fn test_mode(mut self, on: bool) -> Self {
        self.test_mode = on;
        self
    }
}

pub struct Paytr {
    config: PaytrConfig,
    http: reqwest::Client,
}

impl std::fmt::Debug for Paytr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Paytr").field("config", &self.config).finish()
    }
}

impl Paytr {
    pub fn new(config: PaytrConfig) -> Self {
        Self::with_client(config, crate::default_http_client())
    }

    pub fn with_client(config: PaytrConfig, http: reqwest::Client) -> Self {
        Paytr { config, http }
    }

    fn token(&self, message: &str) -> String {
        hmac_sha256_b64(&self.config.merchant_key, &format!("{message}{}", self.config.merchant_salt))
    }

    /// `merchant_id + user_ip + merchant_oid + email + payment_amount + payment_type
    ///  + installment_count + currency + test_mode + non_3d + salt`
    #[allow(clippy::too_many_arguments)]
    pub fn direct_token(
        &self,
        user_ip: &str,
        merchant_oid: &str,
        email: &str,
        payment_amount: &str,
        payment_type: &str,
        installment_count: &str,
        currency: &str,
        test_mode: &str,
        non_3d: &str,
    ) -> String {
        self.token(&format!("{}{user_ip}{merchant_oid}{email}{payment_amount}{payment_type}{installment_count}{currency}{test_mode}{non_3d}", self.config.merchant_id))
    }

    /// iFrame API `get-token`: `merchant_id + user_ip + merchant_oid + email
    /// + payment_amount + user_basket + no_installment + max_installment
    /// + currency + test_mode + salt`. `payment_amount` is in kuruş and
    /// `user_basket` is the base64 string exactly as posted.
    #[allow(clippy::too_many_arguments)]
    pub fn iframe_token(
        &self,
        user_ip: &str,
        merchant_oid: &str,
        email: &str,
        payment_amount: &str,
        user_basket: &str,
        no_installment: &str,
        max_installment: &str,
        currency: &str,
        test_mode: &str,
    ) -> String {
        self.token(&format!(
            "{}{user_ip}{merchant_oid}{email}{payment_amount}{user_basket}{no_installment}{max_installment}{currency}{test_mode}",
            self.config.merchant_id
        ))
    }

    /// The `POST /odeme/api/get-token` fields for a hosted (iFrame) payment.
    pub fn iframe_fields(&self, req: &HostedRequest) -> Result<Vec<(&'static str, String)>> {
        req.validate()?;
        if !req.order_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(Error::Validation("PayTR order ids (merchant_oid) must be alphanumeric only".into()));
        }
        let c = &req.customer;
        let payment_amount = req.amount.minor().to_string();
        let basket: Vec<(String, String, u32)> = req
            .basket_or_default()
            .into_iter()
            .map(|i| (i.name, i.unit_price.to_decimal_string(), i.quantity))
            .collect();
        let user_basket = b64(serde_json::to_string(&basket).expect("basket serializes").as_bytes());
        let (no_installment, max_installment) = match req.max_installment {
            None | Some(0 | 1) => ("1", "0".to_string()),
            Some(n) => ("0", n.to_string()),
        };
        let currency = paytr_currency(req.currency);
        let test_mode = if self.config.test_mode { "1" } else { "0" };
        let token = self.iframe_token(
            &c.ip,
            &req.order_id,
            &c.email,
            &payment_amount,
            &user_basket,
            no_installment,
            &max_installment,
            currency,
            test_mode,
        );
        Ok(vec![
            ("merchant_id", self.config.merchant_id.clone()),
            ("user_ip", c.ip.clone()),
            ("merchant_oid", req.order_id.clone()),
            ("email", c.email.clone()),
            ("payment_amount", payment_amount),
            ("paytr_token", token),
            ("user_basket", user_basket),
            ("debug_on", if self.config.debug { "1" } else { "0" }.into()),
            ("no_installment", no_installment.into()),
            ("max_installment", max_installment),
            ("user_name", c.full_name()),
            ("user_address", format!("{} {}", c.address.line, c.address.city)),
            ("user_phone", c.phone.clone().unwrap_or_else(|| "05000000000".into())),
            ("merchant_ok_url", with_query(&req.callback_url, "result", "ok")),
            ("merchant_fail_url", with_query(&req.callback_url, "result", "fail")),
            ("timeout_limit", "30".into()),
            ("currency", currency.into()),
            ("test_mode", test_mode.into()),
            ("lang", req.locale.as_str().into()),
        ])
    }

    /// The page that embeds PayTR's payment iframe.
    pub fn iframe_page(&self, iframe_token: &str) -> String {
        let src = html_escape(&format!("{}/odeme/guvenli/{iframe_token}", self.base()));
        let resizer = html_escape(&format!("{}/js/iframeResizer.min.js", self.base()));
        format!(
            r#"<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>PayTR</title></head>
<body style="margin:0"><script src="{resizer}"></script><iframe src="{src}" id="paytriframe" frameborder="0" scrolling="no" style="width:100%;min-height:600px"></iframe><script>if(window.iFrameResize)iFrameResize({{}},'#paytriframe');</script></body></html>"#
        )
    }

    /// `base64(HMAC(key, merchant_oid + salt + status + total_amount))`
    pub fn callback_hash(&self, merchant_oid: &str, status: &str, total_amount: &str) -> String {
        hmac_sha256_b64(
            &self.config.merchant_key,
            &format!("{merchant_oid}{}{status}{total_amount}", self.config.merchant_salt),
        )
    }

    /// `merchant_id + merchant_oid + return_amount + salt`
    pub fn refund_token(&self, merchant_oid: &str, return_amount: &str) -> String {
        self.token(&format!("{}{merchant_oid}{return_amount}", self.config.merchant_id))
    }

    /// `merchant_id + merchant_oid + salt`
    pub fn status_token(&self, merchant_oid: &str) -> String {
        self.token(&format!("{}{merchant_oid}", self.config.merchant_id))
    }

    /// `merchant_id + request_id + salt`
    pub fn installment_rates_token(&self, request_id: &str) -> String {
        self.token(&format!("{}{request_id}", self.config.merchant_id))
    }

    /// `bin_number + merchant_id + salt` (the BIN comes first).
    pub fn bin_token(&self, bin: &str) -> String {
        self.token(&format!("{bin}{}", self.config.merchant_id))
    }

    /// The form fields for `POST https://www.paytr.com/odeme`.
    pub fn direct_form(&self, req: &PaymentRequest) -> Result<HtmlForm> {
        req.validate()?;
        if !req.order_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(Error::Validation("PayTR order ids (merchant_oid) must be alphanumeric only".into()));
        }
        let payment_amount = req.amount.to_decimal_string();
        let installment_count = if req.installment <= 1 { "0".to_string() } else { req.installment.to_string() };
        let currency = paytr_currency(req.currency);
        let test_mode = if self.config.test_mode { "1" } else { "0" };
        let c = &req.customer;
        let token = self.direct_token(
            &c.ip,
            &req.order_id,
            &c.email,
            &payment_amount,
            "card",
            &installment_count,
            currency,
            test_mode,
            "0",
        );
        let basket: Vec<(String, String, u32)> = req
            .basket_or_default()
            .into_iter()
            .map(|i| (i.name, i.unit_price.to_decimal_string(), i.quantity))
            .collect();
        let basket_json = serde_json::to_string(&basket).expect("basket serializes");

        let fields = [
            ("merchant_id", self.config.merchant_id.clone()),
            ("user_ip", c.ip.clone()),
            ("merchant_oid", req.order_id.clone()),
            ("email", c.email.clone()),
            ("payment_type", "card".into()),
            ("payment_amount", payment_amount),
            ("currency", currency.into()),
            ("test_mode", test_mode.into()),
            ("non_3d", "0".into()),
            ("installment_count", installment_count),
            ("merchant_ok_url", with_query(&req.callback_url, "result", "ok")),
            ("merchant_fail_url", with_query(&req.callback_url, "result", "fail")),
            ("user_name", c.full_name()),
            ("user_address", format!("{} {}", c.address.line, c.address.city)),
            ("user_phone", c.phone.clone().unwrap_or_else(|| "05000000000".into())),
            ("user_basket", basket_json),
            ("debug_on", if self.config.debug { "1" } else { "0" }.into()),
            ("client_lang", req.locale.as_str().into()),
            ("paytr_token", token),
            ("cc_owner", req.card.holder_name.clone()),
            ("card_number", req.card.number.clone()),
            ("expiry_month", req.card.expiry_month.to_string()),
            ("expiry_year", req.card.year_2()),
            ("cvv", req.card.cvv.clone()),
        ];
        Ok(HtmlForm {
            action: format!("{}/odeme", self.base()),
            fields: fields.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
        })
    }

    fn base(&self) -> &str {
        self.config.base_url.trim_end_matches('/')
    }

    async fn post_form(&self, path: &str, form: &[(&str, &str)]) -> Result<Value> {
        let response = self.http.post(format!("{}{path}", self.base())).form(form).send().await?;
        let status = response.status();
        let text = response.text().await?;
        serde_json::from_str(&text)
            .map_err(|_| Error::Protocol(format!("PayTR returned HTTP {status} with a non-JSON body")))
    }
}

/// `amount × (1 + bp/10_000)`, rounded half-up; `None` if it would overflow.
fn scale_bp(amount: Amount, bp: u64) -> Option<Amount> {
    let total = (u128::from(amount.minor()) * u128::from(10_000 + bp) + 5_000) / 10_000;
    u64::try_from(total).ok().map(Amount::from_minor)
}

fn paytr_currency(c: Currency) -> &'static str {
    match c {
        Currency::Try => "TL",
        other => other.code(),
    }
}

fn with_query(base: &str, key: &str, value: &str) -> String {
    match url::Url::parse(base) {
        Ok(mut u) => {
            u.query_pairs_mut().append_pair(key, value);
            u.to_string()
        }
        Err(_) => base.to_string(),
    }
}

fn s(v: &Value, key: &str) -> Option<String> {
    match v.get(key)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// PayTR amounts in responses use either `.` or `,` as the decimal separator.
fn decimal(v: &Value, key: &str) -> Option<Amount> {
    s(v, key).and_then(|x| Amount::parse_rounded(&x.replace(',', ".")).ok())
}

fn error_of(v: &Value) -> Decline {
    Decline { code: s(v, "err_no"), message: s(v, "err_msg").or_else(|| s(v, "reason")) }
}

fn is_success(v: &Value) -> bool {
    v.get("status").and_then(Value::as_str) == Some("success")
}

#[async_trait]
impl Gateway for Paytr {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Paytr
    }

    fn completion(&self) -> Completion {
        Completion::ServerNotification
    }

    fn callback_claims(&self, cb: &Callback) -> CallbackClaims {
        CallbackClaims { order_id: cb.get("merchant_oid").map(Into::into), provider_payment_id: None }
    }

    async fn start_hosted(&self, req: &HostedRequest) -> Result<ThreeDsSession> {
        let fields = self.iframe_fields(req)?;
        let form: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let v = self.post_form("/odeme/api/get-token", &form).await?;
        if !is_success(&v) {
            return Err(Error::provider("get-token", s(&v, "reason").unwrap_or_default()));
        }
        let token = s(&v, "token").ok_or_else(|| Error::Protocol("PayTR get-token returned no token".into()))?;
        if !token.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(Error::Protocol("PayTR returned an unexpected iframe token".into()));
        }
        Ok(ThreeDsSession {
            order_id: req.order_id.clone(),
            provider_payment_id: None,
            next_action: NextAction::Html { html: self.iframe_page(&token) },
            resume: None,
        })
    }

    async fn start_3ds(&self, req: &PaymentRequest) -> Result<ThreeDsSession> {
        let form = self.direct_form(req)?;
        Ok(ThreeDsSession {
            order_id: req.order_id.clone(),
            provider_payment_id: None,
            next_action: NextAction::Form { form },
            resume: None,
        })
    }

    /// Verifies a Bildirim URL notification. Reply [`CALLBACK_RESPONSE`] even for
    /// failed or duplicate notifications, or PayTR keeps retrying.
    async fn complete_3ds(&self, cb: &Callback) -> Result<Payment> {
        let oid = cb.require("merchant_oid")?;
        let status = cb.require("status")?;
        let total = cb.require("total_amount")?;
        if !ct_eq(&self.callback_hash(oid, status, total), cb.require("hash")?) {
            return Err(Error::InvalidSignature("PayTR notification hash"));
        }
        let approved = status == "success";
        let minor = |k: &str| cb.get(k).and_then(|x| x.parse::<u64>().ok()).map(Amount::from_minor);
        Ok(Payment {
            order_id: oid.into(),
            status: if approved { PaymentStatus::Approved } else { PaymentStatus::Declined },
            // total_amount includes installment interest; 0 on failure.
            amount: if approved { minor("total_amount") } else { minor("payment_amount") },
            currency: cb.get("currency").and_then(Currency::from_code),
            installment: cb.get("installment_count").and_then(|i| i.parse().ok()),
            provider_payment_id: None,
            auth_code: None,
            host_reference: None,
            decline: (!approved).then(|| Decline {
                code: cb.get("failed_reason_code").map(Into::into),
                message: cb.get("failed_reason_msg").map(Into::into),
            }),
            raw: serde_json::to_value(&cb.fields).unwrap_or_default(),
        })
    }

    async fn refund(&self, req: &RefundRequest) -> Result<OperationResult> {
        let amount = req.amount.to_decimal_string();
        let token = self.refund_token(&req.order_id, &amount);
        let v = self
            .post_form(
                "/odeme/iade",
                &[
                    ("merchant_id", &self.config.merchant_id),
                    ("merchant_oid", &req.order_id),
                    ("return_amount", &amount),
                    ("paytr_token", &token),
                ],
            )
            .await?;
        Ok(OperationResult {
            success: is_success(&v),
            order_id: req.order_id.clone(),
            reference: s(&v, "reference_no"),
            decline: (!is_success(&v)).then(|| error_of(&v)),
            raw: v,
        })
    }

    async fn cancel(&self, _req: &CancelRequest) -> Result<OperationResult> {
        Err(Error::Unsupported { provider: "paytr", operation: "cancel (refund the full amount instead)" })
    }

    async fn status(&self, req: &StatusRequest) -> Result<Payment> {
        let token = self.status_token(&req.order_id);
        let v = self
            .post_form(
                "/odeme/durum-sorgu",
                &[("merchant_id", &self.config.merchant_id), ("merchant_oid", &req.order_id), ("paytr_token", &token)],
            )
            .await?;
        let approved = is_success(&v);
        if !approved && s(&v, "err_no").as_deref() != Some("004") {
            let d = error_of(&v);
            return Err(Error::provider(d.code.unwrap_or_default(), d.message.unwrap_or_default()));
        }
        let refunded = v.get("returns").and_then(Value::as_array).is_some_and(|r| !r.is_empty());
        Ok(Payment {
            order_id: req.order_id.clone(),
            status: match (approved, refunded) {
                (true, true) => PaymentStatus::PartiallyRefunded,
                // err 004: "not found or no successful payment yet". The notification decides.
                (false, _) if s(&v, "err_no").as_deref() == Some("004") => PaymentStatus::Pending,
                (true, false) => PaymentStatus::Approved,
                _ => PaymentStatus::Declined,
            },
            amount: decimal(&v, "payment_total").or_else(|| decimal(&v, "payment_amount")),
            currency: s(&v, "currency").and_then(|c| Currency::from_code(&c)),
            installment: s(&v, "taksit").and_then(|t| t.parse().ok()),
            provider_payment_id: None,
            auth_code: s(&v, "auth_code"),
            host_reference: None,
            decline: (!approved).then(|| error_of(&v)),
            raw: v,
        })
    }

    async fn installments(&self, q: &InstallmentQuery) -> Result<InstallmentInfo> {
        let bin: String = q.bin.chars().take(8).collect();
        if bin.len() < 6 || !bin.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::Validation("bin must be 6-8 digits".into()));
        }
        let bin_token = self.bin_token(&bin);
        let card = self
            .post_form(
                "/odeme/api/bin-detail",
                &[("merchant_id", &self.config.merchant_id), ("bin_number", &bin), ("paytr_token", &bin_token)],
            )
            .await?;
        if !is_success(&card) {
            let d = error_of(&card);
            return Err(Error::provider(
                d.code.unwrap_or_else(|| s(&card, "status").unwrap_or_default()),
                d.message.unwrap_or_else(|| "BIN not found".into()),
            ));
        }
        let brand = s(&card, "brand").unwrap_or_else(|| "none".into());
        let mut options = vec![InstallmentOption { count: 1, monthly: q.amount, total: q.amount }];
        if brand != "none" {
            let request_id = random_alphanumeric(16);
            let token = self.installment_rates_token(&request_id);
            let rates = self
                .post_form(
                    "/odeme/taksit-oranlari",
                    &[("merchant_id", &self.config.merchant_id), ("request_id", &request_id), ("paytr_token", &token)],
                )
                .await?;
            let table = rates
                .get("oranlar")
                .or_else(|| rates.get("rates"))
                .and_then(|t| t.get(&brand))
                .and_then(Value::as_object);
            if let Some(table) = table {
                for count in 2u8..=12 {
                    // Rates are percentages, e.g. 3.45 → 345 basis points.
                    let Some(bp) = table
                        .get(&format!("taksit_{count}"))
                        .and_then(|r| s(&serde_json::json!({ "r": r }), "r"))
                        .and_then(|r| Amount::parse_rounded(&r).ok())
                    else {
                        continue;
                    };
                    let Some(total) = scale_bp(q.amount, bp.minor()) else { continue };
                    let monthly = Amount::from_minor((total.minor() + u64::from(count) / 2) / u64::from(count));
                    options.push(InstallmentOption { count, monthly, total });
                }
            }
        }
        Ok(InstallmentInfo {
            bank_name: s(&card, "bank"),
            card_family: Some(brand),
            card_type: s(&card, "cardType"),
            options,
        })
    }
}
