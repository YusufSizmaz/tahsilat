//! iyzico (<https://www.iyzico.com>).
//!
//! Requests are signed with `IYZWSv2`: `HMAC-SHA256(secretKey, randomKey + path + body)`,
//! as implemented in the official `iyzipay-node` SDK. Response signatures are
//! verified wherever iyzico documents them.
//!
//! - [`auth`]: the request header and the response / callback signatures
//! - [`bodies`]: the signed request bodies (field order is part of the signature)
//! - [`checkout_form`]: the hosted Checkout Form flow
//! - [`response`]: reading iyzico's JSON answers

mod auth;
mod bodies;
mod checkout_form;
mod response;

use async_trait::async_trait;
use serde::Serialize;
use serde_json::Value;

use self::bodies::*;
use self::response::*;
use crate::crypto::{b64_decode, random_alphanumeric};
use crate::error::{Error, Result};
use crate::gateway::{CallbackClaims, Gateway, ProviderKind};
use crate::providers::kit;
use crate::secret::Secret;
use crate::types::*;

pub use self::auth::authorization_header;

pub const SANDBOX_URL: &str = "https://sandbox-api.iyzipay.com";
pub const PRODUCTION_URL: &str = "https://api.iyzipay.com";

/// Credentials from the iyzico merchant panel (Ayarlar -> Firma Ayarlari).
#[derive(Clone, Debug)]
pub struct IyzicoConfig {
    pub api_key: String,
    pub secret_key: Secret,
    /// [`SANDBOX_URL`] or [`PRODUCTION_URL`].
    pub base_url: String,
}

impl IyzicoConfig {
    pub fn sandbox(api_key: impl Into<String>, secret_key: impl Into<String>) -> Self {
        Self::with_url(api_key, secret_key, SANDBOX_URL)
    }

    pub fn production(api_key: impl Into<String>, secret_key: impl Into<String>) -> Self {
        Self::with_url(api_key, secret_key, PRODUCTION_URL)
    }

    fn with_url(api_key: impl Into<String>, secret_key: impl Into<String>, base_url: &str) -> Self {
        IyzicoConfig { api_key: api_key.into(), secret_key: Secret::new(secret_key), base_url: base_url.into() }
    }
}

#[derive(Debug)]
pub struct Iyzico {
    config: IyzicoConfig,
    http: reqwest::Client,
}

impl Iyzico {
    pub fn new(config: IyzicoConfig) -> Self {
        Self::with_client(config, crate::default_http_client())
    }

    pub fn with_client(config: IyzicoConfig, http: reqwest::Client) -> Self {
        Iyzico { config, http }
    }

    /// The `Authorization` header value for a request.
    pub fn authorization(&self, random_key: &str, path: &str, body: &str) -> String {
        authorization_header(&self.config.api_key, &self.config.secret_key, random_key, path, body)
    }

    /// Signs and POSTs a JSON body; the answer must be JSON whatever the HTTP status.
    async fn post(&self, path: &str, body: &impl Serialize) -> Result<Value> {
        let body = serde_json::to_string(body).expect("request bodies always serialize");
        let random_key = random_alphanumeric(16);
        let url = format!("{}{}", self.config.base_url.trim_end_matches('/'), path);
        let response = self
            .http
            .post(&url)
            .header("Authorization", self.authorization(&random_key, path, &body))
            .header("x-iyzi-rnd", &random_key)
            .header("x-iyzi-client-version", concat!("tahsilat-", env!("CARGO_PKG_VERSION")))
            .header("Content-Type", "application/json")
            .body(body)
            .send()
            .await?;
        let status = response.status();
        let text = response.text().await?;
        serde_json::from_str(&text)
            .map_err(|_| Error::Protocol(format!("iyzico returned HTTP {status} with a non-JSON body")))
    }

    /// Checks iyzico's `signature` field over `fields`.
    fn verify(&self, response: &Value, fields: &[&str]) -> Result<()> {
        auth::verify_response(&self.config.secret_key, response, fields)
    }

    /// POSTs, requires `status: success`, then verifies the signature over `fields`.
    async fn post_signed(&self, path: &str, body: &impl Serialize, fields: &[&str]) -> Result<Value> {
        let v = self.post(path, body).await?;
        ensure_success(&v)?;
        self.verify(&v, fields)?;
        Ok(v)
    }

    /// POSTs a charge or capture: a failure is a decline (unsigned), a success must be signed.
    async fn post_charge(&self, path: &str, body: &impl Serialize) -> Result<Value> {
        let v = self.post(path, body).await?;
        if is_success(&v) {
            self.verify(&v, auth::PAYMENT_RESULT_FIELDS)?;
        }
        Ok(v)
    }

    async fn initialize_3ds(&self, req: &PaymentRequest, preauth: bool) -> Result<ThreeDsSession> {
        req.validate()?;
        let path = if preauth { "/payment/3dsecure/initialize/preauth" } else { "/payment/3dsecure/initialize" };
        let v = self.post_signed(path, &build_init_body(req), auth::INIT_FIELDS).await?;
        let html = str_field(&v, "threeDSHtmlContent")
            .and_then(|c| b64_decode(&c))
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .ok_or_else(|| Error::Protocol("iyzico response has no threeDSHtmlContent".into()))?;
        Ok(ThreeDsSession {
            order_id: req.order_id.clone(),
            provider_payment_id: str_field(&v, "paymentId"),
            next_action: NextAction::Html { html },
            resume: preauth.then(|| ResumeState("preauth".into())),
        })
    }

    async fn complete(&self, cb: &Callback, resume: Option<&ResumeState>) -> Result<Payment> {
        if let Some(result) = match resume {
            Some(r) => self.complete_bound_checkout_form(cb, r).await,
            None => None,
        } {
            return result;
        }
        if let Some(token) = checkout_form::bare_token(cb) {
            return self.retrieve_checkout_form(token, None).await;
        }
        let preauth = resume.is_some_and(|r| r.0 == "preauth");
        let mut payment = self.complete_3d(cb).await?;
        let pre_auth_phase = payment.raw.get("phase").and_then(Value::as_str) == Some("PRE_AUTH");
        if payment.status == PaymentStatus::Approved && (preauth || pre_auth_phase) {
            payment.status = PaymentStatus::Authorized;
        }
        Ok(payment)
    }

    /// The card 3D Secure callback: check it, then let iyzico take the money.
    async fn complete_3d(&self, cb: &Callback) -> Result<Payment> {
        auth::verify_callback(&self.config.secret_key, cb)?;
        let payment_id = cb.require("paymentId")?;
        let order_id = cb.get("conversationId").unwrap_or_default();
        let md_status = cb.get("mdStatus").unwrap_or_default();
        if cb.get("status") != Some("success") || md_status != "1" {
            // 3D Secure failed at the bank. Nothing was captured: iyzico only
            // takes the money on our own /3dsecure/auth call below. The server
            // binds paymentId to the order before calling this, so a forged
            // "failure" can't touch another order.
            return Ok(Payment {
                provider_payment_id: Some(payment_id.to_string()),
                ..Payment::declined(order_id, kit::md_status_decline(md_status, None), kit::callback_raw(cb))
            });
        }
        let body = AuthBody {
            locale: "tr",
            conversation_id: order_id,
            payment_id,
            conversation_data: cb.get("conversationData").filter(|s| !s.is_empty()),
        };
        let v = self.post_charge("/payment/3dsecure/auth", &body).await?;
        Ok(payment_from(&v, order_id))
    }
}

#[async_trait]
impl Gateway for Iyzico {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Iyzico
    }

    async fn start_3ds(&self, req: &PaymentRequest) -> Result<ThreeDsSession> {
        self.initialize_3ds(req, false).await
    }

    async fn start_3ds_preauth(&self, req: &PaymentRequest) -> Result<ThreeDsSession> {
        self.initialize_3ds(req, true).await
    }

    async fn start_hosted(&self, req: &HostedRequest) -> Result<ThreeDsSession> {
        self.start_checkout_form(req).await
    }

    async fn capture(&self, req: &CaptureRequest) -> Result<OperationResult> {
        let payment_id = kit::required_reference(&req.provider_payment_id, "iyzico", "captures")?;
        let amount = req.amount.ok_or_else(|| Error::Validation("iyzico captures need the amount".into()))?;
        let body = PostAuthBody {
            locale: "tr",
            conversation_id: &req.order_id,
            payment_id,
            ip: req.ip.as_deref().unwrap_or(DEFAULT_IP),
            paid_price: amount.to_compact_string(),
            currency: req.currency.code(),
        };
        let v = self.post_charge("/payment/postauth", &body).await?;
        let reference = str_field(&v, "paymentId");
        Ok(operation_result(v, &req.order_id, reference))
    }

    fn callback_claims(&self, cb: &Callback) -> CallbackClaims {
        CallbackClaims {
            order_id: cb.get("conversationId").map(Into::into),
            provider_payment_id: cb.get("paymentId").map(Into::into),
        }
    }

    async fn complete_3ds(&self, cb: &Callback) -> Result<Payment> {
        self.complete(cb, None).await
    }

    async fn complete_3ds_resumed(&self, cb: &Callback, resume: Option<&ResumeState>) -> Result<Payment> {
        self.complete(cb, resume).await
    }

    async fn refund(&self, req: &RefundRequest) -> Result<OperationResult> {
        let body = RefundBody {
            locale: "tr",
            conversation_id: &req.order_id,
            price: req.amount.to_compact_string(),
            payment_id: kit::required_reference(&req.provider_payment_id, "iyzico", "refunds")?,
            currency: req.currency.code(),
            ip: req.ip.as_deref().unwrap_or(DEFAULT_IP),
        };
        let v = self.post("/v2/payment/refund", &body).await?;
        let reference = str_field(&v, "paymentTransactionId").or_else(|| str_field(&v, "paymentId"));
        Ok(operation_result(v, &req.order_id, reference))
    }

    async fn cancel(&self, req: &CancelRequest) -> Result<OperationResult> {
        let body = CancelBody {
            locale: "tr",
            conversation_id: &req.order_id,
            payment_id: kit::required_reference(&req.provider_payment_id, "iyzico", "cancels")?,
            ip: req.ip.as_deref().unwrap_or(DEFAULT_IP),
        };
        let v = self.post("/payment/cancel", &body).await?;
        let reference = str_field(&v, "paymentId");
        Ok(operation_result(v, &req.order_id, reference))
    }

    async fn status(&self, req: &StatusRequest) -> Result<Payment> {
        let body = DetailBody {
            locale: "tr",
            conversation_id: &req.order_id,
            payment_id: req.provider_payment_id.as_deref(),
            payment_conversation_id: &req.order_id,
        };
        let v = self.post_signed("/payment/detail", &body, auth::PAYMENT_RESULT_FIELDS).await?;
        Ok(settled_payment(&v, &req.order_id))
    }

    async fn installments(&self, q: &InstallmentQuery) -> Result<InstallmentInfo> {
        let bin = q
            .bin
            .get(..6)
            .filter(|b| b.bytes().all(|c| c.is_ascii_digit()))
            .ok_or_else(|| Error::Validation("bin must be at least 6 digits".into()))?;
        let body = InstallmentBody {
            locale: "tr",
            conversation_id: format!("inst-{bin}"),
            bin_number: bin,
            price: q.amount.to_compact_string(),
        };
        let v = self.post("/payment/iyzipos/installment", &body).await?;
        ensure_success(&v)?;
        let detail = v
            .get("installmentDetails")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .ok_or_else(|| Error::Protocol("iyzico returned no installmentDetails".into()))?;
        let options = detail
            .get("installmentPrices")
            .and_then(Value::as_array)
            .map(|prices| prices.iter().filter_map(installment_option).collect())
            .unwrap_or_default();
        Ok(InstallmentInfo {
            bank_name: str_field(detail, "bankName"),
            card_family: str_field(detail, "cardFamilyName"),
            card_type: str_field(detail, "cardType"),
            options,
        })
    }
}

fn installment_option(p: &Value) -> Option<InstallmentOption> {
    Some(InstallmentOption {
        count: u8::try_from(p.get("installmentNumber")?.as_u64()?).ok()?,
        monthly: amount_field(p, "installmentPrice")?,
        total: amount_field(p, "totalPrice")?,
    })
}

/// Human-readable meaning of a 3D Secure `mdStatus`.
pub fn md_status_message(md: &str) -> &'static str {
    kit::md_status_message(md)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_body_field_order_matches_sdk() {
        let req = crate::testing::sample_request("https://shop.example/cb");
        let json = serde_json::to_string(&build_init_body(&req)).unwrap();
        let keys = [
            "\"locale\"",
            "\"conversationId\"",
            "\"price\"",
            "\"paidPrice\"",
            "\"installment\"",
            "\"paymentChannel\"",
            "\"basketId\"",
            "\"paymentGroup\"",
            "\"paymentCard\"",
            "\"buyer\"",
            "\"shippingAddress\"",
            "\"billingAddress\"",
            "\"basketItems\"",
            "\"currency\"",
            "\"callbackUrl\"",
        ];
        let positions: Vec<usize> =
            keys.iter().map(|k| json.find(k).unwrap_or_else(|| panic!("missing {k}"))).collect();
        assert!(positions.windows(2).all(|w| w[0] < w[1]), "{json}");
        assert!(json.contains("\"price\":\"149.9\""));
    }

    #[test]
    fn debug_never_prints_the_secret() {
        let gateway = Iyzico::new(IyzicoConfig::sandbox("api-key", "hunter2-secret"));
        let debug = format!("{gateway:?}");
        assert!(debug.contains("api-key") && !debug.contains("hunter2-secret"));
    }
}
