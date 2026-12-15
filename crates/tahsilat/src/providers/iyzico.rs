//! iyzico (<https://www.iyzico.com>).
//!
//! Requests are signed with `IYZWSv2`: `HMAC-SHA256(secretKey, randomKey + path + body)`,
//! as implemented in the official `iyzipay-node` SDK. Response signatures are
//! verified wherever iyzico documents them.

use async_trait::async_trait;
use serde::Serialize;
use serde_json::Value;

use crate::crypto::{b64, b64_decode, ct_eq, hmac_sha256_hex, random_alphanumeric};
use crate::error::{Error, Result};
use crate::gateway::{CallbackClaims, Gateway, ProviderKind};
use crate::money::{Amount, Currency};
use crate::types::*;

pub const SANDBOX_URL: &str = "https://sandbox-api.iyzipay.com";
pub const PRODUCTION_URL: &str = "https://api.iyzipay.com";

/// Credentials from the iyzico merchant panel (Ayarlar → Firma Ayarları).
#[derive(Clone)]
pub struct IyzicoConfig {
    pub api_key: String,
    pub secret_key: String,
    /// [`SANDBOX_URL`] or [`PRODUCTION_URL`].
    pub base_url: String,
}

impl std::fmt::Debug for IyzicoConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IyzicoConfig")
            .field("api_key", &self.api_key)
            .field("secret_key", &"***")
            .field("base_url", &self.base_url)
            .finish()
    }
}

impl IyzicoConfig {
    pub fn sandbox(api_key: impl Into<String>, secret_key: impl Into<String>) -> Self {
        IyzicoConfig { api_key: api_key.into(), secret_key: secret_key.into(), base_url: SANDBOX_URL.into() }
    }

    pub fn production(api_key: impl Into<String>, secret_key: impl Into<String>) -> Self {
        IyzicoConfig { api_key: api_key.into(), secret_key: secret_key.into(), base_url: PRODUCTION_URL.into() }
    }
}

pub struct Iyzico {
    config: IyzicoConfig,
    http: reqwest::Client,
}

impl std::fmt::Debug for Iyzico {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Iyzico").field("config", &self.config).finish()
    }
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

    /// Checks iyzico's `signature` field over `fields` (in iyzico's documented order).
    fn verify(&self, response: &Value, fields: &[&str]) -> Result<()> {
        let Some(signature) = response.get("signature").and_then(Value::as_str) else {
            return Err(Error::InvalidSignature("iyzico response has no signature"));
        };
        let values: Vec<String> =
            fields.iter().map(|f| signature_value(response.get(*f), PRICE_FIELDS.contains(f))).collect();
        let expected = hmac_sha256_hex(&self.config.secret_key, &values.join(":"));
        if ct_eq(&expected, signature) {
            Ok(())
        } else {
            Err(Error::InvalidSignature("iyzico response signature"))
        }
    }
}

const PRICE_FIELDS: &[&str] = &["price", "paidPrice"];

/// `IYZWSv2 base64("apiKey:{k}&randomKey:{r}&signature:{hex hmac})"`, where the
/// HMAC input is `randomKey + path + body` (`iyzipay-node` `utils.generateHashV2`).
pub fn authorization_header(api_key: &str, secret_key: &str, random_key: &str, path: &str, body: &str) -> String {
    let signature = hmac_sha256_hex(secret_key, &format!("{random_key}{path}{body}"));
    let params = format!("apiKey:{api_key}&randomKey:{random_key}&signature:{signature}");
    format!("IYZWSv2 {}", b64(params.as_bytes()))
}

/// iyzico signs prices without trailing zeros: `10.50` → `10.5`, `50.00` → `50`.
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

fn str_field(v: &Value, key: &str) -> Option<String> {
    match v.get(key)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn amount_field(v: &Value, key: &str) -> Option<Amount> {
    str_field(v, key).and_then(|s| Amount::parse_rounded(&s).ok())
}

fn is_success(v: &Value) -> bool {
    v.get("status").and_then(Value::as_str) == Some("success")
}

fn decline_of(v: &Value) -> Decline {
    Decline { code: str_field(v, "errorCode"), message: str_field(v, "errorMessage") }
}

/// Errors that mean *our request* was wrong rather than the card being declined.
fn ensure_success(v: &Value) -> Result<()> {
    if is_success(v) {
        Ok(())
    } else {
        let d = decline_of(v);
        Err(Error::provider(d.code.unwrap_or_else(|| "unknown".into()), d.message.unwrap_or_default()))
    }
}

// ---- request bodies: field order matches iyzipay-node, because the body is signed byte for byte ----

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InitBody<'a> {
    locale: &'a str,
    conversation_id: &'a str,
    price: String,
    paid_price: String,
    installment: u8,
    payment_channel: &'a str,
    basket_id: &'a str,
    payment_group: &'a str,
    payment_card: CardBody<'a>,
    buyer: BuyerBody<'a>,
    shipping_address: AddressBody<'a>,
    billing_address: AddressBody<'a>,
    basket_items: Vec<BasketItemBody>,
    currency: &'a str,
    callback_url: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CardBody<'a> {
    card_holder_name: &'a str,
    card_number: &'a str,
    expire_year: String,
    expire_month: String,
    cvc: &'a str,
    register_card: u8,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BuyerBody<'a> {
    id: &'a str,
    name: &'a str,
    surname: &'a str,
    identity_number: &'a str,
    email: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    gsm_number: Option<&'a str>,
    registration_address: &'a str,
    city: &'a str,
    country: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    zip_code: Option<&'a str>,
    ip: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AddressBody<'a> {
    address: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    zip_code: Option<&'a str>,
    contact_name: String,
    city: &'a str,
    country: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BasketItemBody {
    id: String,
    price: String,
    name: String,
    category1: String,
    item_type: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AuthBody<'a> {
    locale: &'a str,
    conversation_id: &'a str,
    payment_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    conversation_data: Option<&'a str>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RefundBody<'a> {
    locale: &'a str,
    conversation_id: &'a str,
    price: String,
    payment_id: &'a str,
    currency: &'a str,
    ip: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CancelBody<'a> {
    locale: &'a str,
    conversation_id: &'a str,
    payment_id: &'a str,
    ip: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DetailBody<'a> {
    locale: &'a str,
    conversation_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    payment_id: Option<&'a str>,
    payment_conversation_id: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InstallmentBody<'a> {
    locale: &'a str,
    conversation_id: String,
    bin_number: &'a str,
    price: String,
}

const DEFAULT_IP: &str = "127.0.0.1";

fn build_init_body(req: &PaymentRequest) -> InitBody<'_> {
    let c = &req.customer;
    fn address<'a>(a: &'a Address, c: &Customer) -> AddressBody<'a> {
        AddressBody {
            address: &a.line,
            zip_code: a.zip_code.as_deref(),
            contact_name: a.contact_name.clone().unwrap_or_else(|| c.full_name()),
            city: &a.city,
            country: &a.country,
        }
    }
    InitBody {
        locale: req.locale.as_str(),
        conversation_id: &req.order_id,
        price: req.amount.to_compact_string(),
        paid_price: req.amount.to_compact_string(),
        installment: req.installment,
        payment_channel: "WEB",
        basket_id: &req.order_id,
        payment_group: "PRODUCT",
        payment_card: CardBody {
            card_holder_name: &req.card.holder_name,
            card_number: &req.card.number,
            expire_year: req.card.expiry_year.to_string(),
            expire_month: req.card.month_2(),
            cvc: &req.card.cvv,
            register_card: 0,
        },
        buyer: BuyerBody {
            id: &c.id,
            name: &c.first_name,
            surname: &c.last_name,
            identity_number: c.identity_number.as_deref().unwrap_or("11111111111"),
            email: &c.email,
            gsm_number: c.phone.as_deref(),
            registration_address: &c.address.line,
            city: &c.address.city,
            country: &c.address.country,
            zip_code: c.address.zip_code.as_deref(),
            ip: &c.ip,
        },
        shipping_address: address(&c.address, c),
        billing_address: address(&c.address, c),
        basket_items: req
            .basket_or_default()
            .into_iter()
            .map(|item| BasketItemBody {
                price: item.line_total().unwrap_or(item.unit_price).to_compact_string(),
                id: item.id,
                name: item.name,
                category1: item.category,
                item_type: match item.kind {
                    ItemKind::Physical => "PHYSICAL",
                    ItemKind::Virtual => "VIRTUAL",
                },
            })
            .collect(),
        currency: req.currency.code(),
        callback_url: &req.callback_url,
    }
}

fn payment_from(v: &Value, fallback_order_id: &str) -> Payment {
    let approved = is_success(v) && v.get("paymentStatus").and_then(Value::as_str).is_none_or(|s| s == "SUCCESS");
    Payment {
        order_id: str_field(v, "basketId")
            .or_else(|| str_field(v, "conversationId"))
            .unwrap_or_else(|| fallback_order_id.to_string()),
        status: if approved { PaymentStatus::Approved } else { PaymentStatus::Declined },
        amount: amount_field(v, "paidPrice"),
        currency: str_field(v, "currency").and_then(|c| Currency::from_code(&c)),
        installment: v.get("installment").and_then(Value::as_u64).and_then(|n| u8::try_from(n).ok()),
        provider_payment_id: str_field(v, "paymentId"),
        auth_code: str_field(v, "authCode"),
        host_reference: str_field(v, "hostReference"),
        decline: (!approved).then(|| decline_of(v)),
        raw: v.clone(),
    }
}

#[async_trait]
impl Gateway for Iyzico {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Iyzico
    }

    async fn start_3ds(&self, req: &PaymentRequest) -> Result<ThreeDsSession> {
        req.validate()?;
        let v = self.post("/payment/3dsecure/initialize", &build_init_body(req)).await?;
        ensure_success(&v)?;
        self.verify(&v, &["paymentId", "conversationId"])?;
        let html = str_field(&v, "threeDSHtmlContent")
            .and_then(|c| b64_decode(&c))
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .ok_or_else(|| Error::Protocol("iyzico response has no threeDSHtmlContent".into()))?;
        Ok(ThreeDsSession {
            order_id: req.order_id.clone(),
            provider_payment_id: str_field(&v, "paymentId"),
            next_action: NextAction::Html { html },
        })
    }

    fn callback_claims(&self, cb: &Callback) -> CallbackClaims {
        CallbackClaims {
            order_id: cb.get("conversationId").map(Into::into),
            provider_payment_id: cb.get("paymentId").map(Into::into),
        }
    }

    async fn complete_3ds(&self, cb: &Callback) -> Result<Payment> {
        let payment_id = cb.require("paymentId")?;
        let order_id = cb.get("conversationId").unwrap_or_default();
        let md_status = cb.get("mdStatus").unwrap_or_default();
        if cb.get("status") != Some("success") || md_status != "1" {
            // Nothing was captured: iyzico only takes the money on our own
            // /3dsecure/auth call below. The server binds paymentId to the order
            // before calling this, so a forged "failure" can't touch another order.
            // 3D Secure failed at the bank; there is nothing to capture.
            return Ok(Payment {
                order_id: order_id.to_string(),
                status: PaymentStatus::Declined,
                amount: None,
                currency: None,
                installment: None,
                provider_payment_id: Some(payment_id.to_string()),
                auth_code: None,
                host_reference: None,
                decline: Some(Decline {
                    code: Some(format!("mdStatus={md_status}")),
                    message: Some(md_status_message(md_status).into()),
                }),
                raw: serde_json::to_value(&cb.fields).unwrap_or_default(),
            });
        }
        let body = AuthBody {
            locale: "tr",
            conversation_id: order_id,
            payment_id,
            conversation_data: cb.get("conversationData").filter(|s| !s.is_empty()),
        };
        let v = self.post("/payment/3dsecure/auth", &body).await?;
        if is_success(&v) {
            self.verify(&v, &["paymentId", "currency", "basketId", "conversationId", "paidPrice", "price"])?;
        }
        Ok(payment_from(&v, order_id))
    }

    async fn refund(&self, req: &RefundRequest) -> Result<OperationResult> {
        let payment_id = req
            .provider_payment_id
            .as_deref()
            .ok_or_else(|| Error::Validation("iyzico refunds need provider_payment_id".into()))?;
        let body = RefundBody {
            locale: "tr",
            conversation_id: &req.order_id,
            price: req.amount.to_compact_string(),
            payment_id,
            currency: req.currency.code(),
            ip: req.ip.as_deref().unwrap_or(DEFAULT_IP),
        };
        let v = self.post("/v2/payment/refund", &body).await?;
        Ok(OperationResult {
            success: is_success(&v),
            order_id: req.order_id.clone(),
            reference: str_field(&v, "paymentTransactionId").or_else(|| str_field(&v, "paymentId")),
            decline: (!is_success(&v)).then(|| decline_of(&v)),
            raw: v,
        })
    }

    async fn cancel(&self, req: &CancelRequest) -> Result<OperationResult> {
        let payment_id = req
            .provider_payment_id
            .as_deref()
            .ok_or_else(|| Error::Validation("iyzico cancels need provider_payment_id".into()))?;
        let body = CancelBody {
            locale: "tr",
            conversation_id: &req.order_id,
            payment_id,
            ip: req.ip.as_deref().unwrap_or(DEFAULT_IP),
        };
        let v = self.post("/payment/cancel", &body).await?;
        Ok(OperationResult {
            success: is_success(&v),
            order_id: req.order_id.clone(),
            reference: str_field(&v, "paymentId"),
            decline: (!is_success(&v)).then(|| decline_of(&v)),
            raw: v,
        })
    }

    async fn status(&self, req: &StatusRequest) -> Result<Payment> {
        let body = DetailBody {
            locale: "tr",
            conversation_id: &req.order_id,
            payment_id: req.provider_payment_id.as_deref(),
            payment_conversation_id: &req.order_id,
        };
        let v = self.post("/payment/detail", &body).await?;
        ensure_success(&v)?;
        self.verify(&v, &["paymentId", "currency", "basketId", "conversationId", "paidPrice", "price"])?;
        let mut payment = payment_from(&v, &req.order_id);
        if let Some(s) = v.get("paymentStatus").and_then(Value::as_str) {
            payment.status = match s {
                "SUCCESS" => PaymentStatus::Approved,
                "FAILURE" => PaymentStatus::Declined,
                _ => PaymentStatus::Pending,
            };
        }
        Ok(payment)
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
            .map(|prices| {
                prices
                    .iter()
                    .filter_map(|p| {
                        Some(InstallmentOption {
                            count: u8::try_from(p.get("installmentNumber")?.as_u64()?).ok()?,
                            monthly: amount_field(p, "installmentPrice")?,
                            total: amount_field(p, "totalPrice")?,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(InstallmentInfo {
            bank_name: str_field(detail, "bankName"),
            card_family: str_field(detail, "cardFamilyName"),
            card_type: str_field(detail, "cardType"),
            options,
        })
    }
}

/// Human-readable meaning of an iyzico / 3D Secure `mdStatus`.
pub fn md_status_message(md: &str) -> &'static str {
    match md {
        "1" => "3D Secure authentication succeeded",
        "0" => "3D Secure authentication failed or was cancelled by the shopper",
        "2" => "Card or bank is not enrolled in 3D Secure",
        "3" => "Card bank is not enrolled in 3D Secure",
        "4" => "3D Secure verification attempt; card not yet enrolled",
        "5" => "3D Secure verification could not be completed",
        "6" => "3D Secure error",
        "7" => "System error",
        "8" => "Unknown card number",
        _ => "3D Secure was not completed",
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
}
