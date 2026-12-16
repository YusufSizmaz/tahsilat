//! Garanti BBVA Virtual POS (GVP), API version 512.
//!
//! Supported payment models:
//! - [`StoreType::ThreeD`] (`3d`): after the bank's 3D Secure page the callback is
//!   verified and the money is taken with an XML `sales`/`preauth` call to `VPServlet`
//!   that carries the CAVV, ECI, XID and MD.
//! - [`StoreType::ThreeDPay`] (`3d_pay`): the bank takes the money itself; the verified
//!   callback is the final answer.
//!
//! `3d_host` is not offered by Garanti and is rejected with [`Error::Validation`]. The browser posts to `gt3dengine`
//! ([`TEST_GATE_URL`] / [`PROD_GATE_URL`]); server calls go to `VPServlet`
//! ([`TEST_API_URL`] / [`PROD_API_URL`]).
//!
//! Two bank users exist: `PROVAUT` signs sales, pre-auths and inquiries; `PROVRFN` signs
//! `refund` and `void` (both its user id and the password inside SecurityData). When no
//! refund user is configured the provision credentials are used, which the bank rejects
//! unless that user may refund.
//!
//! Hashes follow mews/pos `GarantiPosCrypt`. Amounts are integer kuruş strings. The callback
//! hash is checked over a pinned parameter list (not the `hashparams` the callback names),
//! and the callback's echo of the request hash (`secure3dhash`) is recomputed so that the
//! amount, currency and order type the provision call uses are the ones the shopper was sent.

mod hash;

use async_trait::async_trait;

use crate::crypto::ct_eq;
use crate::error::{Error, Result};
use crate::gateway::{CallbackClaims, Gateway, ProviderKind};
use crate::money::{Amount, Currency};
use crate::secret::Secret;
use crate::types::*;

use super::kit::{self, BankAnswer, Echo, Fields, Ids};
use super::xml::tag;

pub use self::hash::{api_hash, callback_hash, callback_hash_legacy, form_hash, security_data, FormHashParts};
pub use crate::StoreType;

pub const TEST_GATE_URL: &str = "https://sanalposprovtest.garantibbva.com.tr/servlet/gt3dengine";
pub const TEST_API_URL: &str = "https://sanalposprovtest.garantibbva.com.tr/VPServlet";
pub const PROD_GATE_URL: &str = "https://sanalpos.garanti.com.tr/servlet/gt3dengine";
pub const PROD_API_URL: &str = "https://sanalposprov.garanti.com.tr/VPServlet";

const API_VERSION: &str = "512";

/// Credentials from the bank.
#[derive(Clone, Debug)]
pub struct GarantiConfig {
    pub merchant_id: String,
    /// As issued (8 digits); zero-padded to 9 only inside SecurityData.
    pub terminal_id: String,
    /// Provision user, normally `PROVAUT`.
    pub prov_user: String,
    pub prov_password: Secret,
    /// Refund user, normally `PROVRFN`. Falls back to the provision user when `None`.
    pub refund_user: Option<String>,
    pub refund_password: Option<Secret>,
    pub store_key: Secret,
    pub store_type: StoreType,
    pub gate_url: String,
    pub api_url: String,
    /// Sends `Mode=TEST` instead of `PROD`.
    pub test_mode: bool,
    /// Accept "half 3D" results (`mdstatus` 2, 3, 4: card or issuer not enrolled). Off by
    /// default because the merchant then carries the chargeback risk.
    pub allow_half_3d: bool,
    /// Also accept the old `apiversion=v0.01` callbacks hashed with base64(SHA-1). Off by default.
    pub allow_legacy_callback_hash: bool,
}

impl GarantiConfig {
    /// Points at the bank's test environment (`Mode=TEST`). Call [`production`](Self::production) to go live.
    pub fn new(
        merchant_id: impl Into<String>,
        terminal_id: impl Into<String>,
        prov_user: impl Into<String>,
        prov_password: impl Into<Secret>,
        store_key: impl Into<Secret>,
    ) -> Self {
        GarantiConfig {
            merchant_id: merchant_id.into(),
            terminal_id: terminal_id.into(),
            prov_user: prov_user.into(),
            prov_password: prov_password.into(),
            refund_user: None,
            refund_password: None,
            store_key: store_key.into(),
            store_type: StoreType::ThreeD,
            gate_url: TEST_GATE_URL.into(),
            api_url: TEST_API_URL.into(),
            test_mode: true,
            allow_half_3d: false,
            allow_legacy_callback_hash: false,
        }
    }

    pub fn production(mut self) -> Self {
        self.gate_url = PROD_GATE_URL.into();
        self.api_url = PROD_API_URL.into();
        self.test_mode = false;
        self
    }

    pub fn refund_credentials(mut self, user: impl Into<String>, password: impl Into<Secret>) -> Self {
        self.refund_user = Some(user.into());
        self.refund_password = Some(password.into());
        self
    }

    pub fn store_type(mut self, t: StoreType) -> Self {
        self.store_type = t;
        self
    }

    /// The bank's `secure3dsecuritylevel`, or a validation error for a model Garanti lacks.
    fn security_level(&self) -> Result<&'static str> {
        match self.store_type {
            StoreType::ThreeD => Ok("3D"),
            StoreType::ThreeDPay => Ok("3D_PAY"),
            StoreType::ThreeDHost => Err(Error::Validation("Garanti does not offer 3d_host".into())),
        }
    }

    fn mode(&self) -> &'static str {
        if self.test_mode {
            "TEST"
        } else {
            "PROD"
        }
    }

    /// `(user, password)` that signs this kind of call.
    fn credentials(&self, refund: bool) -> (&str, &str) {
        match (refund, &self.refund_user, &self.refund_password) {
            (true, Some(u), Some(p)) => (u, p.expose()),
            _ => (&self.prov_user, self.prov_password.expose()),
        }
    }
}

#[derive(Debug)]
pub struct Garanti {
    config: GarantiConfig,
    http: reqwest::Client,
}

// ---------------------------------------------------------------- XML API

/// A parsed `GVPSResponse`.
#[derive(Debug, Default)]
struct GvpResponse(Fields);

impl GvpResponse {
    fn get(&self, key: &str) -> Option<String> {
        self.0.get(key)
    }
}

impl BankAnswer for GvpResponse {
    fn approved(&self) -> bool {
        self.0.is("Transaction/Response/Code", "00")
    }

    fn decline(&self) -> Decline {
        Decline {
            code: self.0.first(&["Transaction/Response/ReasonCode", "Transaction/Response/Code"]),
            message: self.0.first(&[
                "Transaction/Response/ErrorMsg",
                "Transaction/Response/SysErrMsg",
                "Transaction/Response/Message",
            ]),
        }
    }

    fn raw(&self) -> serde_json::Value {
        self.0.raw()
    }

    fn reference(&self) -> Option<String> {
        self.get("Transaction/RetrefNum")
    }
}

/// One `GVPSRequest`. Element order follows mews/pos.
// UNVERIFIED: whether the bank tolerates other element orders, and whether an empty element
// (`<InstallmentCnt></InstallmentCnt>`) must be written as `<InstallmentCnt/>`.
struct ApiCall<'a> {
    refund_user: bool,
    order_id: &'a str,
    ip: &'a str,
    tx_type: &'a str,
    installment: &'a str,
    amount: &'a str,
    currency: &'a str,
    cardholder_present: &'a str,
    /// Raw XML appended inside `<Transaction>` after `MotoInd`.
    tail: String,
}

impl Garanti {
    pub fn new(config: GarantiConfig) -> Self {
        Self::with_client(config, crate::default_http_client())
    }

    pub fn with_client(config: GarantiConfig, http: reqwest::Client) -> Self {
        Garanti { config, http }
    }

    /// The form the shopper's browser posts to the bank's 3D gate.
    pub fn form(&self, req: &PaymentRequest) -> Result<HtmlForm> {
        req.validate()?;
        let c = &self.config;
        let amount = req.amount.minor().to_string();
        let installment = kit::installment_or_empty(req.installment);
        let hash = form_hash(
            &FormHashParts {
                terminal_id: &c.terminal_id,
                order_id: &req.order_id,
                amount: &amount,
                currency: req.currency.iso_numeric(),
                success_url: &req.callback_url,
                error_url: &req.callback_url,
                txn_type: "sales",
                installment: &installment,
            },
            &c.store_key,
            &security_data(&c.prov_password, &c.terminal_id),
        );
        let fields: Vec<(String, String)> = [
            ("secure3dsecuritylevel", c.security_level()?.to_string()),
            ("mode", c.mode().into()),
            ("apiversion", API_VERSION.into()),
            ("terminalprovuserid", c.prov_user.clone()),
            ("terminaluserid", c.prov_user.clone()),
            ("terminalmerchantid", c.merchant_id.clone()),
            ("terminalid", c.terminal_id.clone()),
            ("txntype", "sales".into()),
            ("txnamount", amount),
            ("txncurrencycode", req.currency.iso_numeric().into()),
            ("txninstallmentcount", installment),
            ("orderid", req.order_id.clone()),
            ("successurl", req.callback_url.clone()),
            ("errorurl", req.callback_url.clone()),
            ("customeripaddress", req.customer.ip.clone()),
            ("customeremailaddress", req.customer.email.clone()),
            ("cardnumber", req.card.number.clone()),
            ("cardexpiredatemonth", req.card.month_2()),
            ("cardexpiredateyear", req.card.year_2()),
            ("cardcvv2", req.card.cvv.clone()),
            ("secure3dhash", hash),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        Ok(HtmlForm { action: c.gate_url.clone(), fields })
    }

    /// Checks the `hash` the bank put on a callback, and the echo of our own request hash
    /// (`secure3dhash`) that pins amount, currency, URLs and transaction type.
    pub fn verify_callback(&self, cb: &Callback) -> Result<()> {
        let received = cb.get("hash").ok_or(Error::InvalidSignature("callback has no hash"))?;
        let legacy = received.len() != 128;
        if legacy && !self.config.allow_legacy_callback_hash {
            return Err(Error::InvalidSignature("callback is not hashed with SHA-512"));
        }
        let expected = if legacy {
            callback_hash_legacy(cb, &self.config.store_key)
        } else {
            callback_hash(cb, &self.config.store_key)
        };
        // SHA-512 hex is upper-case, the legacy base64 is case-sensitive.
        let ok = if legacy { ct_eq(&expected, received) } else { ct_eq(&expected, &received.to_ascii_uppercase()) };
        if !ok {
            return Err(Error::InvalidSignature("Garanti callback hash"));
        }
        let echo = cb.get("secure3dhash").ok_or(Error::InvalidSignature("callback has no secure3dhash"))?;
        let c = &self.config;
        let expected_echo = form_hash(
            &FormHashParts {
                terminal_id: cb.get("terminalid").or_else(|| cb.get("clientid")).unwrap_or_default(),
                order_id: cb.get("orderid").or_else(|| cb.get("oid")).unwrap_or_default(),
                amount: cb.get("txnamount").unwrap_or_default(),
                currency: cb.get("txncurrencycode").unwrap_or_default(),
                success_url: cb.get("successurl").unwrap_or_default(),
                error_url: cb.get("errorurl").unwrap_or_default(),
                txn_type: cb.get("txntype").unwrap_or_default(),
                installment: cb.get("txninstallmentcount").unwrap_or_default(),
            },
            &c.store_key,
            &security_data(&c.prov_password, &c.terminal_id),
        );
        if !ct_eq(&expected_echo, &echo.to_ascii_uppercase()) {
            return Err(Error::InvalidSignature("Garanti callback secure3dhash"));
        }
        if let (Some(a), Some(b)) = (cb.get("orderid"), cb.get("oid")) {
            if a != b {
                return Err(Error::InvalidSignature("Garanti callback orderid and oid differ"));
            }
        }
        Ok(())
    }

    fn request_xml(&self, call: &ApiCall<'_>) -> String {
        let c = &self.config;
        let (user, password) = c.credentials(call.refund_user);
        let hash = api_hash(
            call.order_id,
            &c.terminal_id,
            "",
            call.amount,
            call.currency,
            &security_data(password, &c.terminal_id),
        );
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<GVPSRequest>{}{}<Terminal>{}{}{}{}{}</Terminal>\
             <Customer>{}</Customer><Order>{}</Order><Transaction>{}{}{}{}{}{}{}</Transaction></GVPSRequest>",
            tag("Mode", c.mode()),
            tag("Version", API_VERSION),
            tag("ProvUserID", user),
            tag("UserID", user),
            tag("HashData", &hash),
            tag("ID", &c.terminal_id),
            tag("MerchantID", &c.merchant_id),
            tag("IPAddress", call.ip),
            tag("OrderID", call.order_id),
            tag("Type", call.tx_type),
            tag("InstallmentCnt", call.installment),
            tag("Amount", call.amount),
            tag("CurrencyCode", call.currency),
            tag("CardholderPresentCode", call.cardholder_present),
            tag("MotoInd", "N"),
            call.tail,
        )
    }

    async fn call(&self, call: &ApiCall<'_>) -> Result<GvpResponse> {
        // UNVERIFIED: mews sends no Content-Type. The response root name is
        // irrelevant because the XML parser drops the root.
        let xml = self.request_xml(call);
        Ok(GvpResponse(kit::post_xml(&self.http, &self.config.api_url, Some(kit::XML), xml).await?))
    }
}

impl<'a> ApiCall<'a> {
    /// The `sales`/`preauth` call that takes the money after 3D Secure. Amount,
    /// currency and type come from the callback, which `verify_callback` tied to
    /// what we posted; they are sent byte for byte as hashed.
    fn after_3d(cb: &'a Callback, order_id: &'a str) -> Result<Self> {
        let tail = format!(
            "<Secure3D>{}{}{}{}</Secure3D>",
            tag("AuthenticationCode", cb.get("cavv").unwrap_or_default()),
            tag("SecurityLevel", cb.get("eci").unwrap_or_default()),
            tag("TxnID", cb.get("xid").unwrap_or_default()),
            tag("Md", cb.require("md")?),
        );
        Ok(ApiCall {
            refund_user: false,
            order_id,
            ip: cb.get("customeripaddress").unwrap_or_default(),
            tx_type: cb.get("txntype").filter(|t| !t.is_empty()).unwrap_or("sales"),
            installment: cb.get("txninstallmentcount").unwrap_or_default(),
            amount: cb.require("txnamount")?,
            currency: cb.require("txncurrencycode")?,
            cardholder_present: "13",
            tail,
        })
    }

    /// Refund, void and inquiry calls: no installment, not cardholder-present.
    fn admin(refund_user: bool, tx_type: &'a str, order_id: &'a str, amount: &'a str, currency: &'a str) -> Self {
        ApiCall {
            refund_user,
            order_id,
            ip: "",
            tx_type,
            installment: "",
            amount,
            currency,
            cardholder_present: "0",
            tail: String::new(),
        }
    }
}

fn callback_order_id(cb: &Callback) -> Option<&str> {
    cb.get("orderid").or_else(|| cb.get("oid"))
}

fn original_retref(provider_payment_id: &Option<String>) -> Result<String> {
    match provider_payment_id.as_deref().filter(|s| !s.is_empty()) {
        Some(r) => Ok(tag("OriginalRetrefNum", r)),
        None => Err(Error::Validation(
            "provider_payment_id (the RetrefNum of the original sale) is required; read it from Payment::host_reference or status()"
                .into(),
        )),
    }
}

#[async_trait]
impl Gateway for Garanti {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Garanti
    }

    fn callback_claims(&self, cb: &Callback) -> CallbackClaims {
        CallbackClaims { order_id: callback_order_id(cb).map(Into::into), provider_payment_id: None }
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
        // Every callback, success or failure, carries a hash.
        self.verify_callback(cb)?;
        let echo = Echo {
            order_id: callback_order_id(cb).unwrap_or_default().to_string(),
            amount: cb.get("txnamount").and_then(|a| a.parse::<u64>().ok()).map(Amount::from_minor),
            currency: cb.get("txncurrencycode").and_then(Currency::from_code),
            installment: cb.get("txninstallmentcount").and_then(|t| t.parse().ok()).or(Some(1)),
        };
        let raw = kit::callback_raw(cb);
        let filled = |key: &str| cb.get(key).filter(|v| !v.is_empty()).map(String::from);
        let transaction_id = filled("transid");
        let md_status = cb.get("mdstatus").unwrap_or_default();

        if !kit::md_status_ok(md_status, self.config.allow_half_3d) {
            let bank_message = cb.get("mderrormessage").filter(|m| !m.is_empty()).or_else(|| cb.get("errmsg"));
            // Garanti's code is spelled `mdstatus=`, like the callback field.
            let decline = Decline {
                code: Some(format!("mdstatus={md_status}")),
                ..kit::md_status_decline(md_status, bank_message)
            };
            return Ok(echo.declined(decline, transaction_id, raw));
        }

        match self.config.store_type {
            StoreType::ThreeDPay => {
                let proc = cb.get("procreturncode").unwrap_or_default();
                if cb.get("response") == Some("Error") || proc != "00" {
                    let decline = Decline { code: filled("procreturncode"), message: filled("errmsg") };
                    return Ok(echo.declined(decline, transaction_id, raw));
                }
                let ids = Ids {
                    provider_payment_id: transaction_id,
                    auth_code: filled("authcode"),
                    host_reference: filled("hostrefnum"),
                };
                Ok(echo.approved(PaymentStatus::Approved, ids, raw))
            }
            StoreType::ThreeD => {
                let r = self.call(&ApiCall::after_3d(cb, &echo.order_id)?).await?;
                let ids = Ids {
                    provider_payment_id: r.get("Transaction/RetrefNum"),
                    auth_code: r.get("Transaction/AuthCode"),
                    host_reference: r.get("Transaction/RetrefNum"),
                };
                Ok(echo.after_answer(PaymentStatus::Approved, &r, ids))
            }
            StoreType::ThreeDHost => Err(Error::Validation("Garanti does not offer 3d_host".into())),
        }
    }

    async fn refund(&self, req: &RefundRequest) -> Result<OperationResult> {
        let tail = original_retref(&req.provider_payment_id)?;
        let amount = req.amount.minor().to_string();
        let call = ApiCall {
            ip: req.ip.as_deref().unwrap_or_default(),
            tail,
            ..ApiCall::admin(true, "refund", &req.order_id, &amount, req.currency.iso_numeric())
        };
        Ok(self.call(&call).await?.into_operation(&req.order_id))
    }

    async fn cancel(&self, req: &CancelRequest) -> Result<OperationResult> {
        let tail = original_retref(&req.provider_payment_id)?;
        // mews hard-codes 1.00 TRY for a void; the bank voids the whole original.
        let call = ApiCall {
            ip: req.ip.as_deref().unwrap_or_default(),
            tail,
            ..ApiCall::admin(true, "void", &req.order_id, "100", "949")
        };
        Ok(self.call(&call).await?.into_operation(&req.order_id))
    }

    async fn status(&self, req: &StatusRequest) -> Result<Payment> {
        let r = self.call(&ApiCall::admin(false, "orderinq", &req.order_id, "100", "949")).await?;
        if !r.approved() {
            return Err(kit::lookup_error(r.decline()));
        }
        let inq = |k: &str| r.get(&format!("Order/OrderInqResult/{k}"));
        // UNVERIFIED: only APPROVED and WAITINGPOSTAUTH are documented by mews/pos.
        let status = match inq("Status").map(|s| s.to_ascii_uppercase()).as_deref() {
            Some("APPROVED") => PaymentStatus::Approved,
            Some("WAITINGPOSTAUTH") => PaymentStatus::Pending,
            Some(s) if s.contains("PARTIAL") && s.contains("REFUND") => PaymentStatus::PartiallyRefunded,
            Some(s) if s.contains("REFUND") => PaymentStatus::Refunded,
            Some(s) if s.contains("VOID") || s.contains("CANCEL") => PaymentStatus::Cancelled,
            _ => PaymentStatus::Declined,
        };
        Ok(Payment {
            order_id: req.order_id.clone(),
            status,
            // UNVERIFIED: AuthAmount is read as integer kuruş.
            amount: inq("AuthAmount").and_then(|a| a.parse::<u64>().ok()).map(Amount::from_minor),
            currency: None,
            installment: inq("InstallmentCnt").and_then(|a| a.parse().ok()),
            provider_payment_id: inq("RetrefNum"),
            auth_code: inq("AuthCode"),
            host_reference: inq("RetrefNum"),
            decline: None,
            raw: r.raw(),
        })
    }
}

/// Meaning of a Garanti `mdstatus`: the shared table plus `9`, which Garanti
/// also reports as a system error.
pub fn md_status_message(md: &str) -> &'static str {
    match md {
        "9" => kit::md_status_message("5"),
        other => kit::md_status_message(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_debug_hides_secrets() {
        let c = GarantiConfig::new("1", "2", "PROVAUT", "secretpw", "secretkey").refund_credentials("PROVRFN", "rfnpw");
        let d = format!("{c:?}");
        assert!(!d.contains("secretpw") && !d.contains("secretkey") && !d.contains("rfnpw"));
    }

    #[test]
    fn three_d_host_is_not_offered() {
        let gw = Garanti::new(GarantiConfig::new("1", "2", "u", "p", "k").store_type(StoreType::ThreeDHost));
        let req = crate::testing::sample_request("https://shop.example/cb");
        assert!(matches!(gw.form(&req), Err(Error::Validation(_))));
    }
}
