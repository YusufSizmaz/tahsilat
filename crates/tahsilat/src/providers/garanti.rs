//! Garanti BBVA Virtual POS (GVP), API version 512.
//!
//! Supported payment models:
//! - [`StoreType::ThreeD`] (`3d`): after the bank's 3D Secure page the callback is
//!   verified and the money is taken with an XML `sales`/`preauth` call to `VPServlet`
//!   that carries the CAVV, ECI, XID and MD.
//! - [`StoreType::ThreeDPay`] (`3d_pay`): the bank takes the money itself; the verified
//!   callback is the final answer.
//!
//! `3d_host` is not offered by Garanti. The browser posts to `gt3dengine`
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

use std::collections::BTreeMap;

use async_trait::async_trait;

use crate::crypto::{ct_eq, sha1_b64, sha1_hex_upper, sha512_hex_upper};
use crate::error::{Error, Result};
use crate::gateway::{CallbackClaims, Gateway, ProviderKind};
use crate::money::{Amount, Currency};
use crate::types::*;

use super::xml::{decode_body, parse_xml, tag};

pub const TEST_GATE_URL: &str = "https://sanalposprovtest.garantibbva.com.tr/servlet/gt3dengine";
pub const TEST_API_URL: &str = "https://sanalposprovtest.garantibbva.com.tr/VPServlet";
pub const PROD_GATE_URL: &str = "https://sanalpos.garanti.com.tr/servlet/gt3dengine";
pub const PROD_API_URL: &str = "https://sanalposprov.garanti.com.tr/VPServlet";

const API_VERSION: &str = "512";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum StoreType {
    /// `3d`: you take the money with an XML call after 3D Secure.
    #[default]
    ThreeD,
    /// `3d_pay`: the bank takes the money; the callback carries the result.
    ThreeDPay,
}

impl StoreType {
    pub fn as_str(self) -> &'static str {
        match self {
            StoreType::ThreeD => "3d",
            StoreType::ThreeDPay => "3d_pay",
        }
    }

    fn security_level(self) -> &'static str {
        match self {
            StoreType::ThreeD => "3D",
            StoreType::ThreeDPay => "3D_PAY",
        }
    }
}

/// Credentials from the bank.
#[derive(Clone)]
pub struct GarantiConfig {
    pub merchant_id: String,
    /// As issued (8 digits); zero-padded to 9 only inside SecurityData.
    pub terminal_id: String,
    /// Provision user, normally `PROVAUT`.
    pub prov_user: String,
    pub prov_password: String,
    /// Refund user, normally `PROVRFN`. Falls back to the provision user when `None`.
    pub refund_user: Option<String>,
    pub refund_password: Option<String>,
    pub store_key: String,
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

impl std::fmt::Debug for GarantiConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GarantiConfig")
            .field("merchant_id", &self.merchant_id)
            .field("terminal_id", &self.terminal_id)
            .field("prov_user", &self.prov_user)
            .field("prov_password", &"***")
            .field("refund_user", &self.refund_user)
            .field("refund_password", &self.refund_password.as_ref().map(|_| "***"))
            .field("store_key", &"***")
            .field("store_type", &self.store_type)
            .field("gate_url", &self.gate_url)
            .field("api_url", &self.api_url)
            .field("test_mode", &self.test_mode)
            .field("allow_half_3d", &self.allow_half_3d)
            .finish()
    }
}

impl GarantiConfig {
    /// Points at the bank's test environment (`Mode=TEST`). Call [`production`](Self::production) to go live.
    pub fn new(
        merchant_id: impl Into<String>,
        terminal_id: impl Into<String>,
        prov_user: impl Into<String>,
        prov_password: impl Into<String>,
        store_key: impl Into<String>,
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

    pub fn refund_credentials(mut self, user: impl Into<String>, password: impl Into<String>) -> Self {
        self.refund_user = Some(user.into());
        self.refund_password = Some(password.into());
        self
    }

    pub fn store_type(mut self, t: StoreType) -> Self {
        self.store_type = t;
        self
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
            (true, Some(u), Some(p)) => (u, p),
            _ => (&self.prov_user, &self.prov_password),
        }
    }
}

pub struct Garanti {
    config: GarantiConfig,
    http: reqwest::Client,
}

impl std::fmt::Debug for Garanti {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Garanti").field("config", &self.config).finish()
    }
}

// ---------------------------------------------------------------- hashes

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

// ---------------------------------------------------------------- XML API

#[derive(Debug, Default)]
struct GvpResponse(std::collections::HashMap<String, String>);

impl GvpResponse {
    fn get(&self, k: &str) -> Option<String> {
        self.0.get(k).filter(|v| !v.is_empty()).cloned()
    }

    fn approved(&self) -> bool {
        self.0.get("Transaction/Response/Code").map(String::as_str) == Some("00")
    }

    fn decline(&self) -> Decline {
        Decline {
            code: self.get("Transaction/Response/ReasonCode").or_else(|| self.get("Transaction/Response/Code")),
            message: self
                .get("Transaction/Response/ErrorMsg")
                .or_else(|| self.get("Transaction/Response/SysErrMsg"))
                .or_else(|| self.get("Transaction/Response/Message")),
        }
    }

    fn raw(&self) -> serde_json::Value {
        serde_json::to_value(&self.0).unwrap_or_default()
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
        let installment = installment_field(req.installment);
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
            ("secure3dsecuritylevel", c.store_type.security_level().to_string()),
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
        let response = self
            .http
            .post(&self.config.api_url)
            .header("Content-Type", "text/xml; charset=UTF-8") // UNVERIFIED: mews sends no Content-Type
            .body(self.request_xml(call))
            .send()
            .await?;
        let bytes = response.bytes().await?;
        // UNVERIFIED: the response root name is irrelevant because `parse_xml` drops the root.
        Ok(GvpResponse(parse_xml(&decode_body(&bytes))?))
    }

    fn md_status_ok(&self, md: &str) -> bool {
        md == "1" || (self.config.allow_half_3d && matches!(md, "2" | "3" | "4"))
    }
}

impl<'a> ApiCall<'a> {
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

fn installment_field(n: u8) -> String {
    if n <= 1 {
        String::new()
    } else {
        n.to_string()
    }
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
        CallbackClaims {
            order_id: cb.get("orderid").or_else(|| cb.get("oid")).map(Into::into),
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
        // Every callback, success or failure, carries a hash.
        self.verify_callback(cb)?;
        let oid = cb.get("orderid").or_else(|| cb.get("oid")).unwrap_or_default().to_string();
        let md_status = cb.get("mdstatus").unwrap_or_default();
        let amount = cb.get("txnamount").and_then(|a| a.parse::<u64>().ok()).map(Amount::from_minor);
        let currency = cb.get("txncurrencycode").and_then(Currency::from_code);
        let installment = cb.get("txninstallmentcount").and_then(|t| t.parse().ok()).or(Some(1));
        let declined = |code: Option<String>, message: Option<String>| Payment {
            order_id: oid.clone(),
            status: PaymentStatus::Declined,
            amount,
            currency,
            installment,
            provider_payment_id: cb.get("transid").filter(|s| !s.is_empty()).map(Into::into),
            auth_code: None,
            host_reference: None,
            decline: Some(Decline { code, message }),
            raw: callback_raw(cb),
        };

        if !self.md_status_ok(md_status) {
            let message = cb
                .get("mderrormessage")
                .filter(|s| !s.is_empty())
                .or_else(|| cb.get("errmsg").filter(|s| !s.is_empty()))
                .map(Into::into)
                .or_else(|| Some(md_status_message(md_status).into()));
            return Ok(declined(Some(format!("mdstatus={md_status}")), message));
        }

        match self.config.store_type {
            StoreType::ThreeDPay => {
                let proc = cb.get("procreturncode").unwrap_or_default();
                if cb.get("response") == Some("Error") || proc != "00" {
                    let code = Some(proc).filter(|s| !s.is_empty()).map(Into::into);
                    return Ok(declined(code, cb.get("errmsg").filter(|s| !s.is_empty()).map(Into::into)));
                }
                Ok(Payment {
                    order_id: oid.clone(),
                    status: PaymentStatus::Approved,
                    amount,
                    currency,
                    installment,
                    provider_payment_id: cb.get("transid").filter(|s| !s.is_empty()).map(Into::into),
                    auth_code: cb.get("authcode").filter(|s| !s.is_empty()).map(Into::into),
                    host_reference: cb.get("hostrefnum").filter(|s| !s.is_empty()).map(Into::into),
                    decline: None,
                    raw: callback_raw(cb),
                })
            }
            StoreType::ThreeD => {
                // Amount, currency and type come from the callback, which `verify_callback`
                // tied to what we posted; they are sent byte for byte as hashed.
                let amount_s = cb.require("txnamount")?;
                let currency_s = cb.require("txncurrencycode")?;
                let tail = format!(
                    "<Secure3D>{}{}{}{}</Secure3D>",
                    tag("AuthenticationCode", cb.get("cavv").unwrap_or_default()),
                    tag("SecurityLevel", cb.get("eci").unwrap_or_default()),
                    tag("TxnID", cb.get("xid").unwrap_or_default()),
                    tag("Md", cb.require("md")?),
                );
                let r = self
                    .call(&ApiCall {
                        refund_user: false,
                        order_id: &oid,
                        ip: cb.get("customeripaddress").unwrap_or_default(),
                        tx_type: cb.get("txntype").filter(|t| !t.is_empty()).unwrap_or("sales"),
                        installment: cb.get("txninstallmentcount").unwrap_or_default(),
                        amount: amount_s,
                        currency: currency_s,
                        cardholder_present: "13",
                        tail,
                    })
                    .await?;
                let approved = r.approved();
                Ok(Payment {
                    order_id: oid.clone(),
                    status: if approved { PaymentStatus::Approved } else { PaymentStatus::Declined },
                    amount,
                    currency,
                    installment,
                    provider_payment_id: r.get("Transaction/RetrefNum"),
                    auth_code: r.get("Transaction/AuthCode"),
                    host_reference: r.get("Transaction/RetrefNum"),
                    decline: (!approved).then(|| r.decline()),
                    raw: r.raw(),
                })
            }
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
        let r = self.call(&call).await?;
        Ok(operation_result(&req.order_id, &r))
    }

    async fn cancel(&self, req: &CancelRequest) -> Result<OperationResult> {
        let tail = original_retref(&req.provider_payment_id)?;
        // mews hard-codes 1.00 TRY for a void; the bank voids the whole original.
        let call = ApiCall {
            ip: req.ip.as_deref().unwrap_or_default(),
            tail,
            ..ApiCall::admin(true, "void", &req.order_id, "100", "949")
        };
        let r = self.call(&call).await?;
        Ok(operation_result(&req.order_id, &r))
    }

    async fn status(&self, req: &StatusRequest) -> Result<Payment> {
        let r = self.call(&ApiCall::admin(false, "orderinq", &req.order_id, "100", "949")).await?;
        if !r.approved() {
            let d = r.decline();
            return Err(Error::provider(
                d.code.unwrap_or_default(),
                d.message.unwrap_or_else(|| "order not found".into()),
            ));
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

fn operation_result(order_id: &str, r: &GvpResponse) -> OperationResult {
    let approved = r.approved();
    OperationResult {
        success: approved,
        order_id: order_id.to_string(),
        reference: r.get("Transaction/RetrefNum"),
        decline: (!approved).then(|| r.decline()),
        raw: r.raw(),
    }
}

fn callback_raw(cb: &Callback) -> serde_json::Value {
    // The bank does not echo card data, but drop anything card-like just in case.
    let safe: BTreeMap<&String, &String> = cb
        .fields
        .iter()
        .filter(|(k, _)| {
            !matches!(
                k.to_ascii_lowercase().as_str(),
                "cardnumber" | "cardcvv2" | "cardexpiredatemonth" | "cardexpiredateyear" | "pan"
            )
        })
        .collect();
    serde_json::to_value(safe).unwrap_or_default()
}

/// Meaning of a Garanti `mdstatus`.
pub fn md_status_message(md: &str) -> &'static str {
    match md {
        "1" => "Full 3D Secure authentication",
        "2" | "3" | "4" => "Half 3D Secure: card or issuer not enrolled",
        "5" | "6" | "7" | "8" | "9" => "No valid 3D Secure authentication or system error",
        "0" => "3D Secure authentication failed",
        _ => "3D Secure was not completed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pads_terminal_id_to_nine_digits() {
        assert_eq!(security_data("123qweASD/", "30691298"), security_data("123qweASD/", "030691298"));
    }

    #[test]
    fn config_debug_hides_secrets() {
        let c = GarantiConfig::new("1", "2", "PROVAUT", "secretpw", "secretkey").refund_credentials("PROVRFN", "rfnpw");
        let d = format!("{c:?}");
        assert!(!d.contains("secretpw") && !d.contains("secretkey") && !d.contains("rfnpw"));
    }
}
