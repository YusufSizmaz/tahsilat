//! NestPay / EST / Asseco (Payten) bank virtual POS, hash version `ver3`.
//!
//! One protocol, many banks: İşbank, Halkbank, Ziraat, TEB, Şekerbank,
//! QNB Finansbank, Anadolubank, ING, Alternatif Bank, Türkiye Finans, and
//! Akbank's legacy POS. Pick a [`Bank`] preset or pass your bank's URLs.
//!
//! Supported payment models:
//! - [`StoreType::ThreeD`] (`3d`): after the bank's 3D Secure page, the
//!   callback is verified and the money is captured with an XML `Auth` call.
//! - [`StoreType::ThreeDPay`] (`3d_pay`): the bank captures the money itself;
//!   the verified callback is the final answer.
//!
//! The ver3 hash follows mews/pos `AssecoPosCrypt`: every posted field except
//! `hash`, `encoding` and `nationalidno`, sorted like PHP's
//! `ksort(SORT_NATURAL | SORT_FLAG_CASE)`, values escaped (`\` → `\\`, `|` → `\|`),
//! joined with `|`, store key appended, then `base64(sha512(…))`.

use std::cmp::Ordering;
use std::collections::HashMap;

use async_trait::async_trait;

use crate::crypto::{ct_eq, random_alphanumeric, sha512_b64};
use crate::error::{Error, Result};
use crate::gateway::{CallbackClaims, Gateway, ProviderKind};
use crate::money::{Amount, Currency};
use crate::types::*;

use super::xml::{decode_body, parse_xml, tag, xml_escape};

pub const TEST_GATE_URL: &str = "https://entegrasyon.asseco-see.com.tr/fim/est3Dgate";
pub const TEST_API_URL: &str = "https://entegrasyon.asseco-see.com.tr/fim/api";

/// Banks that run the NestPay platform, with their production URLs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bank {
    /// Asseco's shared test environment.
    AssecoTest,
    Isbank,
    Halkbank,
    Ziraat,
    Teb,
    Sekerbank,
    Finansbank,
    Anadolubank,
    Ing,
    Alternatif,
    TurkiyeFinans,
    /// Akbank's legacy Asseco POS (new Akbank merchants use a different API).
    AkbankLegacy,
}

impl Bank {
    /// `(3D gate URL, XML API URL)`.
    pub fn urls(self) -> (&'static str, &'static str) {
        match self {
            Bank::AssecoTest => (TEST_GATE_URL, TEST_API_URL),
            Bank::Isbank => ("https://sanalpos.isbank.com.tr/fim/est3Dgate", "https://sanalpos.isbank.com.tr/fim/api"),
            Bank::Halkbank => {
                ("https://sanalpos.halkbank.com.tr/fim/est3dgate", "https://sanalpos.halkbank.com.tr/fim/api")
            }
            Bank::Ziraat => {
                ("https://sanalpos2.ziraatbank.com.tr/fim/est3Dgate", "https://sanalpos2.ziraatbank.com.tr/fim/api")
            }
            Bank::Teb => ("https://sanalpos.teb.com.tr/fim/est3Dgate", "https://sanalpos.teb.com.tr/fim/api"),
            Bank::Sekerbank => {
                ("https://sanalpos.sekerbank.com.tr/fim/est3Dgate", "https://sanalpos.sekerbank.com.tr/fim/api")
            }
            Bank::Finansbank => ("https://www.fbwebpos.com/fim/est3dgate", "https://www.fbwebpos.com/fim/api"),
            Bank::Anadolubank => {
                ("https://anadolusanalpos.est.com.tr/fim/est3Dgate", "https://anadolusanalpos.est.com.tr/fim/api")
            }
            Bank::Ing => ("https://sanalpos.ingbank.com.tr/fim/est3Dgate", "https://sanalpos.ingbank.com.tr/fim/api"),
            Bank::Alternatif => (
                "https://sanalpos.alternatifbank.com.tr/fim/est3Dgate",
                "https://sanalpos.alternatifbank.com.tr/fim/api",
            ),
            Bank::TurkiyeFinans => {
                ("https://sanalpos.turkiyefinans.com.tr/fim/est3Dgate", "https://sanalpos.turkiyefinans.com.tr/fim/api")
            }
            Bank::AkbankLegacy => ("https://www.sanalakpos.com/fim/est3Dgate", "https://www.sanalakpos.com/fim/api"),
        }
    }

    pub fn from_name(name: &str) -> Option<Bank> {
        Some(match name.to_ascii_lowercase().replace(['-', '_', ' '], "").as_str() {
            "assecotest" | "test" => Bank::AssecoTest,
            "isbank" | "isbankasi" => Bank::Isbank,
            "halkbank" => Bank::Halkbank,
            "ziraat" | "ziraatbank" => Bank::Ziraat,
            "teb" => Bank::Teb,
            "sekerbank" => Bank::Sekerbank,
            "finansbank" => Bank::Finansbank,
            "anadolubank" => Bank::Anadolubank,
            "ing" | "ingbank" => Bank::Ing,
            "alternatif" | "alternatifbank" => Bank::Alternatif,
            "turkiyefinans" => Bank::TurkiyeFinans,
            // Akbank's new merchants are on its own JSON API, not NestPay.
            "akbanklegacy" => Bank::AkbankLegacy,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum StoreType {
    /// `3d`: you capture with an XML call after 3D Secure.
    #[default]
    ThreeD,
    /// `3d_pay`: the bank captures; the callback carries the result.
    ThreeDPay,
}

impl StoreType {
    pub fn as_str(self) -> &'static str {
        match self {
            StoreType::ThreeD => "3d",
            StoreType::ThreeDPay => "3d_pay",
        }
    }
}

/// Credentials from the bank. `api_user`/`api_password` are the *API* user,
/// not the panel login.
#[derive(Clone)]
pub struct NestpayConfig {
    pub client_id: String,
    pub store_key: String,
    pub api_user: String,
    pub api_password: String,
    pub gate_url: String,
    pub api_url: String,
    pub store_type: StoreType,
    /// Accept "half 3D" results (`mdStatus` 2, 3, 4: card not enrolled). Off by
    /// default because the merchant then carries the chargeback risk.
    pub allow_half_3d: bool,
}

impl std::fmt::Debug for NestpayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NestpayConfig")
            .field("client_id", &self.client_id)
            .field("store_key", &"***")
            .field("api_user", &self.api_user)
            .field("api_password", &"***")
            .field("gate_url", &self.gate_url)
            .field("api_url", &self.api_url)
            .field("store_type", &self.store_type)
            .finish()
    }
}

impl NestpayConfig {
    pub fn new(
        bank: Bank,
        client_id: impl Into<String>,
        store_key: impl Into<String>,
        api_user: impl Into<String>,
        api_password: impl Into<String>,
    ) -> Self {
        let (gate, api) = bank.urls();
        NestpayConfig {
            client_id: client_id.into(),
            store_key: store_key.into(),
            api_user: api_user.into(),
            api_password: api_password.into(),
            gate_url: gate.into(),
            api_url: api.into(),
            store_type: StoreType::ThreeD,
            allow_half_3d: false,
        }
    }

    pub fn store_type(mut self, t: StoreType) -> Self {
        self.store_type = t;
        self
    }
}

pub struct Nestpay {
    config: NestpayConfig,
    http: reqwest::Client,
}

impl std::fmt::Debug for Nestpay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Nestpay").field("config", &self.config).finish()
    }
}

// ---------------------------------------------------------------- hash ver3

/// Field names left out of the hash (compared case-insensitively).
const EXCLUDED: &[&str] = &["hash", "encoding", "nationalidno"];

/// The ver3 plaintext, exposed for debugging "Guvenlik Kodu hatali" errors.
pub fn ver3_plaintext<'a>(fields: impl IntoIterator<Item = (&'a str, &'a str)>, store_key: &str) -> String {
    let mut pairs: Vec<(&str, &str)> =
        fields.into_iter().filter(|(k, _)| !EXCLUDED.contains(&k.to_ascii_lowercase().as_str())).collect();
    // `sort_by` is stable, like PHP 8's sort.
    pairs.sort_by(|a, b| php_strnatcasecmp(a.0.as_bytes(), b.0.as_bytes()));
    let escape = |v: &str| v.replace('\\', "\\\\").replace('|', "\\|");
    let mut parts: Vec<String> = pairs.iter().map(|(_, v)| escape(v)).collect();
    parts.push(escape(store_key));
    parts.join("|")
}

/// `base64(sha512(ver3_plaintext))`.
pub fn ver3_hash<'a>(fields: impl IntoIterator<Item = (&'a str, &'a str)>, store_key: &str) -> String {
    sha512_b64(&ver3_plaintext(fields, store_key))
}

/// Port of php-src `strnatcmp_ex(a, b, is_case_insensitive = 1)`, which backs
/// `ksort(SORT_NATURAL | SORT_FLAG_CASE)`. Case folding is `toupper`, so `_`
/// sorts *after* letters; digit runs compare as numbers.
pub fn php_strnatcasecmp(a: &[u8], b: &[u8]) -> Ordering {
    let (la, lb) = (a.len(), b.len());
    if la == 0 || lb == 0 {
        return la.cmp(&lb);
    }
    let at = |s: &[u8], i: usize| s.get(i).copied().unwrap_or(0);
    let (mut ai, mut bi) = (0usize, 0usize);
    let (mut ca, mut cb) = (a[0], b[0]);
    // skip leading zeros that are followed by a digit
    while ca == b'0' && ai + 1 < la && a[ai + 1].is_ascii_digit() {
        ai += 1;
        ca = a[ai];
    }
    while cb == b'0' && bi + 1 < lb && b[bi + 1].is_ascii_digit() {
        bi += 1;
        cb = b[bi];
    }
    loop {
        while is_c_space(ca) {
            ai += 1;
            ca = at(a, ai);
        }
        while is_c_space(cb) {
            bi += 1;
            cb = at(b, bi);
        }
        if ca.is_ascii_digit() && cb.is_ascii_digit() {
            let fractional = ca == b'0' || cb == b'0';
            let (result, nai, nbi) = if fractional { compare_left(a, ai, b, bi) } else { compare_right(a, ai, b, bi) };
            ai = nai;
            bi = nbi;
            if result != Ordering::Equal {
                return result;
            }
            if ai == la && bi == lb {
                return Ordering::Equal;
            }
            if ai == la {
                return Ordering::Less;
            }
            if bi == lb {
                return Ordering::Greater;
            }
            ca = at(a, ai);
            cb = at(b, bi);
        }
        let (ua, ub) = (ca.to_ascii_uppercase(), cb.to_ascii_uppercase());
        match ua.cmp(&ub) {
            Ordering::Equal => {}
            other => return other,
        }
        ai += 1;
        bi += 1;
        if ai >= la && bi >= lb {
            return Ordering::Equal;
        }
        if ai >= la {
            return Ordering::Less;
        }
        if bi >= lb {
            return Ordering::Greater;
        }
        ca = at(a, ai);
        cb = at(b, bi);
    }
}

fn is_c_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r')
}

fn compare_right(a: &[u8], mut ai: usize, b: &[u8], mut bi: usize) -> (Ordering, usize, usize) {
    let mut bias = Ordering::Equal;
    loop {
        let a_end = ai >= a.len() || !a[ai].is_ascii_digit();
        let b_end = bi >= b.len() || !b[bi].is_ascii_digit();
        match (a_end, b_end) {
            (true, true) => return (bias, ai, bi),
            (true, false) => return (Ordering::Less, ai, bi),
            (false, true) => return (Ordering::Greater, ai, bi),
            _ => {}
        }
        if bias == Ordering::Equal {
            bias = a[ai].cmp(&b[bi]);
        }
        ai += 1;
        bi += 1;
    }
}

fn compare_left(a: &[u8], mut ai: usize, b: &[u8], mut bi: usize) -> (Ordering, usize, usize) {
    loop {
        let a_end = ai >= a.len() || !a[ai].is_ascii_digit();
        let b_end = bi >= b.len() || !b[bi].is_ascii_digit();
        match (a_end, b_end) {
            (true, true) => return (Ordering::Equal, ai, bi),
            (true, false) => return (Ordering::Less, ai, bi),
            (false, true) => return (Ordering::Greater, ai, bi),
            _ => {}
        }
        match a[ai].cmp(&b[bi]) {
            Ordering::Equal => {}
            other => return (other, ai, bi),
        }
        ai += 1;
        bi += 1;
    }
}

// ---------------------------------------------------------------- XML API

#[derive(Debug, Default)]
struct Cc5Response(HashMap<String, String>);

impl Cc5Response {
    fn get(&self, k: &str) -> Option<String> {
        self.0.get(k).filter(|v| !v.is_empty()).cloned()
    }

    fn approved(&self) -> bool {
        self.get("ProcReturnCode").as_deref() == Some("00")
    }

    fn decline(&self) -> Decline {
        Decline {
            code: self.get("Extra/ERRORCODE").or_else(|| self.get("ERRORCODE")).or_else(|| self.get("ProcReturnCode")),
            message: self.get("ErrMsg"),
        }
    }

    fn raw(&self) -> serde_json::Value {
        serde_json::to_value(&self.0).unwrap_or_default()
    }

    /// `Extra/ORDERSTATUS` holds tab-separated `KEY:VALUE` pairs.
    fn order_status(&self, key: &str) -> Option<String> {
        if let Some(v) = self.get(&format!("Extra/{key}")) {
            return Some(v);
        }
        let blob = self.0.get("Extra/ORDERSTATUS")?;
        blob.split('\t')
            .find_map(|pair| pair.split_once(':').filter(|(k, _)| k.trim() == key).map(|(_, v)| v.trim().to_string()))
            .filter(|v| !v.is_empty())
    }
}

impl Nestpay {
    pub fn new(config: NestpayConfig) -> Self {
        Self::with_client(config, crate::default_http_client())
    }

    pub fn with_client(config: NestpayConfig, http: reqwest::Client) -> Self {
        Nestpay { config, http }
    }

    /// The form the shopper's browser posts to the bank's 3D gate.
    pub fn form(&self, req: &PaymentRequest) -> Result<HtmlForm> {
        self.form_with_rnd(req, &random_alphanumeric(20), "Auth")
    }

    /// The same form with `TranType=PreAuth`: the bank only holds the amount.
    pub fn preauth_form(&self, req: &PaymentRequest) -> Result<HtmlForm> {
        self.form_with_rnd(req, &random_alphanumeric(20), "PreAuth")
    }

    fn form_with_rnd(&self, req: &PaymentRequest, rnd: &str, tran_type: &str) -> Result<HtmlForm> {
        req.validate()?;
        let mut fields: Vec<(String, String)> = [
            ("clientid", self.config.client_id.clone()),
            ("storetype", self.config.store_type.as_str().into()),
            ("amount", req.amount.to_decimal_string()),
            ("oid", req.order_id.clone()),
            ("okUrl", req.callback_url.clone()),
            ("failUrl", req.callback_url.clone()),
            ("rnd", rnd.into()),
            ("lang", req.locale.as_str().into()),
            ("currency", req.currency.iso_numeric().into()),
            ("taksit", installment_field(req.installment)),
            ("TranType", tran_type.into()),
            ("hashAlgorithm", "ver3".into()),
            ("pan", req.card.number.clone()),
            ("Ecom_Payment_Card_ExpDate_Month", req.card.month_2()),
            ("Ecom_Payment_Card_ExpDate_Year", req.card.year_2()),
            ("cv2", req.card.cvv.clone()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        let hash = ver3_hash(fields.iter().map(|(k, v)| (k.as_str(), v.as_str())), &self.config.store_key);
        fields.push(("hash".into(), hash));
        Ok(HtmlForm { action: self.config.gate_url.clone(), fields })
    }

    /// Checks the `HASH` the bank put on a callback.
    pub fn verify_callback(&self, cb: &Callback) -> Result<()> {
        let received =
            cb.get("HASH").or_else(|| cb.get("hash")).ok_or(Error::InvalidSignature("callback has no HASH"))?;
        if cb.get("hashAlgorithm").is_some_and(|a| a != "ver3") {
            return Err(Error::InvalidSignature("callback is not hashed with ver3"));
        }
        let expected = ver3_hash(cb.fields.iter().map(|(k, v)| (k.as_str(), v.as_str())), &self.config.store_key);
        if ct_eq(&expected, received) {
            Ok(())
        } else {
            Err(Error::InvalidSignature("NestPay callback HASH"))
        }
    }

    fn request_xml(&self, body: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"ISO-8859-9\"?>\n<CC5Request><Name>{}</Name><Password>{}</Password><ClientId>{}</ClientId>{body}</CC5Request>",
            xml_escape(&self.config.api_user),
            xml_escape(&self.config.api_password),
            xml_escape(&self.config.client_id)
        )
    }

    async fn call(&self, body: &str) -> Result<Cc5Response> {
        let response = self.http.post(&self.config.api_url).body(self.request_xml(body)).send().await?;
        let bytes = response.bytes().await?;
        Ok(Cc5Response(parse_xml(&decode_body(&bytes))?))
    }

    fn md_status_ok(&self, md: &str) -> bool {
        md == "1" || (self.config.allow_half_3d && matches!(md, "2" | "3" | "4"))
    }
}

fn installment_field(n: u8) -> String {
    if n <= 1 {
        String::new()
    } else {
        n.to_string()
    }
}

#[async_trait]
impl Gateway for Nestpay {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Nestpay
    }

    fn callback_claims(&self, cb: &Callback) -> CallbackClaims {
        CallbackClaims {
            order_id: cb.get("oid").or_else(|| cb.get("ReturnOid")).map(Into::into),
            provider_payment_id: None,
        }
    }

    async fn start_3ds(&self, req: &PaymentRequest) -> Result<ThreeDsSession> {
        Ok(ThreeDsSession {
            order_id: req.order_id.clone(),
            provider_payment_id: None,
            next_action: NextAction::Form { form: self.form(req)? },
            resume: None,
        })
    }

    async fn start_3ds_preauth(&self, req: &PaymentRequest) -> Result<ThreeDsSession> {
        Ok(ThreeDsSession {
            order_id: req.order_id.clone(),
            provider_payment_id: None,
            next_action: NextAction::Form { form: self.preauth_form(req)? },
            resume: Some(ResumeState("preauth".into())),
        })
    }

    /// `PostAuth` (provizyon kapama). `amount: None` captures the whole hold.
    async fn capture(&self, req: &CaptureRequest) -> Result<OperationResult> {
        let total = req.amount.map(|a| a.to_decimal_string());
        let mut body = vec![tag("Type", "PostAuth"), tag("OrderId", &req.order_id)];
        if let Some(total) = &total {
            body.push(tag("Total", total));
            body.push(tag("Currency", req.currency.iso_numeric()));
        }
        let r = self.call(&body.concat()).await?;
        Ok(OperationResult {
            success: r.approved(),
            order_id: req.order_id.clone(),
            reference: r.get("TransId"),
            decline: (!r.approved()).then(|| r.decline()),
            raw: r.raw(),
        })
    }

    async fn complete_3ds(&self, cb: &Callback) -> Result<Payment> {
        self.complete(cb, false).await
    }

    async fn complete_3ds_resumed(&self, cb: &Callback, resume: Option<&ResumeState>) -> Result<Payment> {
        self.complete(cb, resume.is_some_and(|r| r.0 == "preauth")).await
    }

    async fn refund(&self, req: &RefundRequest) -> Result<OperationResult> {
        self.refund_inner(req).await
    }

    async fn cancel(&self, req: &CancelRequest) -> Result<OperationResult> {
        let body = [tag("Type", "Void"), tag("OrderId", &req.order_id)].concat();
        let r = self.call(&body).await?;
        Ok(OperationResult {
            success: r.approved(),
            order_id: req.order_id.clone(),
            reference: r.get("TransId"),
            decline: (!r.approved()).then(|| r.decline()),
            raw: r.raw(),
        })
    }

    async fn status(&self, req: &StatusRequest) -> Result<Payment> {
        let body = format!("{}<Extra><ORDERSTATUS>QUERY</ORDERSTATUS></Extra>", tag("OrderId", &req.order_id));
        let r = self.call(&body).await?;
        if !r.approved() {
            let d = r.decline();
            return Err(Error::provider(
                d.code.unwrap_or_default(),
                d.message.unwrap_or_else(|| "order not found".into()),
            ));
        }
        let status = match r.order_status("TRANS_STAT").as_deref() {
            Some("A" | "C" | "S") => match r.order_status("CHARGE_TYPE_CD").as_deref() {
                Some("C") => PaymentStatus::Refunded,
                _ => PaymentStatus::Approved,
            },
            Some("PN") => PaymentStatus::Pending,
            Some("CNCL" | "V") => PaymentStatus::Cancelled,
            _ => PaymentStatus::Declined,
        };
        Ok(Payment {
            order_id: req.order_id.clone(),
            status,
            // ORDERSTATUS amounts are in minor units.
            amount: r.order_status("ORIG_TRANS_AMT").and_then(|a| a.parse::<u64>().ok()).map(Amount::from_minor),
            currency: None,
            installment: None,
            provider_payment_id: r.get("TransId").or_else(|| r.order_status("TRANS_ID")),
            auth_code: r.order_status("AUTH_CODE"),
            host_reference: r.order_status("HOST_REF_NUM"),
            decline: None,
            raw: r.raw(),
        })
    }
}

fn callback_raw(cb: &Callback) -> serde_json::Value {
    // Banks do not echo the PAN, but drop anything card-like just in case.
    let safe: std::collections::BTreeMap<&String, &String> = cb
        .fields
        .iter()
        .filter(|(k, _)| {
            !matches!(k.as_str(), "pan" | "cv2" | "Ecom_Payment_Card_ExpDate_Month" | "Ecom_Payment_Card_ExpDate_Year")
        })
        .collect();
    serde_json::to_value(safe).unwrap_or_default()
}

/// Meaning of a NestPay `mdStatus`, from the Payten 3D integration guide.
pub fn md_status_message(md: &str) -> &'static str {
    match md {
        "1" => "Full 3D Secure authentication",
        "2" | "3" | "4" => "Half 3D Secure: card or issuer not enrolled",
        "5" | "6" | "7" | "8" => "No valid 3D Secure authentication or system error",
        "0" => "3D Secure authentication failed",
        _ => "3D Secure was not completed",
    }
}

impl Nestpay {
    async fn complete(&self, cb: &Callback, preauth: bool) -> Result<Payment> {
        // Every callback, success or failure, carries a HASH over all its fields.
        self.verify_callback(cb)?;
        // `TranType` is echoed under the hash, so the shopper can't flip it.
        let preauth = preauth || cb.get("TranType") == Some("PreAuth");
        let ok_status = if preauth { PaymentStatus::Authorized } else { PaymentStatus::Approved };
        let oid = cb.get("oid").or_else(|| cb.get("ReturnOid")).unwrap_or_default().to_string();
        let md_status = cb.get("mdStatus").unwrap_or_default();
        let amount = cb.get("amount").and_then(|a| Amount::parse_rounded(&a.replace(',', ".")).ok());
        let currency = cb.get("currency").and_then(Currency::from_code);
        let installment = cb.get("taksit").and_then(|t| t.parse().ok()).or(Some(1));
        let declined = |code: Option<String>, message: Option<String>| Payment {
            order_id: oid.clone(),
            status: PaymentStatus::Declined,
            amount,
            currency,
            installment,
            provider_payment_id: cb.get("TransId").filter(|s| !s.is_empty()).map(Into::into),
            auth_code: None,
            host_reference: None,
            decline: Some(Decline { code, message }),
            raw: callback_raw(cb),
        };

        if !self.md_status_ok(md_status) {
            let message = cb
                .get("mdErrorMsg")
                .or_else(|| cb.get("ErrMsg"))
                .map(Into::into)
                .or_else(|| Some(md_status_message(md_status).into()));
            return Ok(declined(Some(format!("mdStatus={md_status}")), message));
        }

        match self.config.store_type {
            StoreType::ThreeDPay => {
                if cb.get("ProcReturnCode") != Some("00") {
                    return Ok(declined(cb.get("ProcReturnCode").map(Into::into), cb.get("ErrMsg").map(Into::into)));
                }
                Ok(Payment {
                    order_id: oid.clone(),
                    status: ok_status,
                    amount,
                    currency,
                    installment,
                    provider_payment_id: cb.get("TransId").map(Into::into),
                    auth_code: cb.get("AuthCode").map(Into::into),
                    host_reference: cb.get("HostRefNum").map(Into::into),
                    decline: None,
                    raw: callback_raw(cb),
                })
            }
            StoreType::ThreeD => {
                // The amount and currency come from the hashed callback, so they
                // are exactly what the shopper authenticated.
                let body = [
                    tag("Type", if preauth { "PreAuth" } else { "Auth" }),
                    tag("IPAddress", cb.get("clientIp").unwrap_or("127.0.0.1")),
                    tag("OrderId", &oid),
                    tag("Total", cb.require("amount")?),
                    tag("Currency", cb.require("currency")?),
                    tag("Taksit", cb.get("taksit").unwrap_or_default()),
                    tag("Number", cb.require("md")?),
                    tag("PayerTxnId", cb.get("xid").unwrap_or_default()),
                    tag("PayerSecurityLevel", cb.get("eci").unwrap_or_default()),
                    tag("PayerAuthenticationCode", cb.get("cavv").unwrap_or_default()),
                    tag("Mode", "P"),
                ]
                .concat();
                let r = self.call(&body).await?;
                let approved = r.approved();
                Ok(Payment {
                    order_id: oid.clone(),
                    status: if approved { ok_status } else { PaymentStatus::Declined },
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

    async fn refund_inner(&self, req: &RefundRequest) -> Result<OperationResult> {
        let body = [
            tag("Type", "Credit"),
            tag("OrderId", &req.order_id),
            tag("Total", &req.amount.to_decimal_string()),
            tag("Currency", req.currency.iso_numeric()),
        ]
        .concat();
        let r = self.call(&body).await?;
        Ok(OperationResult {
            success: r.approved(),
            order_id: req.order_id.clone(),
            reference: r.get("TransId"),
            decline: (!r.approved()).then(|| r.decline()),
            raw: r.raw(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn natural_case_sort_matches_php() {
        let mut keys = vec!["a_b", "aB", "ab", "AC", "x10", "x9", "x09", "Z", "z_"];
        keys.sort_by(|a, b| php_strnatcasecmp(a.as_bytes(), b.as_bytes()));
        assert_eq!(keys, ["aB", "ab", "AC", "a_b", "x09", "x9", "x10", "Z", "z_"]);
    }

    #[test]
    fn escapes_values_and_store_key() {
        let fields = [("oid", "A|B\\C"), ("hash", "ignored"), ("encoding", "x"), ("NationalIdNo", "1")];
        assert_eq!(ver3_plaintext(fields, "K|\\"), "A\\|B\\\\C|K\\|\\\\");
    }

    #[test]
    fn parses_cc5_response() {
        let xml = r#"<?xml version="1.0" encoding="ISO-8859-9"?><CC5Response><OrderId>X1</OrderId><Response>Approved</Response><AuthCode>P18552</AuthCode><ProcReturnCode>00</ProcReturnCode><TransId>23253WkfD10806</TransId><ErrMsg></ErrMsg><Extra><TRXDATE>20230910 22:36:30</TRXDATE><CARDISSUER>Z&#x130;RAAT BANKASI</CARDISSUER></Extra></CC5Response>"#;
        let r = Cc5Response(parse_xml(xml).unwrap());
        assert!(r.approved());
        assert_eq!(r.get("AuthCode").as_deref(), Some("P18552"));
        assert_eq!(r.get("Extra/CARDISSUER").as_deref(), Some("ZİRAAT BANKASI"));
        assert_eq!(r.get("ErrMsg"), None);
    }

    #[test]
    fn decodes_latin5() {
        assert_eq!(decode_body(&[0xDD, 0xFE, b'b', b'a', b'n', b'k']), "İşbank");
        assert_eq!(decode_body("İşbank".as_bytes()), "İşbank");
    }

    #[test]
    fn reads_tab_separated_order_status() {
        let mut m = HashMap::new();
        m.insert(
            "Extra/ORDERSTATUS".to_string(),
            "ORD_ID:X1\tTRANS_STAT:C\tORIG_TRANS_AMT:101\tAUTH_CODE:".to_string(),
        );
        let r = Cc5Response(m);
        assert_eq!(r.order_status("TRANS_STAT").as_deref(), Some("C"));
        assert_eq!(r.order_status("ORIG_TRANS_AMT").as_deref(), Some("101"));
        assert_eq!(r.order_status("AUTH_CODE"), None);
    }

    #[test]
    fn form_hash_is_over_every_posted_field() {
        let np = Nestpay::new(NestpayConfig::new(Bank::AssecoTest, "700655000200", "TRPS0200", "u", "p"));
        let req = crate::testing::sample_request("https://shop.example/cb");
        let form = np.form_with_rnd(&req, "0123456789ABCDEFGHIJ", "Auth").unwrap();
        let (last_key, last_val) = form.fields.last().unwrap();
        assert_eq!(last_key, "hash");
        let recomputed =
            ver3_hash(form.fields[..form.fields.len() - 1].iter().map(|(k, v)| (k.as_str(), v.as_str())), "TRPS0200");
        assert_eq!(&recomputed, last_val);
        assert!(form.fields.iter().any(|(k, v)| k == "taksit" && v.is_empty()));
        assert!(form.fields.iter().any(|(k, v)| k == "Ecom_Payment_Card_ExpDate_Year" && v == "30"));
    }
}
