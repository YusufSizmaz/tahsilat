//! NestPay / EST / Asseco (Payten) bank virtual POS, hash version `ver3`.
//!
//! One protocol, many banks: İşbank, Halkbank, Ziraat, TEB, Şekerbank,
//! QNB Finansbank, Anadolubank, ING, Alternatif Bank, Türkiye Finans, and
//! Akbank's legacy POS. Pick a [`Bank`] preset or pass your bank's URLs.
//!
//! Supported payment models (`3d_host` is not offered by NestPay and is
//! rejected with [`Error::Validation`]):
//! - [`StoreType::ThreeD`] (`3d`): after the bank's 3D Secure page, the
//!   callback is verified and the money is captured with an XML `Auth` call.
//! - [`StoreType::ThreeDPay`] (`3d_pay`): the bank captures the money itself;
//!   the verified callback is the final answer.
//!
//! The ver3 hash is in the `hash` submodule; [`ver3_hash`] and [`ver3_plaintext`] are
//! re-exported for debugging "Guvenlik Kodu hatali" errors.

mod hash;

use async_trait::async_trait;

use crate::crypto::{ct_eq, random_alphanumeric};
use crate::error::{Error, Result};
use crate::gateway::{CallbackClaims, Gateway, ProviderKind};
use crate::money::{Amount, Currency};
use crate::secret::Secret;
use crate::types::*;

use super::kit::{self, BankAnswer, Echo, Fields, Ids};
use super::xml::tag;

pub use self::hash::{php_strnatcasecmp, ver3_hash, ver3_plaintext};
pub use crate::StoreType;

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

/// Credentials from the bank. `api_user`/`api_password` are the *API* user,
/// not the panel login.
#[derive(Clone, Debug)]
pub struct NestpayConfig {
    pub client_id: String,
    pub store_key: Secret,
    pub api_user: String,
    pub api_password: Secret,
    pub gate_url: String,
    pub api_url: String,
    /// `ThreeD` or `ThreeDPay`; `ThreeDHost` is rejected.
    pub store_type: StoreType,
    /// Accept "half 3D" results (`mdStatus` 2, 3, 4: card not enrolled). Off by
    /// default because the merchant then carries the chargeback risk.
    pub allow_half_3d: bool,
}

impl NestpayConfig {
    pub fn new(
        bank: Bank,
        client_id: impl Into<String>,
        store_key: impl Into<Secret>,
        api_user: impl Into<String>,
        api_password: impl Into<Secret>,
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

    /// The bank's `storetype` value, or a validation error for a model NestPay lacks.
    fn wire_store_type(&self) -> Result<&'static str> {
        match self.store_type {
            StoreType::ThreeD => Ok("3d"),
            StoreType::ThreeDPay => Ok("3d_pay"),
            StoreType::ThreeDHost => Err(Error::Validation("NestPay does not offer 3d_host".into())),
        }
    }
}

#[derive(Debug)]
pub struct Nestpay {
    config: NestpayConfig,
    http: reqwest::Client,
}

// ---------------------------------------------------------------- XML API

/// A parsed `CC5Response`.
#[derive(Debug, Default)]
struct Cc5Response(Fields);

impl Cc5Response {
    fn get(&self, key: &str) -> Option<String> {
        self.0.get(key)
    }

    /// `Extra/ORDERSTATUS` holds tab-separated `KEY:VALUE` pairs.
    fn order_status(&self, key: &str) -> Option<String> {
        if let Some(v) = self.get(&format!("Extra/{key}")) {
            return Some(v);
        }
        let blob = self.0 .0.get("Extra/ORDERSTATUS")?;
        blob.split('\t')
            .find_map(|pair| pair.split_once(':').filter(|(k, _)| k.trim() == key).map(|(_, v)| v.trim().to_string()))
            .filter(|v| !v.is_empty())
    }
}

impl BankAnswer for Cc5Response {
    fn approved(&self) -> bool {
        self.0.is("ProcReturnCode", "00")
    }

    fn decline(&self) -> Decline {
        Decline { code: self.0.first(&["Extra/ERRORCODE", "ERRORCODE", "ProcReturnCode"]), message: self.get("ErrMsg") }
    }

    fn raw(&self) -> serde_json::Value {
        self.0.raw()
    }

    fn reference(&self) -> Option<String> {
        self.get("TransId")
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
            ("storetype", self.config.wire_store_type()?.into()),
            ("amount", req.amount.to_decimal_string()),
            ("oid", req.order_id.clone()),
            ("okUrl", req.callback_url.clone()),
            ("failUrl", req.callback_url.clone()),
            ("rnd", rnd.into()),
            ("lang", req.locale.as_str().into()),
            ("currency", req.currency.iso_numeric().into()),
            ("taksit", kit::installment_or_empty(req.installment)),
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

    /// A `CC5Request` with the API credentials around `body`.
    fn request_xml(&self, body: &str) -> String {
        let c = &self.config;
        format!(
            "<?xml version=\"1.0\" encoding=\"ISO-8859-9\"?>\n<CC5Request>{}{}{}{body}</CC5Request>",
            tag("Name", &c.api_user),
            tag("Password", &c.api_password),
            tag("ClientId", &c.client_id),
        )
    }

    /// NestPay is sent without a Content-Type, as the bank's own samples do.
    async fn call(&self, body: &str) -> Result<Cc5Response> {
        Ok(Cc5Response(kit::post_xml(&self.http, &self.config.api_url, None, self.request_xml(body)).await?))
    }

    /// Runs an operation on an existing order and reports it as an [`OperationResult`].
    async fn operation(&self, order_id: &str, body: &str) -> Result<OperationResult> {
        Ok(self.call(body).await?.into_operation(order_id))
    }
}

fn callback_order_id(cb: &Callback) -> Option<&str> {
    cb.get("oid").or_else(|| cb.get("ReturnOid"))
}

#[async_trait]
impl Gateway for Nestpay {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Nestpay
    }

    fn callback_claims(&self, cb: &Callback) -> CallbackClaims {
        CallbackClaims { order_id: callback_order_id(cb).map(Into::into), provider_payment_id: None }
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
        let mut body = vec![tag("Type", "PostAuth"), tag("OrderId", &req.order_id)];
        if let Some(amount) = req.amount {
            body.push(tag("Total", &amount.to_decimal_string()));
            body.push(tag("Currency", req.currency.iso_numeric()));
        }
        self.operation(&req.order_id, &body.concat()).await
    }

    async fn complete_3ds(&self, cb: &Callback) -> Result<Payment> {
        self.complete(cb, false).await
    }

    async fn complete_3ds_resumed(&self, cb: &Callback, resume: Option<&ResumeState>) -> Result<Payment> {
        self.complete(cb, resume.is_some_and(|r| r.0 == "preauth")).await
    }

    async fn refund(&self, req: &RefundRequest) -> Result<OperationResult> {
        let body = [
            tag("Type", "Credit"),
            tag("OrderId", &req.order_id),
            tag("Total", &req.amount.to_decimal_string()),
            tag("Currency", req.currency.iso_numeric()),
        ]
        .concat();
        self.operation(&req.order_id, &body).await
    }

    async fn cancel(&self, req: &CancelRequest) -> Result<OperationResult> {
        self.operation(&req.order_id, &[tag("Type", "Void"), tag("OrderId", &req.order_id)].concat()).await
    }

    async fn status(&self, req: &StatusRequest) -> Result<Payment> {
        let body = format!("{}<Extra><ORDERSTATUS>QUERY</ORDERSTATUS></Extra>", tag("OrderId", &req.order_id));
        let r = self.call(&body).await?;
        if !r.approved() {
            return Err(kit::lookup_error(r.decline()));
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

impl Nestpay {
    async fn complete(&self, cb: &Callback, preauth: bool) -> Result<Payment> {
        // Every callback, success or failure, carries a HASH over all its fields.
        self.verify_callback(cb)?;
        // `TranType` is echoed under the hash, so the shopper can't flip it.
        let preauth = preauth || cb.get("TranType") == Some("PreAuth");
        let ok_status = if preauth { PaymentStatus::Authorized } else { PaymentStatus::Approved };
        let echo = Echo {
            order_id: callback_order_id(cb).unwrap_or_default().to_string(),
            amount: cb.get("amount").and_then(|a| Amount::parse_rounded(&a.replace(',', ".")).ok()),
            currency: cb.get("currency").and_then(Currency::from_code),
            installment: cb.get("taksit").and_then(|t| t.parse().ok()).or(Some(1)),
        };
        let raw = kit::callback_raw(cb);
        let md_status = cb.get("mdStatus").unwrap_or_default();

        if !kit::md_status_ok(md_status, self.config.allow_half_3d) {
            let bank_message = cb.get("mdErrorMsg").filter(|m| !m.is_empty()).or_else(|| cb.get("ErrMsg"));
            let decline = kit::md_status_decline(md_status, bank_message);
            return Ok(echo.declined(decline, cb.get("TransId").filter(|s| !s.is_empty()).map(Into::into), raw));
        }

        match self.config.store_type {
            StoreType::ThreeDPay => {
                if cb.get("ProcReturnCode") != Some("00") {
                    let decline = Decline {
                        code: cb.get("ProcReturnCode").map(Into::into),
                        message: cb.get("ErrMsg").map(Into::into),
                    };
                    return Ok(echo.declined(
                        decline,
                        cb.get("TransId").filter(|s| !s.is_empty()).map(Into::into),
                        raw,
                    ));
                }
                let ids = Ids {
                    provider_payment_id: cb.get("TransId").map(Into::into),
                    auth_code: cb.get("AuthCode").map(Into::into),
                    host_reference: cb.get("HostRefNum").map(Into::into),
                };
                Ok(echo.approved(ok_status, ids, raw))
            }
            StoreType::ThreeD => {
                let r = self.call(&Self::capture_after_3d(cb, &echo.order_id, preauth)?).await?;
                let ids = Ids {
                    provider_payment_id: r.get("TransId"),
                    auth_code: r.get("AuthCode"),
                    host_reference: r.get("HostRefNum"),
                };
                Ok(echo.after_answer(ok_status, &r, ids))
            }
            StoreType::ThreeDHost => Err(Error::Validation("NestPay does not offer 3d_host".into())),
        }
    }

    /// The `Auth`/`PreAuth` call that takes the money after 3D Secure. Amount and
    /// currency come from the hashed callback, so they are exactly what the
    /// shopper authenticated.
    fn capture_after_3d(cb: &Callback, order_id: &str, preauth: bool) -> Result<String> {
        Ok([
            tag("Type", if preauth { "PreAuth" } else { "Auth" }),
            tag("IPAddress", cb.get("clientIp").unwrap_or("127.0.0.1")),
            tag("OrderId", order_id),
            tag("Total", cb.require("amount")?),
            tag("Currency", cb.require("currency")?),
            tag("Taksit", cb.get("taksit").unwrap_or_default()),
            tag("Number", cb.require("md")?),
            tag("PayerTxnId", cb.get("xid").unwrap_or_default()),
            tag("PayerSecurityLevel", cb.get("eci").unwrap_or_default()),
            tag("PayerAuthenticationCode", cb.get("cavv").unwrap_or_default()),
            tag("Mode", "P"),
        ]
        .concat())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::providers::xml::{decode_body, parse_xml};

    #[test]
    fn parses_cc5_response() {
        let xml = r#"<?xml version="1.0" encoding="ISO-8859-9"?><CC5Response><OrderId>X1</OrderId><Response>Approved</Response><AuthCode>P18552</AuthCode><ProcReturnCode>00</ProcReturnCode><TransId>23253WkfD10806</TransId><ErrMsg></ErrMsg><Extra><TRXDATE>20230910 22:36:30</TRXDATE><CARDISSUER>Z&#x130;RAAT BANKASI</CARDISSUER></Extra></CC5Response>"#;
        let r = Cc5Response(parse_xml(xml).unwrap().into());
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
        let r = Cc5Response(Fields(
            [("Extra/ORDERSTATUS".to_string(), "ORD_ID:X1\tTRANS_STAT:C\tORIG_TRANS_AMT:101\tAUTH_CODE:".to_string())]
                .into(),
        ));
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

    #[test]
    fn three_d_host_is_not_offered() {
        let np =
            Nestpay::new(NestpayConfig::new(Bank::AssecoTest, "c", "k", "u", "p").store_type(StoreType::ThreeDHost));
        let req = crate::testing::sample_request("https://shop.example/cb");
        assert!(matches!(np.form(&req), Err(Error::Validation(_))));
        assert!(matches!(np.preauth_form(&req), Err(Error::Validation(_))));
    }

    #[test]
    fn debug_never_prints_secrets() {
        let np = Nestpay::new(NestpayConfig::new(Bank::AssecoTest, "c", "storekey-1", "u", "apipass-2"));
        let d = format!("{np:?}");
        assert!(!d.contains("storekey-1") && !d.contains("apipass-2"));
    }
}
