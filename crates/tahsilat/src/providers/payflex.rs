//! VakıfBank PayFlex MPI V4 + VPOS 7/24 (also used by Ziraat Bankası and İşbank).
//!
//! The flow is three server calls around one browser round trip:
//! 1. [`Gateway::start_3ds`] posts the card to the MPI enrollment endpoint (plain
//!    form fields) and returns the ACS form (`PaReq`, `TermUrl`, `MD`).
//! 2. The shopper authenticates; the MPI posts the result to `callback_url`.
//! 3. [`Gateway::complete_3ds_resumed`] sends a VPOS `Sale` (`prmstr=` + XML) with
//!    the card, `Eci`, `Cavv` and `MpiTransactionId` (= our `VerifyEnrollmentRequestId`).
//!
//! # Trust model: there is no signature
//!
//! V4 has **no hash or MAC**. The callback is unsigned, so everything in it is
//! attacker-controlled. Protection comes from two places:
//! - The bank's VPOS validates `ECI` + `CAVV` + `MpiTransactionId` against the MPI
//!   session at provision time. A forged `Status=Y` cannot produce a valid pair,
//!   and `ResultCode == "0000"` from the provision call is the only proof of payment.
//! - This gateway binds the callback to what *we* started. `start_3ds` returns a
//!   [`ResumeState`] holding the one-time `VerifyEnrollmentRequestId`, order id,
//!   amount, currency and installment (plus the card, which VPOS needs again).
//!   `complete_3ds_resumed` refuses the callback with [`Error::InvalidSignature`]
//!   if the id, `PurchAmount` (integer kuruş), `PurchCurrency`, `InstallmentCount`
//!   or `SessionInfo` disagree, and the amount sent to VPOS always comes from the
//!   resume state, never from the browser. Each enrollment id is accepted once
//!   per gateway instance (in memory; keep one long-lived gateway).
//!
//! Because VPOS needs the card again, **plain [`Gateway::complete_3ds`] is
//! refused**. The resume state holds the PAN and CVV: keep it in server memory
//! only, never persist or log it, and drop it after completion. `Payment::raw`,
//! errors and logs never contain it.
//!
//! Not implemented (future work): Common Payment (CP, hosted page, SHA-1
//! `HashedData`) and non-3D / capture (`Auth` + `Capture`) flows.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Mutex;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::crypto::{ct_eq, random_alphanumeric};
use crate::error::{Error, Result};
use crate::gateway::{CallbackClaims, Gateway, ProviderKind};
use crate::money::{Amount, Currency};
use crate::types::*;

use super::xml::{decode_body, parse_xml, tag};

pub const TEST_ENROLLMENT_URL: &str = "https://3dsecuretest.vakifbank.com.tr:4443/MPIAPI/MPI_Enrollment.aspx";
pub const TEST_VPOS_URL: &str = "https://onlineodemetest.vakifbank.com.tr:4443/VposService/v3/Vposreq.aspx";
pub const TEST_SEARCH_URL: &str = "https://onlineodemetest.vakifbank.com.tr:4443/UIService/Search.aspx";

/// Banks that run the PayFlex MPI/VPOS platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bank {
    /// VakıfBank's test environment (the bank issues the test merchant).
    VakifbankTest,
    Vakifbank,
    /// UNVERIFIED: hosts guessed by analogy with VakıfBank's, not taken from a source.
    Ziraat,
    /// UNVERIFIED: hosts guessed by analogy with VakıfBank's, not taken from a source.
    Isbank,
}

/// `(MPI enrollment URL, VPOS URL, search URL)`.
#[derive(Clone, Copy, Debug)]
pub struct Urls {
    pub enrollment: &'static str,
    pub vpos: &'static str,
    pub search: &'static str,
}

impl Bank {
    pub fn urls(self) -> Urls {
        match self {
            Bank::VakifbankTest => {
                Urls { enrollment: TEST_ENROLLMENT_URL, vpos: TEST_VPOS_URL, search: TEST_SEARCH_URL }
            }
            Bank::Vakifbank => Urls {
                enrollment: "https://3dsecure.vakifbank.com.tr:4443/MPIAPI/MPI_Enrollment.aspx",
                vpos: "https://onlineodeme.vakifbank.com.tr:4443/VposService/v3/Vposreq.aspx",
                search: "https://onlineodeme.vakifbank.com.tr:4443/UIService/Search.aspx",
            },
            // UNVERIFIED: the Ziraat and İşbank hosts below are guesses; confirm with the bank.
            Bank::Ziraat => Urls {
                enrollment: "https://3dsecure.ziraatbank.com.tr:4443/MPIAPI/MPI_Enrollment.aspx",
                vpos: "https://onlineodeme.ziraatbank.com.tr:4443/VposService/v3/Vposreq.aspx",
                search: "https://onlineodeme.ziraatbank.com.tr:4443/UIService/Search.aspx",
            },
            Bank::Isbank => Urls {
                enrollment: "https://3dsecure.isbank.com.tr:4443/MPIAPI/MPI_Enrollment.aspx",
                vpos: "https://onlineodeme.isbank.com.tr:4443/VposService/v3/Vposreq.aspx",
                search: "https://onlineodeme.isbank.com.tr:4443/UIService/Search.aspx",
            },
        }
    }

    pub fn from_name(name: &str) -> Option<Bank> {
        Some(match name.to_ascii_lowercase().replace(['-', '_', ' '], "").as_str() {
            "vakifbanktest" | "test" => Bank::VakifbankTest,
            "vakifbank" | "vakif" => Bank::Vakifbank,
            "ziraat" | "ziraatbank" => Bank::Ziraat,
            "isbank" | "isbankasi" => Bank::Isbank,
            _ => return None,
        })
    }
}

/// Credentials from the bank. `password` is the VPOS/MPI *API* password.
#[derive(Clone)]
pub struct PayflexConfig {
    /// 15 characters, e.g. `000000000111111`.
    pub merchant_id: String,
    pub password: String,
    /// 8 characters, e.g. `VP999999`.
    pub terminal_no: String,
    /// `0` standard, `1` main dealer, `2` sub dealer.
    pub merchant_type: u8,
    /// Required when `merchant_type` is 2.
    pub sub_merchant_id: Option<String>,
    pub enrollment_url: String,
    pub vpos_url: String,
    pub search_url: String,
    /// Accept `Status=A` (attempt, half 3D: issuer not enrolled). Off by default
    /// because the merchant then carries the chargeback risk.
    pub allow_half_3d: bool,
    /// `ClientIp` for refund/cancel, which have no shopper. Your server's IP,
    /// and it must be whitelisted at the bank (error 1105 otherwise).
    pub server_ip: String,
}

impl std::fmt::Debug for PayflexConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PayflexConfig")
            .field("merchant_id", &self.merchant_id)
            .field("password", &"***")
            .field("terminal_no", &self.terminal_no)
            .field("merchant_type", &self.merchant_type)
            .field("sub_merchant_id", &self.sub_merchant_id)
            .field("enrollment_url", &self.enrollment_url)
            .field("vpos_url", &self.vpos_url)
            .field("search_url", &self.search_url)
            .field("allow_half_3d", &self.allow_half_3d)
            .field("server_ip", &self.server_ip)
            .finish()
    }
}

impl PayflexConfig {
    pub fn new(
        bank: Bank,
        merchant_id: impl Into<String>,
        password: impl Into<String>,
        terminal_no: impl Into<String>,
    ) -> Self {
        let urls = bank.urls();
        PayflexConfig {
            merchant_id: merchant_id.into(),
            password: password.into(),
            terminal_no: terminal_no.into(),
            merchant_type: 0,
            sub_merchant_id: None,
            enrollment_url: urls.enrollment.into(),
            vpos_url: urls.vpos.into(),
            search_url: urls.search.into(),
            allow_half_3d: false,
            server_ip: "127.0.0.1".into(),
        }
    }

    /// Sub dealer (`MerchantType` 2) with its `SubMerchantId`.
    pub fn sub_dealer(mut self, sub_merchant_id: impl Into<String>) -> Self {
        self.merchant_type = 2;
        self.sub_merchant_id = Some(sub_merchant_id.into());
        self
    }

    pub fn server_ip(mut self, ip: impl Into<String>) -> Self {
        self.server_ip = ip.into();
        self
    }
}

pub struct Payflex {
    config: PayflexConfig,
    http: reqwest::Client,
    /// Enrollment ids already sent to provision (replay guard).
    consumed: Mutex<HashSet<String>>,
}

impl std::fmt::Debug for Payflex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Payflex").field("config", &self.config).finish()
    }
}

/// What `start_3ds` hands back to `complete_3ds_resumed`. Holds the card.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct Resume {
    order_id: String,
    enroll_id: String,
    amount_minor: u64,
    /// ISO numeric, e.g. `949`.
    currency: String,
    installment: u8,
    pan: String,
    /// `YYYYMM`
    expiry: String,
    cvv: String,
    holder: String,
    client_ip: String,
}

const BAD_RESUME: &str = "PayFlex resume state is invalid";

/// Response (or callback) fields as a flat map. Never holds card data.
#[derive(Debug, Default)]
struct Fields(HashMap<String, String>);

impl Fields {
    fn get(&self, k: &str) -> Option<String> {
        self.0.get(k).filter(|v| !v.is_empty()).cloned()
    }

    fn raw(&self) -> serde_json::Value {
        scrub(self.0.iter().map(|(k, v)| (k.as_str(), v.as_str())))
    }

    fn approved(&self) -> bool {
        self.get("ResultCode").as_deref() == Some("0000")
    }

    fn decline(&self) -> Decline {
        Decline { code: self.get("ResultCode"), message: self.get("ResultDetail") }
    }
}

/// Drops anything card-like before a map is exposed in `Payment::raw`.
fn scrub<'a>(fields: impl Iterator<Item = (&'a str, &'a str)>) -> serde_json::Value {
    let safe: BTreeMap<&str, &str> = fields
        .filter(|(k, _)| {
            !matches!(k.to_ascii_lowercase().as_str(), "pan" | "cvv" | "cv2" | "expiry" | "expirydate" | "expsign")
        })
        .collect();
    serde_json::to_value(safe).unwrap_or_default()
}

fn brand_name(pan: &str) -> Option<&'static str> {
    let n = |len: usize| pan.get(..len).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    if pan.starts_with('4') {
        Some("100")
    } else if (51..=55).contains(&n(2)) || (2221..=2720).contains(&n(4)) {
        Some("200")
    } else if n(4) == 9792 {
        Some("300")
    } else if matches!(n(2), 34 | 37) {
        Some("400")
    } else {
        None
    }
}

impl Payflex {
    pub fn new(config: PayflexConfig) -> Self {
        Self::with_client(config, crate::default_http_client())
    }

    pub fn with_client(config: PayflexConfig, http: reqwest::Client) -> Self {
        Payflex { config, http, consumed: Mutex::new(HashSet::new()) }
    }

    async fn post_form(&self, url: &str, body: String) -> Result<Fields> {
        let response =
            self.http.post(url).header("Content-Type", "application/x-www-form-urlencoded").body(body).send().await?;
        let bytes = response.bytes().await?;
        Ok(Fields(parse_xml(&decode_body(&bytes))?))
    }

    /// `prmstr=<percent-encoded XML>`.
    async fn post_prmstr(&self, url: &str, xml: &str) -> Result<Fields> {
        let body = url::form_urlencoded::Serializer::new(String::new()).append_pair("prmstr", xml).finish();
        self.post_form(url, body).await
    }

    /// `VposRequest` envelope. UNVERIFIED: no XML declaration, like mews/pos;
    /// the bank's PDF examples include one.
    fn vpos_xml(&self, fields: &[String]) -> String {
        format!(
            "<VposRequest>{}{}{}</VposRequest>",
            tag("MerchantId", &self.config.merchant_id),
            tag("Password", &self.config.password),
            fields.concat()
        )
    }

    fn enrollment_body(&self, req: &PaymentRequest, enroll_id: &str) -> String {
        // UNVERIFIED: amounts of 1000 and above are sent as `1000.00` like mews/pos;
        // the bank doc oddly says "no dot above 3 digits".
        let mut s = url::form_urlencoded::Serializer::new(String::new());
        s.append_pair("MerchantId", &self.config.merchant_id)
            .append_pair("MerchantPassword", &self.config.password)
            .append_pair("MerchantType", &self.config.merchant_type.to_string())
            .append_pair("PurchaseAmount", &req.amount.to_decimal_string())
            .append_pair("VerifyEnrollmentRequestId", enroll_id)
            .append_pair("Currency", req.currency.iso_numeric())
            .append_pair("SuccessUrl", &req.callback_url)
            .append_pair("FailureUrl", &req.callback_url)
            .append_pair("Pan", &req.card.number)
            .append_pair("ExpiryDate", &format!("{}{}", req.card.year_2(), req.card.month_2()));
        if let Some(brand) = brand_name(&req.card.number) {
            s.append_pair("BrandName", brand);
        }
        s.append_pair("IsRecurring", "false");
        // 0 and 1 are rejected by the MPI, so they are omitted.
        if req.installment >= 2 {
            s.append_pair("InstallmentCount", &req.installment.to_string());
        }
        if self.config.merchant_type == 2 {
            if let Some(sub) = &self.config.sub_merchant_id {
                s.append_pair("SubMerchantId", sub);
            }
        }
        // UNVERIFIED echo: the doc says SessionInfo (<= 500 chars) comes back in the
        // callback; it lets `callback_claims` name the order. It is untrusted either way.
        s.append_pair("SessionInfo", &req.order_id);
        s.finish()
    }

    fn consume(&self, enroll_id: &str) -> bool {
        let mut set = self.consumed.lock().unwrap_or_else(|e| e.into_inner());
        if set.len() >= 100_000 {
            set.clear(); // the bank also rejects reused ids; this only bounds memory
        }
        set.insert(enroll_id.to_string())
    }

    fn client_ip(&self, ip: Option<&str>) -> String {
        ip.filter(|s| !s.is_empty()).unwrap_or(&self.config.server_ip).to_string()
    }
}

fn installment_of(cb: &Callback) -> u8 {
    cb.get("InstallmentCount").and_then(|s| s.trim().parse::<u8>().ok()).filter(|n| *n >= 2).unwrap_or(1)
}

#[async_trait]
impl Gateway for Payflex {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Payflex
    }

    fn callback_claims(&self, cb: &Callback) -> CallbackClaims {
        // The callback carries no order id of its own; `SessionInfo` is ours, echoed.
        CallbackClaims {
            order_id: cb.get("SessionInfo").filter(|s| !s.is_empty()).map(Into::into),
            provider_payment_id: None,
        }
    }

    async fn start_3ds(&self, req: &PaymentRequest) -> Result<ThreeDsSession> {
        req.validate()?;
        let enroll_id = random_alphanumeric(24).to_ascii_uppercase();
        let r = self.post_form(&self.config.enrollment_url, self.enrollment_body(req, &enroll_id)).await?;

        if let Some(echoed) = r.get("VerifyEnrollmentRequestId") {
            if !ct_eq(&echoed, &enroll_id) {
                return Err(Error::Protocol("enrollment response is for a different request".into()));
            }
        }
        match r.get("Message/VERes/Status").as_deref() {
            Some("Y") => {}
            Some("N") => return Err(Error::provider("N", "card is not enrolled in 3D Secure")),
            other => {
                let code = r.get("MessageErrorCode").or_else(|| other.map(Into::into)).unwrap_or_else(|| "?".into());
                let message = r.get("ErrorMessage").unwrap_or_else(|| "3D Secure enrollment failed".into());
                return Err(Error::provider(code, message));
            }
        }
        let need = |k: &str| {
            r.get(&format!("Message/VERes/{k}"))
                .ok_or_else(|| Error::Protocol(format!("enrollment response has no {k}")))
        };
        let (pareq, acs, term, md) = (need("PaReq")?, need("ACSUrl")?, need("TermUrl")?, need("MD")?);
        match url::Url::parse(&acs) {
            Ok(u) if matches!(u.scheme(), "http" | "https") => {}
            _ => return Err(Error::Protocol("enrollment response has an invalid ACSUrl".into())),
        }

        let resume = Resume {
            order_id: req.order_id.clone(),
            enroll_id,
            amount_minor: req.amount.minor(),
            currency: req.currency.iso_numeric().into(),
            installment: if req.installment >= 2 { req.installment } else { 1 },
            pan: req.card.number.clone(),
            expiry: format!("{:04}{}", req.card.expiry_year, req.card.month_2()),
            cvv: req.card.cvv.clone(),
            holder: req.card.holder_name.clone(),
            client_ip: req.customer.ip.clone(),
        };
        let json = serde_json::to_string(&resume).map_err(|_| Error::Protocol(BAD_RESUME.into()))?;
        Ok(ThreeDsSession {
            order_id: req.order_id.clone(),
            provider_payment_id: None,
            next_action: NextAction::Form {
                form: HtmlForm {
                    action: acs,
                    fields: vec![("PaReq".into(), pareq), ("TermUrl".into(), term), ("MD".into(), md)],
                },
            },
            resume: Some(ResumeState(json)),
        })
    }

    async fn complete_3ds(&self, _callback: &Callback) -> Result<Payment> {
        Err(Error::Validation("PayFlex needs the resume state from start_3ds".into()))
    }

    async fn complete_3ds_resumed(&self, cb: &Callback, resume: Option<&ResumeState>) -> Result<Payment> {
        let resume = resume.ok_or_else(|| Error::Validation("PayFlex needs the resume state from start_3ds".into()))?;
        let st: Resume = serde_json::from_str(&resume.0).map_err(|_| Error::Validation(BAD_RESUME.into()))?;

        // Bind the unsigned callback to the session we started.
        let enroll = cb.get("VerifyEnrollmentRequestId").unwrap_or_default();
        if !ct_eq(enroll, &st.enroll_id) {
            return Err(Error::InvalidSignature("PayFlex VerifyEnrollmentRequestId does not match the session"));
        }
        if cb.get("MerchantId").is_some_and(|m| !m.is_empty() && m != self.config.merchant_id) {
            return Err(Error::InvalidSignature("PayFlex callback MerchantId does not match"));
        }
        if cb.get("SessionInfo").is_some_and(|s| !s.is_empty() && s != st.order_id) {
            return Err(Error::InvalidSignature("PayFlex callback order id does not match the session"));
        }
        let status = cb.get("Status").unwrap_or_default();
        let proceed = status == "Y" || (status == "A" && self.config.allow_half_3d);
        if let Some(a) = cb.get("PurchAmount").filter(|a| !a.is_empty() || proceed) {
            if a.trim().parse::<u64>().ok() != Some(st.amount_minor) {
                return Err(Error::InvalidSignature("PayFlex callback amount does not match the session"));
            }
        } else if proceed {
            return Err(Error::InvalidSignature("PayFlex callback has no PurchAmount"));
        }
        if let Some(c) = cb.get("PurchCurrency").filter(|c| !c.is_empty() || proceed) {
            if c != st.currency {
                return Err(Error::InvalidSignature("PayFlex callback currency does not match the session"));
            }
        } else if proceed {
            return Err(Error::InvalidSignature("PayFlex callback has no PurchCurrency"));
        }
        if installment_of(cb) != st.installment {
            return Err(Error::InvalidSignature("PayFlex callback installment does not match the session"));
        }

        let amount = Some(Amount::from_minor(st.amount_minor));
        let currency = Currency::from_code(&st.currency);
        let installment = Some(st.installment);
        let callback_raw = || scrub(cb.fields.iter().map(|(k, v)| (k.as_str(), v.as_str())));

        if !proceed {
            let message = cb.get("ErrorMessage").map(Into::into).or_else(|| Some(status_message(status).into()));
            return Ok(Payment {
                order_id: st.order_id.clone(),
                status: PaymentStatus::Declined,
                amount,
                currency,
                installment,
                provider_payment_id: None,
                auth_code: None,
                host_reference: None,
                decline: Some(Decline {
                    code: cb
                        .get("ErrorCode")
                        .filter(|c| !c.is_empty())
                        .map(Into::into)
                        .or_else(|| Some(format!("Status={status}"))),
                    message,
                }),
                raw: callback_raw(),
            });
        }

        let (eci, cavv) = (cb.get("Eci").unwrap_or_default(), cb.get("Cavv").unwrap_or_default());
        if status == "Y" && (eci.is_empty() || cavv.is_empty()) {
            return Err(Error::Protocol("PayFlex callback has Status Y but no Eci/Cavv".into()));
        }
        if !self.consume(&st.enroll_id) {
            return Err(Error::InvalidSignature("PayFlex callback was already processed"));
        }

        let mut fields = vec![
            tag("TerminalNo", &self.config.terminal_no),
            tag("TransactionType", "Sale"),
            tag("TransactionId", &st.order_id),
            tag("CurrencyAmount", &Amount::from_minor(st.amount_minor).to_decimal_string()),
            tag("CurrencyCode", &st.currency),
        ];
        if !eci.is_empty() {
            fields.push(tag("ECI", eci));
        }
        if !cavv.is_empty() {
            fields.push(tag("CAVV", cavv));
        }
        fields.extend([
            tag("MpiTransactionId", &st.enroll_id),
            tag("OrderId", &st.order_id),
            tag("ClientIp", &st.client_ip),
            tag("TransactionDeviceSource", "0"),
            tag("CardHoldersName", &st.holder),
            tag("Cvv", &st.cvv),
            tag("Pan", &st.pan),
            tag("Expiry", &st.expiry),
        ]);
        if st.installment >= 2 {
            fields.push(tag("NumberOfInstallments", &st.installment.to_string()));
        }
        let mut xml = self.vpos_xml(&fields);
        fields.zeroize();
        let result = self.post_prmstr(&self.config.vpos_url, &xml).await;
        xml.zeroize();
        let r = result?;

        let approved = r.approved();
        Ok(Payment {
            order_id: st.order_id.clone(),
            status: if approved { PaymentStatus::Approved } else { PaymentStatus::Declined },
            amount,
            currency,
            installment,
            provider_payment_id: r.get("TransactionId"),
            auth_code: r.get("AuthCode"),
            host_reference: r.get("Rrn"),
            decline: (!approved).then(|| r.decline()),
            raw: r.raw(),
        })
    }

    async fn refund(&self, req: &RefundRequest) -> Result<OperationResult> {
        let fields = [
            tag("TransactionType", "Refund"),
            tag("ReferenceTransactionId", req.provider_payment_id.as_deref().unwrap_or(&req.order_id)),
            tag("ClientIp", &self.client_ip(req.ip.as_deref())),
            tag("CurrencyAmount", &req.amount.to_decimal_string()),
        ];
        self.operation(&req.order_id, &fields).await
    }

    async fn cancel(&self, req: &CancelRequest) -> Result<OperationResult> {
        let fields = [
            tag("TransactionType", "Cancel"),
            tag("ReferenceTransactionId", req.provider_payment_id.as_deref().unwrap_or(&req.order_id)),
            tag("ClientIp", &self.client_ip(req.ip.as_deref())),
        ];
        self.operation(&req.order_id, &fields).await
    }

    async fn status(&self, req: &StatusRequest) -> Result<Payment> {
        // UNVERIFIED: the declaration is kept here as in mews/pos.
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><SearchRequest><MerchantCriteria>{}{}</MerchantCriteria><TransactionCriteria>{}{}<AuthCode></AuthCode></TransactionCriteria></SearchRequest>",
            tag("HostMerchantId", &self.config.merchant_id),
            tag("MerchantPassword", &self.config.password),
            tag("TransactionId", req.provider_payment_id.as_deref().unwrap_or_default()),
            tag("OrderId", &req.order_id),
        );
        let r = self.post_prmstr(&self.config.search_url, &xml).await?;
        if r.get("ResponseInfo/ResponseCode").as_deref() != Some("0000") {
            return Err(Error::provider(
                r.get("ResponseInfo/ResponseCode").unwrap_or_default(),
                r.get("ResponseInfo/ResponseMessage").unwrap_or_else(|| "search failed".into()),
            ));
        }
        // With several rows for one order the flat map keeps the last one.
        let row = |k: &str| r.get(&format!("TransactionSearchResultInfo/TransactionSearchResultInfo/{k}"));
        let Some(result_code) = row("ResultCode") else {
            return Err(Error::provider("not_found", format!("no transaction for order {}", req.order_id)));
        };
        let flag = |k: &str| row(k).is_some_and(|v| v.eq_ignore_ascii_case("true"));
        let status = if flag("IsCanceled") || flag("IsReversed") {
            PaymentStatus::Cancelled
        } else if flag("IsRefunded") {
            PaymentStatus::Refunded
        } else if result_code == "0000" {
            PaymentStatus::Approved
        } else {
            PaymentStatus::Declined
        };
        let ok = result_code == "0000";
        Ok(Payment {
            order_id: req.order_id.clone(),
            status,
            amount: row("CurrencyAmount").and_then(|a| Amount::parse_rounded(&a.replace(',', ".")).ok()),
            currency: row("AmountCode").and_then(|c| Currency::from_code(&c)),
            installment: None,
            provider_payment_id: row("TransactionId"),
            auth_code: row("AuthCode"),
            host_reference: row("Rrn"),
            decline: (!ok).then(|| Decline { code: Some(result_code), message: row("ResponseMessage") }),
            raw: r.raw(),
        })
    }
}

impl Payflex {
    async fn operation(&self, order_id: &str, fields: &[String]) -> Result<OperationResult> {
        let xml = self.vpos_xml(fields);
        let r = self.post_prmstr(&self.config.vpos_url, &xml).await?;
        let ok = r.approved();
        Ok(OperationResult {
            success: ok,
            order_id: order_id.to_string(),
            reference: r.get("TransactionId"),
            decline: (!ok).then(|| r.decline()),
            raw: r.raw(),
        })
    }
}

/// Meaning of a callback `Status`, from the VakıfBank integration guide.
pub fn status_message(status: &str) -> &'static str {
    match status {
        "N" => "3D Secure authentication failed",
        "A" => "Issuer not enrolled (attempt); half 3D Secure is not allowed",
        "U" => "3D Secure could not be processed",
        "E" => "3D Secure error",
        _ => "3D Secure was not completed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brand_detection() {
        assert_eq!(brand_name("4111111111111111"), Some("100"));
        assert_eq!(brand_name("5528790000000008"), Some("200"));
        assert_eq!(brand_name("9792000000000001"), Some("300"));
        assert_eq!(brand_name("371449635398431"), Some("400"));
        assert_eq!(brand_name("6011000000000004"), None);
    }

    #[test]
    fn config_debug_hides_password() {
        let c = PayflexConfig::new(Bank::VakifbankTest, "000000000111111", "3XTgER89as", "VP999999");
        let d = format!("{c:?}");
        assert!(!d.contains("3XTgER89as"));
        assert!(d.contains("000000000111111"));
    }

    #[test]
    fn resume_debug_is_redacted() {
        assert_eq!(format!("{:?}", ResumeState("secret".into())), "ResumeState(<redacted>)");
    }
}
