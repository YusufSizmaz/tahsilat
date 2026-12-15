//! Yapı Kredi PosNet (XML). Not `PosNetV1`, which is Albaraka's JSON API.
//!
//! 3D Secure flow (all XML calls go to one URL, the child element names the operation):
//! 1. [`Gateway::start_3ds`]: server calls `oosRequestData` (card, amount, XID) and gets
//!    `data1`, `data2`, `sign`. Those go to the shopper as a form for the bank's 3D page
//!    (`mid`, `posnetID`, `posnetData`, `posnetData2`, `digest`, `merchantReturnURL`, `url`, `lang`).
//! 2. The bank POSTs `BankPacket`, `MerchantPacket`, `Sign` to the callback URL (success or failure).
//! 3. [`Gateway::complete_3ds`]: `oosResolveMerchantData` (with a request MAC), the response MAC and
//!    `mdStatus` are checked, then `oosTranData` captures the money.
//!
//! The MAC is `base64(sha256(xid;amount;currency;mid;firstHash))` with
//! `firstHash = base64(sha256(encKey;terminalId))`. The response MAC of the resolve step adds
//! `mdStatus;` in front. The terminal id (not the posnet id) goes into `firstHash`.
//!
//! URLs: test `https://setmpos.ykb.com/PosnetWebService/XML` (IP allow-listed by the bank),
//! production `https://posnet.yapikredi.com.tr/PosnetWebService/XML`.
//!
//! Order ids: the XID is the order id left-padded with `0` to 20 characters, so an id can be at most
//! 20 characters of `[A-Za-z0-9_]` and must not start with `0` (the padding could not be told apart
//! from the id when reading it back). Status, cancel and refund address a 3D order as `TDSC` plus the
//! 20-character XID (24 characters), unless the caller passes the bank's host log key as
//! `provider_payment_id`.
//!
//! Completion needs the order's amount and currency to compute the request MAC, and the callback does
//! not carry them reliably. Hand `ThreeDsSession::resume` to [`Gateway::complete_3ds_resumed`]; plain
//! `complete_3ds` falls back to `Xid`, `Amount` and `Currency` callback fields, which the bank may
//! not post (UNVERIFIED).

use std::collections::{BTreeMap, HashMap};

use async_trait::async_trait;

use crate::crypto::{ct_eq, sha256_b64};
use crate::error::{Error, Result};
use crate::gateway::{CallbackClaims, Gateway, ProviderKind};
use crate::money::{Amount, Currency};
use crate::types::*;

use super::xml::{decode_body, encode_latin5, parse_xml, tag};

pub const TEST_API_URL: &str = "https://setmpos.ykb.com/PosnetWebService/XML";
pub const TEST_GATE_URL: &str = "https://setmpos.ykb.com/3DSWebService/YKBPaymentService";
pub const PRODUCTION_API_URL: &str = "https://posnet.yapikredi.com.tr/PosnetWebService/XML";
pub const PRODUCTION_GATE_URL: &str = "https://posnet.yapikredi.com.tr/3DSWebService/YKBPaymentService";

/// Credentials from the bank.
#[derive(Clone)]
pub struct PosnetConfig {
    /// `mid`.
    pub merchant_id: String,
    /// `tid`. Used in every request and in `firstHash`.
    pub terminal_id: String,
    /// `posnetid`. Used in `oosRequestData` and the 3D form, never in a hash.
    pub posnet_id: String,
    /// The encryption key, literally, commas included: `10,10,10,10,10,10,10,10`.
    pub enc_key: String,
    pub api_url: String,
    pub gate_url: String,
    /// Accept "half 3D" results (`mdStatus` 2, 3, 4: card not enrolled). Off by
    /// default because the merchant then carries the chargeback risk.
    pub allow_half_3d: bool,
}

impl std::fmt::Debug for PosnetConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PosnetConfig")
            .field("merchant_id", &self.merchant_id)
            .field("terminal_id", &self.terminal_id)
            .field("posnet_id", &self.posnet_id)
            .field("enc_key", &"***")
            .field("api_url", &self.api_url)
            .field("gate_url", &self.gate_url)
            .field("allow_half_3d", &self.allow_half_3d)
            .finish()
    }
}

impl PosnetConfig {
    /// Production URLs.
    pub fn new(
        merchant_id: impl Into<String>,
        terminal_id: impl Into<String>,
        posnet_id: impl Into<String>,
        enc_key: impl Into<String>,
    ) -> Self {
        PosnetConfig {
            merchant_id: merchant_id.into(),
            terminal_id: terminal_id.into(),
            posnet_id: posnet_id.into(),
            enc_key: enc_key.into(),
            api_url: PRODUCTION_API_URL.into(),
            gate_url: PRODUCTION_GATE_URL.into(),
            allow_half_3d: false,
        }
    }

    /// The same credentials against the bank's test URLs.
    pub fn test_urls(mut self) -> Self {
        self.api_url = TEST_API_URL.into();
        self.gate_url = TEST_GATE_URL.into();
        self
    }
}

pub struct Posnet {
    config: PosnetConfig,
    http: reqwest::Client,
}

impl std::fmt::Debug for Posnet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Posnet").field("config", &self.config).finish()
    }
}

// ---------------------------------------------------------------- MAC

fn h(data: &str) -> String {
    sha256_b64(data.as_bytes())
}

/// `base64(sha256(encKey;terminalId))`.
pub fn first_hash(enc_key: &str, terminal_id: &str) -> String {
    h(&format!("{enc_key};{terminal_id}"))
}

/// The `mac` of `oosResolveMerchantData` and `oosTranData` requests:
/// `base64(sha256(xid;amount;currency;mid;firstHash))`. `amount` is integer kuruş, `currency` is `TL`.
pub fn request_mac(first_hash: &str, xid: &str, amount: &str, currency: &str, merchant_id: &str) -> String {
    h(&format!("{xid};{amount};{currency};{merchant_id};{first_hash}"))
}

/// The expected `mac` of an `oosResolveMerchantDataResponse`:
/// `base64(sha256(mdStatus;xid;amount;currency;mid;firstHash))`.
pub fn response_mac(
    first_hash: &str,
    md_status: &str,
    xid: &str,
    amount: &str,
    currency: &str,
    merchant_id: &str,
) -> String {
    h(&format!("{md_status};{xid};{amount};{currency};{merchant_id};{first_hash}"))
}

// ---------------------------------------------------------------- ids and formats

/// The 20-character XID for an order id, left-padded with `0`.
pub fn xid(order_id: &str) -> Result<String> {
    validate_order_id(order_id)?;
    if order_id.len() > 20 {
        return Err(Error::Validation(format!("PosNet order ids are at most 20 characters, got {}", order_id.len())));
    }
    if !order_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        return Err(Error::Validation("PosNet order ids may only contain [A-Za-z0-9_] (no `-`)".into()));
    }
    if order_id.starts_with('0') {
        return Err(Error::Validation(
            "PosNet pads order ids with leading zeros, so the order id must not start with `0`".into(),
        ));
    }
    Ok(format!("{order_id:0>20}"))
}

/// The 24-character id for status, cancel and refund of a 3D order: `TDSC` + XID.
pub fn status_order_id(order_id: &str) -> Result<String> {
    Ok(format!("TDSC{}", xid(order_id)?))
}

/// Back from a (padded) XID to the order id.
fn order_id_from_xid(xid: &str) -> Option<String> {
    let id = xid.trim_start_matches('0');
    (!id.is_empty()).then(|| id.to_string())
}

/// PosNet's 2-letter currency codes.
pub fn currency_code(c: Currency) -> &'static str {
    match c {
        Currency::Try => "TL",
        Currency::Usd => "US",
        Currency::Eur => "EU",
        Currency::Gbp => "GB",
    }
}

fn currency_from_code(code: &str) -> Option<Currency> {
    match code.to_ascii_uppercase().as_str() {
        "US" => Some(Currency::Usd),
        "EU" => Some(Currency::Eur),
        "GB" => Some(Currency::Gbp),
        other => Currency::from_code(other),
    }
}

fn installment_field(n: u8) -> String {
    if n <= 1 {
        "00".into()
    } else {
        format!("{n:02}")
    }
}

/// `1.234,56` (dot thousands, comma decimals) to minor units.
fn parse_status_amount(s: &str) -> Option<Amount> {
    Amount::parse_rounded(&s.replace('.', "").replace(',', ".")).ok()
}

// ---------------------------------------------------------------- XML API

#[derive(Debug, Default)]
struct PosnetResponse(HashMap<String, String>);

impl PosnetResponse {
    fn get(&self, k: &str) -> Option<String> {
        self.0.get(k).filter(|v| !v.is_empty()).cloned()
    }

    fn first(&self, keys: &[&str]) -> Option<String> {
        keys.iter().find_map(|k| self.get(k))
    }

    /// `approved == 1` and no `respCode`.
    fn ok(&self) -> bool {
        self.get("approved").as_deref() == Some("1") && self.get("respCode").is_none()
    }

    fn decline(&self) -> Decline {
        Decline { code: self.get("respCode"), message: self.get("respText") }
    }

    fn raw_map(&self) -> BTreeMap<&String, &String> {
        self.0.iter().collect()
    }
}

/// State from `start_3ds` for the completion MAC.
struct OrderContext {
    xid: String,
    amount: String,
    currency: String,
}

impl OrderContext {
    fn from_resume(resume: &ResumeState) -> Result<Self> {
        let mut parts = resume.0.split(';');
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(x), Some(a), Some(c), None) => {
                Ok(OrderContext { xid: x.into(), amount: a.into(), currency: c.into() })
            }
            _ => Err(Error::Protocol("PosNet resume state is malformed".into())),
        }
    }

    // UNVERIFIED: the bank's return POST is believed to carry Xid and Amount; mews does not read them.
    fn from_callback(cb: &Callback) -> Result<Self> {
        let pick = |names: &[&str]| names.iter().find_map(|n| cb.get(n)).filter(|v| !v.is_empty());
        match (pick(&["Xid", "XID", "xid"]), pick(&["Amount", "amount"]), pick(&["Currency", "currency"])) {
            (Some(x), Some(a), Some(c)) if a.bytes().all(|b| b.is_ascii_digit()) => {
                Ok(OrderContext { xid: x.into(), amount: a.into(), currency: c.into() })
            }
            _ => Err(Error::Protocol(
                "PosNet callback does not carry Xid/Amount/Currency; pass ThreeDsSession::resume to \
                 complete_3ds_resumed"
                    .into(),
            )),
        }
    }
}

impl Posnet {
    pub fn new(config: PosnetConfig) -> Self {
        Self::with_client(config, crate::default_http_client())
    }

    pub fn with_client(config: PosnetConfig, http: reqwest::Client) -> Self {
        Posnet { config, http }
    }

    fn first_hash(&self) -> String {
        first_hash(&self.config.enc_key, &self.config.terminal_id)
    }

    fn mac(&self, xid: &str, amount: &str, currency: &str) -> String {
        request_mac(&self.first_hash(), xid, amount, currency, &self.config.merchant_id)
    }

    /// Verifies the `mac` of an `oosResolveMerchantDataResponse` (`fields` are its children).
    pub fn verify_resolve_response(&self, fields: &HashMap<String, String>) -> Result<()> {
        let get = |k: &str| fields.get(k).map(String::as_str).unwrap_or_default();
        let expected = response_mac(
            &self.first_hash(),
            get("mdStatus"),
            get("xid"),
            get("amount"),
            get("currency"),
            &self.config.merchant_id,
        );
        let received = get("mac");
        if !received.is_empty() && ct_eq(&expected, received) {
            Ok(())
        } else {
            Err(Error::InvalidSignature("PosNet oosResolveMerchantDataResponse mac"))
        }
    }

    /// The form the shopper's browser posts to the bank's 3D page.
    fn form(&self, req: &PaymentRequest, data1: &str, data2: &str, sign: &str) -> HtmlForm {
        let fields = [
            ("mid", self.config.merchant_id.as_str()),
            ("posnetID", self.config.posnet_id.as_str()),
            ("posnetData", data1),
            ("posnetData2", data2),
            ("digest", sign),
            ("merchantReturnURL", req.callback_url.as_str()),
            ("url", ""),
            ("lang", req.locale.as_str()),
        ];
        HtmlForm {
            action: self.config.gate_url.clone(),
            fields: fields.into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        }
    }

    fn request_xml(&self, body: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"ISO-8859-9\"?>\n<posnetRequest>{}{}{body}</posnetRequest>\n",
            tag("mid", &self.config.merchant_id),
            tag("tid", &self.config.terminal_id),
        )
    }

    async fn call(&self, body: &str) -> Result<PosnetResponse> {
        // UNVERIFIED: whether the bank wants the XML percent-encoded. mews sends it raw, but a raw `&` or
        // `+` (say in a cardholder name) would corrupt it, so this uses standard form encoding.
        let xml = encode_latin5(&self.request_xml(body));
        let payload = format!("xmldata={}", url::form_urlencoded::byte_serialize(&xml).collect::<String>());
        let response = self
            .http
            .post(&self.config.api_url)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body(payload)
            .send()
            .await?;
        let status = response.status();
        let bytes = response.bytes().await?;
        let parsed = parse_xml(&decode_body(&bytes));
        match parsed {
            Ok(map) if map.contains_key("approved") => Ok(PosnetResponse(map)),
            Ok(_) => Err(Error::Protocol(format!("PosNet answered HTTP {status} without an `approved` field"))),
            Err(e) if status.is_success() => Err(e),
            Err(_) => Err(Error::Protocol(format!("PosNet answered HTTP {status}"))),
        }
    }

    fn md_status_ok(&self, md: &str) -> bool {
        md == "1" || (self.config.allow_half_3d && matches!(md, "2" | "3" | "4"))
    }

    fn op_result(order_id: &str, r: PosnetResponse) -> OperationResult {
        let ok = r.ok();
        OperationResult {
            success: ok,
            order_id: order_id.to_string(),
            reference: r.first(&["hostlogkey", "transaction/hostlogkey", "hostLogKey"]),
            decline: (!ok).then(|| r.decline()),
            raw: serde_json::to_value(r.raw_map()).unwrap_or_default(),
        }
    }

    /// `<orderID>` of the 3D order, or `<hostLogKey>` when the caller has the bank's reference.
    fn order_ref(order_id: &str, host_log_key: Option<&str>) -> Result<String> {
        match host_log_key.filter(|k| !k.is_empty()) {
            Some(k) => Ok(tag("hostLogKey", k)),
            None => Ok(tag("orderID", &status_order_id(order_id)?)),
        }
    }
}

#[async_trait]
impl Gateway for Posnet {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Posnet
    }

    /// The bank's return POST is documented only as `BankPacket`, `MerchantPacket` and `Sign`, all
    /// opaque, so the order id is not knowable from them. If the bank also posts the `Xid` (UNVERIFIED),
    /// it is the padded order id and is unpadded here; otherwise the claim is empty and the caller must
    /// bind the callback to its order some other way (e.g. a per-order callback URL).
    fn callback_claims(&self, cb: &Callback) -> CallbackClaims {
        let xid = ["Xid", "XID", "xid"].iter().find_map(|k| cb.get(k));
        CallbackClaims { order_id: xid.and_then(order_id_from_xid), provider_payment_id: None }
    }

    async fn start_3ds(&self, req: &PaymentRequest) -> Result<ThreeDsSession> {
        req.validate()?;
        let xid = xid(&req.order_id)?;
        let amount = req.amount.minor().to_string();
        let currency = currency_code(req.currency);
        let body = format!(
            "<oosRequestData>{}</oosRequestData>",
            [
                tag("posnetid", &self.config.posnet_id),
                tag("ccno", &req.card.number),
                tag("expDate", &format!("{}{}", req.card.year_2(), req.card.month_2())),
                tag("cvc", &req.card.cvv),
                tag("amount", &amount),
                tag("currencyCode", currency),
                tag("installment", &installment_field(req.installment)),
                tag("XID", &xid),
                tag("cardHolderName", &req.card.holder_name),
                tag("tranType", "Sale"),
            ]
            .concat()
        );
        let r = self.call(&body).await?;
        let packets = [
            r.get("oosRequestDataResponse/data1"),
            r.get("oosRequestDataResponse/data2"),
            r.get("oosRequestDataResponse/sign"),
        ];
        let ([Some(data1), Some(data2), Some(sign)], true) = (packets, r.ok()) else {
            let d = r.decline();
            return Err(Error::provider(
                d.code.unwrap_or_else(|| "oosRequestData".into()),
                d.message.unwrap_or_else(|| "oosRequestData was not approved".into()),
            ));
        };
        Ok(ThreeDsSession {
            order_id: req.order_id.clone(),
            provider_payment_id: None,
            next_action: NextAction::Form { form: self.form(req, &data1, &data2, &sign) },
            // The completion MAC needs xid, amount and currency, which the callback may not carry.
            resume: Some(ResumeState(format!("{xid};{amount};{currency}"))),
        })
    }

    async fn complete_3ds(&self, cb: &Callback) -> Result<Payment> {
        self.complete(cb, OrderContext::from_callback(cb)?).await
    }

    async fn complete_3ds_resumed(&self, cb: &Callback, resume: Option<&ResumeState>) -> Result<Payment> {
        match resume {
            Some(r) => self.complete(cb, OrderContext::from_resume(r)?).await,
            None => self.complete_3ds(cb).await,
        }
    }

    async fn refund(&self, req: &RefundRequest) -> Result<OperationResult> {
        let order = Self::order_ref(&req.order_id, req.provider_payment_id.as_deref())?;
        let body = format!(
            "<tranDateRequired>1</tranDateRequired><return>{}{}{order}</return>",
            tag("amount", &req.amount.minor().to_string()),
            tag("currencyCode", currency_code(req.currency)),
        );
        let r = self.call(&body).await?;
        Ok(Self::op_result(&req.order_id, r))
    }

    async fn cancel(&self, req: &CancelRequest) -> Result<OperationResult> {
        let order = Self::order_ref(&req.order_id, req.provider_payment_id.as_deref())?;
        // `transaction` names the type of the original transaction; 3D orders started here are sales.
        let body =
            format!("<tranDateRequired>1</tranDateRequired><reverse>{}{order}</reverse>", tag("transaction", "sale"));
        let r = self.call(&body).await?;
        Ok(Self::op_result(&req.order_id, r))
    }

    async fn status(&self, req: &StatusRequest) -> Result<Payment> {
        let body = format!("<agreement>{}</agreement>", tag("orderID", &status_order_id(&req.order_id)?));
        let r = self.call(&body).await?;
        // Several transactions of one order flatten to the last one.
        let t = |k: &str| r.get(&format!("transactions/transaction/{k}"));
        let state = t("state");
        if r.get("approved").as_deref() != Some("1") || state.is_none() {
            let d = r.decline();
            return Err(Error::provider(
                d.code.unwrap_or_default(),
                d.message.unwrap_or_else(|| "order not found".into()),
            ));
        }
        let status = match state.as_deref().map(str::to_ascii_lowercase).as_deref() {
            Some("sale" | "auth" | "capt") => PaymentStatus::Approved,
            Some("reverse") => PaymentStatus::Cancelled,
            Some("return") => PaymentStatus::Refunded,
            _ => PaymentStatus::Pending,
        };
        let hostlogkey = t("hostlogkey");
        Ok(Payment {
            order_id: req.order_id.clone(),
            status,
            amount: t("amount").and_then(|a| parse_status_amount(&a)),
            currency: t("currencyCode").and_then(|c| currency_from_code(&c)),
            installment: None,
            provider_payment_id: hostlogkey.clone(),
            auth_code: t("authCode"),
            host_reference: hostlogkey,
            decline: None,
            raw: serde_json::to_value(r.raw_map()).unwrap_or_default(),
        })
    }
}

impl Posnet {
    async fn complete(&self, cb: &Callback, ctx: OrderContext) -> Result<Payment> {
        let order_id = order_id_from_xid(&ctx.xid).ok_or_else(|| Error::Protocol("PosNet XID is empty".into()))?;
        let mac = self.mac(&ctx.xid, &ctx.amount, &ctx.currency);
        let body = format!(
            "<oosResolveMerchantData>{}</oosResolveMerchantData>",
            [
                tag("bankData", cb.require("BankPacket")?),
                tag("merchantData", cb.require("MerchantPacket")?),
                tag("sign", cb.require("Sign")?),
                tag("mac", &mac),
            ]
            .concat()
        );
        let resolve = self.call(&body).await?;
        let declined =
            |r: &PosnetResponse, decline: Decline, amount: Option<Amount>, currency: Option<Currency>| Payment {
                order_id: order_id.clone(),
                status: PaymentStatus::Declined,
                amount,
                currency,
                installment: None,
                provider_payment_id: None,
                auth_code: None,
                host_reference: None,
                decline: Some(decline),
                raw: serde_json::json!({ "resolve": r.raw_map() }),
            };
        if resolve.get("approved").as_deref() != Some("1") {
            // The bank could not open the packets. Anyone can post junk packets to
            // the callback URL, so this proves nothing about the order: leave it
            // pending (an error) instead of declining it.
            let d = resolve.decline();
            return Err(Error::provider(
                d.code.unwrap_or_else(|| "resolve".into()),
                d.message.unwrap_or_else(|| "PosNet could not resolve the 3D Secure packets".into()),
            ));
        }

        let prefix = "oosResolveMerchantDataResponse/";
        let fields: HashMap<String, String> =
            resolve.0.iter().filter_map(|(k, v)| k.strip_prefix(prefix).map(|k| (k.to_string(), v.clone()))).collect();
        if fields.is_empty() {
            return Err(Error::Protocol("PosNet resolve response has no oosResolveMerchantDataResponse".into()));
        }
        let md_status = fields.get("mdStatus").map(String::as_str).unwrap_or_default();
        let amount = fields.get("amount").and_then(|a| a.parse::<u64>().ok()).map(Amount::from_minor);
        let currency = fields.get("currency").and_then(|c| currency_from_code(c));
        // Only a result the bank signed (MAC) for this order may settle it.
        self.verify_resolve_response(&fields)?;
        if fields.get("xid") != Some(&ctx.xid) {
            return Err(Error::InvalidSignature("PosNet resolve response is for a different order"));
        }
        if !self.md_status_ok(md_status) {
            let message = fields.get("mdErrorMessage").filter(|m| !m.is_empty()).cloned();
            let decline = Decline { code: Some(format!("mdStatus={md_status}")), message };
            return Ok(declined(&resolve, decline, amount, currency));
        }

        // The MAC proves the bank answered about these values; they must be this order's.
        if fields.get("xid") != Some(&ctx.xid)
            || fields.get("amount") != Some(&ctx.amount)
            || fields.get("currency") != Some(&ctx.currency)
        {
            return Err(Error::InvalidSignature("PosNet resolve response is for a different order"));
        }

        let body = format!(
            "<oosTranData>{}</oosTranData>",
            [
                tag("bankData", cb.require("BankPacket")?),
                tag("merchantData", cb.require("MerchantPacket")?),
                tag("sign", cb.require("Sign")?),
                tag("wpAmount", "0"),
                tag("mac", &mac),
            ]
            .concat()
        );
        let tran = self.call(&body).await?;
        let ok = tran.ok();
        // UNVERIFIED: how the bank computes the oosTranDataResponse mac; mews does not check it either.
        let hostlogkey = tran.get("hostlogkey");
        Ok(Payment {
            order_id,
            status: if ok { PaymentStatus::Approved } else { PaymentStatus::Declined },
            amount,
            currency,
            installment: fields.get("installment").and_then(|i| i.parse::<u8>().ok()).map(|i| i.max(1)).or(Some(1)),
            provider_payment_id: hostlogkey.clone(),
            auth_code: tran.get("authCode"),
            host_reference: hostlogkey,
            decline: (!ok).then(|| tran.decline()),
            raw: serde_json::json!({ "resolve": resolve.raw_map(), "tran": tran.raw_map() }),
        })
    }
}
