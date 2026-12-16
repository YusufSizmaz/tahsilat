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

mod wire;

use std::collections::HashMap;

use async_trait::async_trait;

use crate::crypto::ct_eq;
use crate::error::{Error, Result};
use crate::gateway::{CallbackClaims, Gateway, ProviderKind};
use crate::money::Amount;
use crate::secret::Secret;
use crate::types::*;

use self::wire::*;
use super::kit::{self, BankAnswer, Fields};
use super::xml::{encode_latin5, tag};

pub use self::wire::{currency_code, first_hash, request_mac, response_mac, status_order_id, xid};

pub const TEST_API_URL: &str = "https://setmpos.ykb.com/PosnetWebService/XML";
pub const TEST_GATE_URL: &str = "https://setmpos.ykb.com/3DSWebService/YKBPaymentService";
pub const PRODUCTION_API_URL: &str = "https://posnet.yapikredi.com.tr/PosnetWebService/XML";
pub const PRODUCTION_GATE_URL: &str = "https://posnet.yapikredi.com.tr/3DSWebService/YKBPaymentService";

/// Credentials from the bank.
#[derive(Clone, Debug)]
pub struct PosnetConfig {
    /// `mid`.
    pub merchant_id: String,
    /// `tid`. Used in every request and in `firstHash`.
    pub terminal_id: String,
    /// `posnetid`. Used in `oosRequestData` and the 3D form, never in a hash.
    pub posnet_id: String,
    /// The encryption key, literally, commas included: `10,10,10,10,10,10,10,10`.
    pub enc_key: Secret,
    pub api_url: String,
    pub gate_url: String,
    /// Accept "half 3D" results (`mdStatus` 2, 3, 4: card not enrolled). Off by
    /// default because the merchant then carries the chargeback risk.
    pub allow_half_3d: bool,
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
            enc_key: Secret::new(enc_key),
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

#[derive(Debug)]
pub struct Posnet {
    config: PosnetConfig,
    http: reqwest::Client,
}

// ---------------------------------------------------------------- XML API

/// A PosNet answer: success is `approved == 1` with no `respCode`.
#[derive(Debug)]
struct Answer(Fields);

impl std::ops::Deref for Answer {
    type Target = Fields;

    fn deref(&self) -> &Fields {
        &self.0
    }
}

impl Answer {
    /// The fields under `prefix`, without it.
    fn section(&self, prefix: &str) -> HashMap<String, String> {
        (self.0).0.iter().filter_map(|(k, v)| k.strip_prefix(prefix).map(|k| (k.to_string(), v.clone()))).collect()
    }
}

impl BankAnswer for Answer {
    fn approved(&self) -> bool {
        self.is("approved", "1") && self.get("respCode").is_none()
    }

    fn decline(&self) -> Decline {
        Decline { code: self.get("respCode"), message: self.get("respText") }
    }

    fn raw(&self) -> serde_json::Value {
        self.0.raw()
    }

    fn reference(&self) -> Option<String> {
        self.first(&["hostlogkey", "transaction/hostlogkey", "hostLogKey"])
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
        wire::first_hash(&self.config.enc_key, &self.config.terminal_id)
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

    async fn call(&self, body: &str) -> Result<Answer> {
        // UNVERIFIED: whether the bank wants the XML percent-encoded. mews sends it raw, but a raw `&` or
        // `+` (say in a cardholder name) would corrupt it, so this uses standard form encoding.
        let xml = encode_latin5(&self.request_xml(body));
        let payload = format!("xmldata={}", url::form_urlencoded::byte_serialize(&xml).collect::<String>());
        let answer = Answer(kit::post_xml(&self.http, &self.config.api_url, Some(kit::FORM), payload).await?);
        if answer.get("approved").is_none() {
            return Err(Error::Protocol("PosNet answered without an `approved` field".into()));
        }
        Ok(answer)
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
        let ([Some(data1), Some(data2), Some(sign)], true) = (packets, r.approved()) else {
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
        Ok(self.call(&body).await?.into_operation(&req.order_id))
    }

    async fn cancel(&self, req: &CancelRequest) -> Result<OperationResult> {
        let order = Self::order_ref(&req.order_id, req.provider_payment_id.as_deref())?;
        // `transaction` names the type of the original transaction; 3D orders started here are sales.
        let body =
            format!("<tranDateRequired>1</tranDateRequired><reverse>{}{order}</reverse>", tag("transaction", "sale"));
        Ok(self.call(&body).await?.into_operation(&req.order_id))
    }

    async fn status(&self, req: &StatusRequest) -> Result<Payment> {
        let body = format!("<agreement>{}</agreement>", tag("orderID", &status_order_id(&req.order_id)?));
        let r = self.call(&body).await?;
        // Several transactions of one order flatten to the last one.
        let t = |k: &str| r.get(&format!("transactions/transaction/{k}"));
        let state = t("state");
        if !r.is("approved", "1") || state.is_none() {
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
            raw: r.raw(),
        })
    }
}

/// The `<oosResolveMerchantData>` / `<oosTranData>` request: the callback's
/// opaque packets plus the MAC (and `extra` elements).
fn packets_body(root: &str, cb: &Callback, extra: &[String]) -> Result<String> {
    let mut parts = vec![
        tag("bankData", cb.require("BankPacket")?),
        tag("merchantData", cb.require("MerchantPacket")?),
        tag("sign", cb.require("Sign")?),
    ];
    parts.extend_from_slice(extra);
    Ok(format!("<{root}>{}</{root}>", parts.concat()))
}

impl Posnet {
    async fn complete(&self, cb: &Callback, ctx: OrderContext) -> Result<Payment> {
        let order_id = order_id_from_xid(&ctx.xid).ok_or_else(|| Error::Protocol("PosNet XID is empty".into()))?;
        let mac = self.mac(&ctx.xid, &ctx.amount, &ctx.currency);
        let resolve = self.call(&packets_body("oosResolveMerchantData", cb, &[tag("mac", &mac)])?).await?;
        if !resolve.is("approved", "1") {
            // The bank could not open the packets. Anyone can post junk packets to
            // the callback URL, so this proves nothing about the order: leave it
            // pending (an error) instead of declining it.
            let d = resolve.decline();
            return Err(Error::provider(
                d.code.unwrap_or_else(|| "resolve".into()),
                d.message.unwrap_or_else(|| "PosNet could not resolve the 3D Secure packets".into()),
            ));
        }

        let fields = resolve.section("oosResolveMerchantDataResponse/");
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
        if !kit::md_status_ok(md_status, self.config.allow_half_3d) {
            let decline = kit::md_status_decline(md_status, fields.get("mdErrorMessage").map(String::as_str));
            let raw = serde_json::json!({ "resolve": resolve.raw() });
            return Ok(Payment { amount, currency, ..Payment::declined(order_id, decline, raw) });
        }

        // The MAC proves the bank answered about these values; they must be this order's.
        if fields.get("amount") != Some(&ctx.amount) || fields.get("currency") != Some(&ctx.currency) {
            return Err(Error::InvalidSignature("PosNet resolve response is for a different order"));
        }

        let tran = self.call(&packets_body("oosTranData", cb, &[tag("wpAmount", "0"), tag("mac", &mac)])?).await?;
        let approved = tran.approved();
        // UNVERIFIED: how the bank computes the oosTranDataResponse mac; mews does not check it either.
        let hostlogkey = tran.get("hostlogkey");
        Ok(Payment {
            order_id,
            status: if approved { PaymentStatus::Approved } else { PaymentStatus::Declined },
            amount,
            currency,
            installment: fields.get("installment").and_then(|i| i.parse::<u8>().ok()).map(|i| i.max(1)).or(Some(1)),
            provider_payment_id: hostlogkey.clone(),
            auth_code: tran.get("authCode"),
            host_reference: hostlogkey,
            decline: (!approved).then(|| tran.decline()),
            raw: serde_json::json!({ "resolve": resolve.raw(), "tran": tran.raw() }),
        })
    }
}
