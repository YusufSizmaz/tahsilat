//! Provider-neutral request and response types.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Error, Result};
use crate::money::{Amount, Currency};

/// Card data. Wiped from memory on drop and never printed in full:
/// `Debug` shows `552879******0008`.
#[derive(Clone, Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct Card {
    pub holder_name: String,
    pub number: String,
    pub expiry_month: u8,
    /// Four digits, e.g. `2030`.
    pub expiry_year: u16,
    pub cvv: String,
}

impl Card {
    pub fn new(
        holder_name: impl Into<String>,
        number: impl Into<String>,
        expiry_month: u8,
        expiry_year: u16,
        cvv: impl Into<String>,
    ) -> Self {
        let number: String = number.into().chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
        Card { holder_name: holder_name.into(), number, expiry_month, expiry_year, cvv: cvv.into() }
    }

    /// `552879******0008`
    pub fn masked_number(&self) -> String {
        mask_pan(&self.number)
    }

    /// First 6 digits (BIN), used for installment lookups.
    pub fn bin(&self) -> &str {
        self.number.get(..6).unwrap_or(&self.number)
    }

    /// Month as two digits: `"07"`.
    pub fn month_2(&self) -> String {
        format!("{:02}", self.expiry_month)
    }

    /// Year as two digits: `"30"`.
    pub fn year_2(&self) -> String {
        format!("{:02}", self.expiry_year % 100)
    }

    pub fn validate(&self) -> Result<()> {
        let n = &self.number;
        if !(12..=19).contains(&n.len()) || !n.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::Validation("card number must be 12-19 digits".into()));
        }
        if !luhn_valid(n) {
            return Err(Error::Validation("card number fails the Luhn check".into()));
        }
        if !(1..=12).contains(&self.expiry_month) {
            return Err(Error::Validation("expiry_month must be 1-12".into()));
        }
        if self.expiry_year < 2000 || self.expiry_year > 2099 {
            return Err(Error::Validation("expiry_year must be four digits, e.g. 2030".into()));
        }
        if !(3..=4).contains(&self.cvv.len()) || !self.cvv.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::Validation("cvv must be 3 or 4 digits".into()));
        }
        if self.holder_name.trim().is_empty() {
            return Err(Error::Validation("holder_name is required".into()));
        }
        Ok(())
    }
}

impl fmt::Debug for Card {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Card")
            .field("holder_name", &self.holder_name)
            .field("number", &self.masked_number())
            .field("expiry", &format_args!("{:02}/{}", self.expiry_month, self.expiry_year))
            .field("cvv", &"***")
            .finish()
    }
}

/// Masks a card number, keeping the BIN and the last four digits.
pub fn mask_pan(pan: &str) -> String {
    if pan.len() < 10 || !pan.is_ascii() {
        return "*".repeat(pan.chars().count());
    }
    format!("{}{}{}", &pan[..6], "*".repeat(pan.len() - 10), &pan[pan.len() - 4..])
}

/// Luhn (mod 10) checksum.
pub fn luhn_valid(digits: &str) -> bool {
    let mut sum = 0u32;
    for (i, b) in digits.bytes().rev().enumerate() {
        let mut d = u32::from(b - b'0');
        if i % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    sum.is_multiple_of(10)
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Address {
    pub line: String,
    pub city: String,
    #[serde(default = "default_country")]
    pub country: String,
    #[serde(default)]
    pub zip_code: Option<String>,
    /// Defaults to the customer's full name.
    #[serde(default)]
    pub contact_name: Option<String>,
}

fn default_country() -> String {
    "Turkey".into()
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Customer {
    pub id: String,
    pub first_name: String,
    pub last_name: String,
    pub email: String,
    #[serde(default)]
    pub phone: Option<String>,
    /// T.C. kimlik no. Some providers require it; `11111111111` is used when absent.
    #[serde(default)]
    pub identity_number: Option<String>,
    /// The shopper's IP address (not your server's).
    pub ip: String,
    pub address: Address,
}

impl Customer {
    pub fn full_name(&self) -> String {
        format!("{} {}", self.first_name, self.last_name)
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ItemKind {
    #[default]
    Physical,
    Virtual,
}

/// A line in the basket. `unit_price × quantity` is the line total.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BasketItem {
    pub id: String,
    pub name: String,
    #[serde(default = "default_category")]
    pub category: String,
    pub unit_price: Amount,
    #[serde(default = "one")]
    pub quantity: u32,
    #[serde(default)]
    pub kind: ItemKind,
}

fn default_category() -> String {
    "General".into()
}

fn one() -> u32 {
    1
}

impl BasketItem {
    pub fn line_total(&self) -> Option<Amount> {
        self.unit_price.checked_mul(u64::from(self.quantity))
    }
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Locale {
    #[default]
    Tr,
    En,
}

impl Locale {
    pub fn as_str(self) -> &'static str {
        match self {
            Locale::Tr => "tr",
            Locale::En => "en",
        }
    }
}

/// A 3D Secure card payment.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PaymentRequest {
    /// Your unique order id. Alphanumeric, at most 64 characters.
    pub order_id: String,
    pub amount: Amount,
    #[serde(default)]
    pub currency: Currency,
    /// `1` for a single payment (peşin).
    #[serde(default = "one_u8")]
    pub installment: u8,
    pub card: Card,
    pub customer: Customer,
    /// Optional; when empty a single line covering `amount` is assumed.
    #[serde(default)]
    pub basket: Vec<BasketItem>,
    /// Where the provider sends the shopper (and the 3D Secure result) back to.
    pub callback_url: String,
    #[serde(default)]
    pub locale: Locale,
}

fn one_u8() -> u8 {
    1
}

impl PaymentRequest {
    /// Checks everything that can be checked before talking to a provider.
    pub fn validate(&self) -> Result<()> {
        validate_order_id(&self.order_id)?;
        if self.amount == Amount::ZERO {
            return Err(Error::Validation("amount must be greater than zero".into()));
        }
        if !(1..=12).contains(&self.installment) {
            return Err(Error::Validation("installment must be between 1 and 12".into()));
        }
        self.card.validate()?;
        url::Url::parse(&self.callback_url).map_err(|e| Error::Validation(format!("callback_url: {e}")))?;
        if !self.basket.is_empty() {
            let mut total = Amount::ZERO;
            for item in &self.basket {
                let line = item.line_total().ok_or_else(|| Error::Validation("basket total overflows".into()))?;
                total = total.checked_add(line).ok_or_else(|| Error::Validation("basket total overflows".into()))?;
            }
            if total != self.amount {
                return Err(Error::Validation(format!("basket total {total} does not match amount {}", self.amount)));
            }
        }
        Ok(())
    }

    /// The basket, or a single line for the whole amount when none was given.
    pub fn basket_or_default(&self) -> Vec<BasketItem> {
        if self.basket.is_empty() {
            vec![BasketItem {
                id: self.order_id.clone(),
                name: format!("Order {}", self.order_id),
                category: default_category(),
                unit_price: self.amount,
                quantity: 1,
                kind: ItemKind::Physical,
            }]
        } else {
            self.basket.clone()
        }
    }
}

/// Order ids end up in URLs, hashes and bank systems, so keep them boring.
pub fn validate_order_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(Error::Validation("order_id must be 1-64 characters of [A-Za-z0-9_-]".into()));
    }
    Ok(())
}

/// An HTML form the shopper's browser must POST, e.g. to a bank's 3D Secure gate.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HtmlForm {
    pub action: String,
    pub fields: Vec<(String, String)>,
}

impl HtmlForm {
    /// A self-submitting page. Card fields never leave this page except to `action`.
    pub fn to_auto_submit_html(&self) -> String {
        let mut inputs = String::new();
        for (k, v) in &self.fields {
            inputs.push_str(&format!(
                "<input type=\"hidden\" name=\"{}\" value=\"{}\">\n",
                html_escape(k),
                html_escape(v)
            ));
        }
        format!(
            "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>3D Secure</title></head>\
             <body onload=\"document.forms[0].submit()\">\n<form method=\"post\" action=\"{}\">\n{inputs}\
             <noscript><button type=\"submit\">Continue</button></noscript>\n</form></body></html>",
            html_escape(&self.action)
        )
    }
}

pub(crate) fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// What the shopper's browser has to do next to finish 3D Secure.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NextAction {
    /// Render this HTML as-is (iyzico returns a ready page).
    Html { html: String },
    /// Auto-submit this form (bank gates, PayTR).
    Form { form: HtmlForm },
}

impl NextAction {
    pub fn to_html(&self) -> String {
        match self {
            NextAction::Html { html } => html.clone(),
            NextAction::Form { form } => form.to_auto_submit_html(),
        }
    }
}

/// Result of starting a 3D Secure payment.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ThreeDsSession {
    pub order_id: String,
    /// The provider's own id, when it assigns one up front (iyzico `paymentId`).
    pub provider_payment_id: Option<String>,
    pub next_action: NextAction,
}

/// Fields the provider POSTed back (to `callback_url` or a notification URL).
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Callback {
    pub fields: BTreeMap<String, String>,
}

impl Callback {
    pub fn new(fields: BTreeMap<String, String>) -> Self {
        Callback { fields }
    }

    /// Parses an `application/x-www-form-urlencoded` body.
    pub fn from_form(body: &str) -> Self {
        Callback { fields: url::form_urlencoded::parse(body.as_bytes()).into_owned().collect() }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.fields.get(key).map(String::as_str)
    }

    pub fn require(&self, key: &str) -> Result<&str> {
        self.get(key).ok_or_else(|| Error::Protocol(format!("callback is missing `{key}`")))
    }
}

impl<K: Into<String>, V: Into<String>> FromIterator<(K, V)> for Callback {
    fn from_iter<I: IntoIterator<Item = (K, V)>>(iter: I) -> Self {
        Callback { fields: iter.into_iter().map(|(k, v)| (k.into(), v.into())).collect() }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PaymentStatus {
    /// Money was taken.
    Approved,
    /// The bank or provider said no.
    Declined,
    /// Started but not finished (e.g. waiting for 3D Secure).
    Pending,
    Refunded,
    PartiallyRefunded,
    Cancelled,
}

/// Why a payment was declined, in the provider's words.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Decline {
    pub code: Option<String>,
    pub message: Option<String>,
}

/// The outcome of a payment, normalized across providers.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Payment {
    pub order_id: String,
    pub status: PaymentStatus,
    pub amount: Option<Amount>,
    pub currency: Option<Currency>,
    pub installment: Option<u8>,
    /// iyzico `paymentId`, bank `TransId`, …
    pub provider_payment_id: Option<String>,
    pub auth_code: Option<String>,
    /// Bank host reference (RRN), useful for reconciliation.
    pub host_reference: Option<String>,
    pub decline: Option<Decline>,
    /// The provider's response, for logging and debugging. Never contains card data.
    #[serde(default)]
    pub raw: serde_json::Value,
}

impl Payment {
    pub fn is_approved(&self) -> bool {
        self.status == PaymentStatus::Approved
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RefundRequest {
    pub order_id: String,
    /// Required by iyzico.
    #[serde(default)]
    pub provider_payment_id: Option<String>,
    pub amount: Amount,
    #[serde(default)]
    pub currency: Currency,
    /// Your server's or the shopper's IP, required by iyzico.
    #[serde(default)]
    pub ip: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CancelRequest {
    pub order_id: String,
    #[serde(default)]
    pub provider_payment_id: Option<String>,
    #[serde(default)]
    pub ip: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StatusRequest {
    pub order_id: String,
    #[serde(default)]
    pub provider_payment_id: Option<String>,
}

/// Result of a refund or cancel.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OperationResult {
    pub success: bool,
    pub order_id: String,
    pub reference: Option<String>,
    pub decline: Option<Decline>,
    #[serde(default)]
    pub raw: serde_json::Value,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstallmentQuery {
    /// First 6 (or 8) digits of the card.
    pub bin: String,
    pub amount: Amount,
}

/// One installment choice.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct InstallmentOption {
    pub count: u8,
    pub monthly: Amount,
    pub total: Amount,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstallmentInfo {
    pub bank_name: Option<String>,
    /// Bonus, World, Axess, Maximum, …
    pub card_family: Option<String>,
    /// CREDIT_CARD / DEBIT_CARD
    pub card_type: Option<String>,
    pub options: Vec<InstallmentOption>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn card_debug_never_leaks() {
        let card = Card::new("Ali Veli", "5528 7900 0000 0008", 12, 2030, "123");
        let dbg = format!("{card:?}");
        assert!(dbg.contains("552879******0008"));
        assert!(!dbg.contains("5528790000000008"));
        assert!(!dbg.contains("123\""));
    }

    #[test]
    fn masking_never_panics() {
        assert_eq!(mask_pan("ğğğğğğğğğğğğ"), "************");
        let card = Card::new("x", "ğğğğğğğğ", 1, 2030, "1");
        assert_eq!(card.bin(), "ğğğ");
        let _ = format!("{card:?}");
    }

    #[test]
    fn luhn() {
        assert!(luhn_valid("5528790000000008"));
        assert!(luhn_valid("4111111111111111"));
        assert!(!luhn_valid("4111111111111112"));
    }

    #[test]
    fn form_html_escapes() {
        let form =
            HtmlForm { action: "https://bank/x?a=1&b=2".into(), fields: vec![("n".into(), "\"><script>".into())] };
        let html = form.to_auto_submit_html();
        assert!(html.contains("a=1&amp;b=2"));
        assert!(html.contains("&quot;&gt;&lt;script&gt;"));
    }

    #[test]
    fn order_ids() {
        assert!(validate_order_id("ORD-2026_001").is_ok());
        assert!(validate_order_id("").is_err());
        assert!(validate_order_id("a b").is_err());
        assert!(validate_order_id("x'||1").is_err());
    }
}
