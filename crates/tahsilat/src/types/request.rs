//! What callers ask a gateway to do.

#[allow(unused_imports)]
use super::prelude::*;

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
        self.validate_basket()
    }

    fn validate_basket(&self) -> Result<()> {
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

/// A payment taken on the provider's own page (iyzico Checkout Form, PayTR
/// iFrame): the shopper types the card there, so card data never reaches you
/// and you stay out of most of PCI DSS (SAQ A instead of SAQ D).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostedRequest {
    pub order_id: String,
    pub amount: Amount,
    #[serde(default)]
    pub currency: Currency,
    /// Highest installment count to offer; `None` or `1` for a single payment only.
    #[serde(default)]
    pub max_installment: Option<u8>,
    pub customer: Customer,
    #[serde(default)]
    pub basket: Vec<BasketItem>,
    /// Where the provider sends the shopper back to.
    pub callback_url: String,
    #[serde(default)]
    pub locale: Locale,
}

impl HostedRequest {
    pub fn validate(&self) -> Result<()> {
        validate_order_id(&self.order_id)?;
        if self.amount == Amount::ZERO {
            return Err(Error::Validation("amount must be greater than zero".into()));
        }
        if self.max_installment.is_some_and(|n| !(1..=12).contains(&n)) {
            return Err(Error::Validation("max_installment must be between 1 and 12".into()));
        }
        url::Url::parse(&self.callback_url).map_err(|e| Error::Validation(format!("callback_url: {e}")))?;
        self.as_payment_shape().validate_basket()
    }

    pub fn basket_or_default(&self) -> Vec<BasketItem> {
        self.as_payment_shape().basket_or_default()
    }

    /// Reuses the basket logic of [`PaymentRequest`] without a card.
    fn as_payment_shape(&self) -> PaymentRequest {
        PaymentRequest {
            order_id: self.order_id.clone(),
            amount: self.amount,
            currency: self.currency,
            installment: 1,
            card: Card::new("", "", 1, 2000, ""),
            customer: self.customer.clone(),
            basket: self.basket.clone(),
            callback_url: self.callback_url.clone(),
            locale: self.locale,
        }
    }
}

/// Captures a pre-authorized payment (provizyon kapama).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CaptureRequest {
    pub order_id: String,
    pub provider_payment_id: Option<String>,
    /// `None` captures the whole authorized amount; less captures part of it.
    pub amount: Option<Amount>,
    #[serde(default)]
    pub currency: Currency,
    #[serde(default)]
    pub ip: Option<String>,
}

/// Order ids end up in URLs, hashes and bank systems, so keep them boring.
pub fn validate_order_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 64 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err(Error::Validation("order_id must be 1-64 characters of [A-Za-z0-9_-]".into()));
    }
    Ok(())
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

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InstallmentQuery {
    /// First 6 (or 8) digits of the card.
    pub bin: String,
    pub amount: Amount,
}

/// How a bank virtual POS takes the payment after 3D Secure. Each bank names
/// these its own way on the wire; this is the provider-neutral choice.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StoreType {
    /// `3d`: the bank authenticates, then we capture with a server-to-server call.
    #[default]
    #[serde(rename = "3d")]
    ThreeD,
    /// `3d_pay`: the bank authenticates and captures; the callback carries the result.
    #[serde(rename = "3d_pay")]
    ThreeDPay,
    /// `3d_host`: the bank also hosts the card form.
    #[serde(rename = "3d_host")]
    ThreeDHost,
}

impl StoreType {
    pub const ALL: [StoreType; 3] = [StoreType::ThreeD, StoreType::ThreeDPay, StoreType::ThreeDHost];

    /// The provider-neutral name: `3d`, `3d_pay` or `3d_host`.
    pub fn as_str(self) -> &'static str {
        match self {
            StoreType::ThreeD => "3d",
            StoreType::ThreeDPay => "3d_pay",
            StoreType::ThreeDHost => "3d_host",
        }
    }
}

impl std::str::FromStr for StoreType {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        StoreType::ALL
            .into_iter()
            .find(|t| t.as_str() == s)
            .ok_or_else(|| Error::Validation(format!("unknown store type `{s}` (use 3d, 3d_pay or 3d_host)")))
    }
}
