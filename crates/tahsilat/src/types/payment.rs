//! What a gateway reports back.

#[allow(unused_imports)]
use super::prelude::*;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PaymentStatus {
    /// Money was taken.
    Approved,
    /// Pre-authorized: the amount is held on the card until you capture or void it.
    Authorized,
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
    /// A declined payment with nothing else known yet; fill in what the
    /// provider reported with struct update syntax (`..Payment::declined(…)`).
    pub fn declined(order_id: impl Into<String>, decline: Decline, raw: serde_json::Value) -> Payment {
        Payment {
            order_id: order_id.into(),
            status: PaymentStatus::Declined,
            amount: None,
            currency: None,
            installment: None,
            provider_payment_id: None,
            auth_code: None,
            host_reference: None,
            decline: Some(decline),
            raw,
        }
    }

    pub fn is_approved(&self) -> bool {
        self.status == PaymentStatus::Approved
    }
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
