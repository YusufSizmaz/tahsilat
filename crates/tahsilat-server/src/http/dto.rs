//! Request and response bodies that are not domain records.

use serde::{Deserialize, Serialize};
use tahsilat::{Amount, Completion, Decline, ProviderKind};

use crate::application::ports::EventInfo;
use crate::application::{Created, Outcome, PaymentPage, Refunded};
use crate::domain::payment::PaymentRecord;

/// Body of refund, capture and cancel. Everything is optional; cancel ignores `amount`.
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct OperationBody {
    /// Defaults to everything not yet refunded (refund) or the whole authorized amount (capture).
    pub amount: Option<Amount>,
    pub ip: Option<String>,
}

#[derive(Deserialize)]
pub struct RefreshQuery {
    #[serde(default)]
    pub refresh: bool,
}

#[derive(Deserialize)]
pub struct InstallmentParams {
    pub provider: String,
    pub bin: String,
    pub amount: Amount,
}

#[derive(Serialize)]
pub struct CreatedBody {
    order_id: String,
    status: &'static str,
    redirect_url: String,
}

impl From<Created> for CreatedBody {
    fn from(c: Created) -> Self {
        CreatedBody { order_id: c.order_id, status: "pending", redirect_url: c.redirect_url }
    }
}

#[derive(Serialize)]
pub struct PaymentListBody {
    payments: Vec<PaymentRecord>,
    next_cursor: Option<String>,
}

impl From<PaymentPage> for PaymentListBody {
    fn from(p: PaymentPage) -> Self {
        PaymentListBody { payments: p.payments, next_cursor: p.next_cursor }
    }
}

/// What a refund, capture or cancel answers.
#[derive(Serialize)]
pub struct OperationResponse {
    success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    amount: Option<Amount>,
    decline: Option<Decline>,
    payment: PaymentRecord,
}

impl From<Outcome> for OperationResponse {
    fn from(o: Outcome) -> Self {
        OperationResponse { success: o.success, amount: None, decline: o.decline, payment: o.payment }
    }
}

impl From<Refunded> for OperationResponse {
    fn from(r: Refunded) -> Self {
        OperationResponse { amount: Some(r.amount), ..r.outcome.into() }
    }
}

#[derive(Serialize)]
pub struct EventsBody {
    pub events: Vec<EventInfo>,
}

#[derive(Serialize)]
pub struct ResentBody {
    pub id: String,
    pub state: &'static str,
}

#[derive(Serialize)]
pub struct ProvidersBody {
    pub providers: Vec<ProviderInfo>,
}

#[derive(Serialize)]
pub struct ProviderInfo {
    pub name: String,
    pub kind: ProviderKind,
    pub completion: Completion,
}
