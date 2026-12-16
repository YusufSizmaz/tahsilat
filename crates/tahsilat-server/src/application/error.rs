//! What can go wrong in a use case, independent of how it is reported.

use std::fmt;

use tahsilat::Error as GatewayError;

use super::ports::StoreError;
use crate::domain::payment::{PaymentRecord, Violation};

#[derive(Debug)]
pub enum AppError {
    /// The provider (or the library in front of it) refused or failed.
    Gateway(GatewayError),
    /// A domain rule was broken.
    Rule(Violation),
    UnknownProvider(String),
    PaymentNotFound(String),
    EventNotFound(String),
    /// Carries the payment that already uses the order id, so the merchant can
    /// tell a retried request from a real collision.
    DuplicateOrder(Box<PaymentRecord>),
    /// Another operation holds the order's lock.
    OperationInProgress,
    WebhooksDisabled,
    /// A bug or an infrastructure failure; details are logged, never shown.
    Internal,
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppError::Gateway(e) => e.fmt(f),
            AppError::Rule(v) => v.fmt(f),
            AppError::UnknownProvider(name) => write!(f, "no provider named `{name}` is configured"),
            AppError::PaymentNotFound(id) => write!(f, "no payment with order_id `{id}`"),
            AppError::EventNotFound(id) => write!(f, "no event `{id}`"),
            AppError::DuplicateOrder(existing) => {
                write!(f, "order_id `{}` was already used; every attempt needs a new order_id", existing.order_id)
            }
            AppError::OperationInProgress => f.write_str("another operation on this payment is running; retry"),
            AppError::WebhooksDisabled => f.write_str("no [webhook] is configured"),
            AppError::Internal => f.write_str("the operation failed unexpectedly"),
        }
    }
}

impl std::error::Error for AppError {}

impl From<GatewayError> for AppError {
    fn from(e: GatewayError) -> Self {
        AppError::Gateway(e)
    }
}

impl From<Violation> for AppError {
    fn from(v: Violation) -> Self {
        AppError::Rule(v)
    }
}

impl From<StoreError> for AppError {
    fn from(e: StoreError) -> Self {
        tracing::error!(error = %e, "storage failure");
        AppError::Internal
    }
}
