//! Reading iyzico's JSON answers.

use serde_json::Value;

use crate::error::{Error, Result};
use crate::money::{Amount, Currency};
use crate::types::{Decline, OperationResult, Payment, PaymentStatus};

/// A string or number field as text (iyzico sends ids both ways).
pub(super) fn str_field(v: &Value, key: &str) -> Option<String> {
    match v.get(key)? {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

pub(super) fn amount_field(v: &Value, key: &str) -> Option<Amount> {
    str_field(v, key).and_then(|s| Amount::parse_rounded(&s).ok())
}

pub(super) fn is_success(v: &Value) -> bool {
    v.get("status").and_then(Value::as_str) == Some("success")
}

pub(super) fn decline_of(v: &Value) -> Decline {
    Decline { code: str_field(v, "errorCode"), message: str_field(v, "errorMessage") }
}

/// Errors that mean *our request* was wrong rather than the card being declined.
pub(super) fn ensure_success(v: &Value) -> Result<()> {
    if is_success(v) {
        Ok(())
    } else {
        let d = decline_of(v);
        Err(Error::provider(d.code.unwrap_or_else(|| "unknown".into()), d.message.unwrap_or_default()))
    }
}

/// The answer to a refund / cancel / capture.
pub(super) fn operation_result(v: Value, order_id: &str, reference: Option<String>) -> OperationResult {
    let success = is_success(&v);
    OperationResult {
        success,
        order_id: order_id.to_string(),
        reference,
        decline: (!success).then(|| decline_of(&v)),
        raw: v,
    }
}

/// The state of a signed payment result: `paymentStatus`, then `fraudStatus`
/// (ship only on 1; 0 means iyzico is still reviewing), then `phase`.
/// Anything not explicitly final stays pending.
fn settled_status(v: &Value) -> PaymentStatus {
    match (v.get("paymentStatus").and_then(Value::as_str), str_field(v, "fraudStatus").as_deref()) {
        (Some("FAILURE"), _) | (Some("SUCCESS"), Some("-1")) => PaymentStatus::Declined,
        (Some("SUCCESS"), Some("1") | None) if v.get("phase").and_then(Value::as_str) == Some("PRE_AUTH") => {
            PaymentStatus::Authorized
        }
        (Some("SUCCESS"), Some("1") | None) => PaymentStatus::Approved,
        _ => PaymentStatus::Pending,
    }
}

/// A payment from a charge answer: approved only when iyzico said `success`
/// and any `paymentStatus` is `SUCCESS`.
pub(super) fn payment_from(v: &Value, fallback_order_id: &str) -> Payment {
    let approved = is_success(v) && v.get("paymentStatus").and_then(Value::as_str).is_none_or(|s| s == "SUCCESS");
    Payment {
        order_id: str_field(v, "basketId")
            .or_else(|| str_field(v, "conversationId"))
            .unwrap_or_else(|| fallback_order_id.to_string()),
        status: if approved { PaymentStatus::Approved } else { PaymentStatus::Declined },
        amount: amount_field(v, "paidPrice"),
        currency: str_field(v, "currency").and_then(|c| Currency::from_code(&c)),
        installment: v.get("installment").and_then(Value::as_u64).and_then(|n| u8::try_from(n).ok()),
        provider_payment_id: str_field(v, "paymentId"),
        auth_code: str_field(v, "authCode"),
        host_reference: str_field(v, "hostReference"),
        decline: (!approved).then(|| decline_of(v)),
        raw: v.clone(),
    }
}

/// A payment from an already verified, signed result (`/payment/detail`,
/// Checkout Form): its status comes from [`settled_status`], and only a
/// declined payment keeps a decline.
pub(super) fn settled_payment(v: &Value, fallback_order_id: &str) -> Payment {
    let mut payment = payment_from(v, fallback_order_id);
    payment.status = settled_status(v);
    if payment.status != PaymentStatus::Declined {
        payment.decline = None;
    }
    payment
}
