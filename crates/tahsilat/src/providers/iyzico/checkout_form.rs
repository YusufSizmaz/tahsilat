//! Checkout Form (hosted page): start it, and settle it from the token the
//! callback posts.

use super::auth::{CHECKOUT_INIT_FIELDS, CHECKOUT_RESULT_FIELDS};
use super::bodies::{build_checkout_form_body, RetrieveBody};
use super::response::{decline_of, ensure_success, is_success, settled_payment, str_field};
use super::Iyzico;
use crate::crypto::ct_eq;
use crate::error::{Error, Result};
use crate::types::*;

const INITIALIZE: &str = "/payment/iyzipos/checkoutform/initialize/auth/ecom";
const RETRIEVE: &str = "/payment/iyzipos/checkoutform/auth/ecom/detail";

/// Resume-state prefix tying a Checkout Form token to its order: `cf;{order};{token}`.
const RESUME_PREFIX: &str = "cf;";

impl Iyzico {
    pub(super) async fn start_checkout_form(&self, req: &HostedRequest) -> Result<ThreeDsSession> {
        req.validate()?;
        let v = self.post(INITIALIZE, &build_checkout_form_body(req)).await?;
        ensure_success(&v)?;
        self.verify(&v, CHECKOUT_INIT_FIELDS)?;
        let token = str_field(&v, "token").ok_or_else(|| Error::Protocol("iyzico response has no token".into()))?;
        let next_action = match str_field(&v, "paymentPageUrl") {
            Some(url) if url.starts_with("https://") => NextAction::Redirect { url },
            _ => return Err(Error::Protocol("iyzico response has no https paymentPageUrl".into())),
        };
        Ok(ThreeDsSession {
            order_id: req.order_id.clone(),
            provider_payment_id: None,
            next_action,
            // The callback carries only the token; this ties it to the order.
            resume: Some(ResumeState(format!("{RESUME_PREFIX}{};{token}", req.order_id))),
        })
    }

    /// The Checkout Form order a resume state belongs to, if it is one: it
    /// completes only through its own token, whatever else the
    /// (unauthenticated) callback carries.
    pub(super) async fn complete_bound_checkout_form(
        &self,
        cb: &Callback,
        resume: &ResumeState,
    ) -> Option<Result<Payment>> {
        let rest = resume.0.strip_prefix(RESUME_PREFIX)?;
        let (order_id, expected) = rest.split_once(';').unwrap_or((rest, ""));
        let Some(token) = cb.get("token") else {
            return Some(Err(Error::InvalidSignature("Checkout Form callback has no token")));
        };
        if expected.is_empty() || !ct_eq(expected, token) {
            return Some(Err(Error::InvalidSignature("iyzico token does not belong to this order")));
        }
        Some(self.retrieve_checkout_form(token, Some(order_id)).await)
    }

    /// Checkout Form result: the callback only posts `token`, so ask iyzico.
    pub(super) async fn retrieve_checkout_form(&self, token: &str, order_id: Option<&str>) -> Result<Payment> {
        let body = RetrieveBody { locale: "tr", conversation_id: order_id.unwrap_or_default(), token };
        let v = self.post(RETRIEVE, &body).await?;
        if !is_success(&v) {
            // Not a signed result: the token may simply not be paid yet (the
            // shopper, who knows it, can post it early). Leave the order pending.
            let d = decline_of(&v);
            return Err(Error::provider(
                d.code.unwrap_or_else(|| "checkout_form".into()),
                d.message.unwrap_or_else(|| "iyzico has no result for this checkout yet".into()),
            ));
        }
        self.verify(&v, CHECKOUT_RESULT_FIELDS)?;
        if str_field(&v, "token").as_deref() != Some(token) {
            return Err(Error::InvalidSignature("iyzico returned another token's payment"));
        }
        if let Some(expected) = order_id {
            if str_field(&v, "conversationId").as_deref() != Some(expected) {
                return Err(Error::InvalidSignature("iyzico payment belongs to another order"));
            }
        }
        let mut payment = settled_payment(&v, order_id.unwrap_or_default());
        if payment.status == PaymentStatus::Declined && payment.decline.is_none() {
            payment.decline = Some(decline_of(&v));
        }
        Ok(payment)
    }
}

/// Whether a callback is a bare Checkout Form token (no card `paymentId`).
pub(super) fn bare_token(cb: &Callback) -> Option<&str> {
    cb.get("token").filter(|_| cb.get("paymentId").is_none())
}
