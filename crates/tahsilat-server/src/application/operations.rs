//! Operations on money that has been taken or held: refund, capture, cancel.
//! Each runs under the order's lock, asks the provider, and stores the result
//! (with its webhook) only if the provider says it worked.

use std::sync::Arc;

use tahsilat::{Amount, CancelRequest, CaptureRequest, Decline, OperationResult, RefundRequest};

use super::error::AppError;
use super::service::Payments;
use crate::domain::payment::{EventKind, PaymentRecord};
use crate::domain::unix_now;

/// What the provider said, and the payment as it stands afterwards.
pub struct Outcome {
    pub success: bool,
    pub decline: Option<Decline>,
    pub payment: PaymentRecord,
}

pub struct Refunded {
    pub amount: Amount,
    pub outcome: Outcome,
}

impl Payments {
    pub async fn refund(
        self: &Arc<Self>,
        order_id: &str,
        amount: Option<Amount>,
        ip: Option<String>,
    ) -> Result<Refunded, AppError> {
        self.with_order(order_id, move |me, rec| async move {
            let amount = rec.plan_refund(amount)?;
            let result = me
                .gateways
                .get(&rec.provider)?
                .refund(&RefundRequest {
                    order_id: rec.order_id.clone(),
                    provider_payment_id: rec.provider_payment_id.clone(),
                    amount,
                    currency: rec.currency,
                    ip,
                })
                .await?;
            let outcome = me.commit(rec, result, |r, now| r.record_refund(amount, now))?;
            Ok(Refunded { amount, outcome })
        })
        .await
    }

    pub async fn capture(
        self: &Arc<Self>,
        order_id: &str,
        amount: Option<Amount>,
        ip: Option<String>,
    ) -> Result<Outcome, AppError> {
        self.with_order(order_id, move |me, rec| async move {
            let amount = rec.plan_capture(amount)?;
            let result = me
                .gateways
                .get(&rec.provider)?
                .capture(&CaptureRequest {
                    order_id: rec.order_id.clone(),
                    provider_payment_id: rec.provider_payment_id.clone(),
                    amount: Some(amount),
                    currency: rec.currency,
                    ip,
                })
                .await?;
            me.commit(rec, result, |r, now| r.record_capture(amount, now))
        })
        .await
    }

    pub async fn cancel(self: &Arc<Self>, order_id: &str, ip: Option<String>) -> Result<Outcome, AppError> {
        self.with_order(order_id, move |me, rec| async move {
            rec.plan_cancel()?;
            let result = me
                .gateways
                .get(&rec.provider)?
                .cancel(&CancelRequest {
                    order_id: rec.order_id.clone(),
                    provider_payment_id: rec.provider_payment_id.clone(),
                    ip,
                })
                .await?;
            me.commit(rec, result, |r, now| r.record_cancel(now))
        })
        .await
    }

    /// Applies `change` (and queues its webhook) when the provider confirmed the
    /// operation; a refusal leaves the record as it was.
    fn commit(
        &self,
        rec: PaymentRecord,
        result: OperationResult,
        change: impl Fn(&mut PaymentRecord, u64) -> EventKind,
    ) -> Result<Outcome, AppError> {
        let payment = if result.success {
            let now = unix_now();
            let t = self.store.transition(&rec.order_id, &mut |r| Some(change(r, now)))?;
            t.map_or(rec, |t| t.record)
        } else {
            rec
        };
        Ok(Outcome { success: result.success, decline: result.decline, payment })
    }
}
