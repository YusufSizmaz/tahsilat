//! The two ways a provider reports a result: the shopper's browser coming back
//! (3D Secure callback) and a signed server-to-server notification.

use std::collections::BTreeMap;
use std::sync::Arc;

use tahsilat::{Callback, Completion, Error as GatewayError};

use super::error::AppError;
use super::service::{detached, Payments};
use crate::domain::payment::{PaymentRecord, ResultSource};

/// The browser's return, with the query string and form body already decoded.
pub struct CallbackRequest {
    pub provider: String,
    pub order_id: String,
    pub query: BTreeMap<String, String>,
    pub form: BTreeMap<String, String>,
}

pub enum CallbackOutcome {
    /// Send the shopper to the merchant.
    Redirect(String),
    UnknownProvider,
    NotFound,
    /// Not this order's callback, or its signature is bad.
    Invalid,
    /// The order's lock is held; the shopper should wait.
    Busy,
}

pub enum NotifyOutcome {
    /// Verified and stored (or already known): the provider may stop retrying.
    Acknowledged,
    /// The provider reports through the shopper's browser, not here.
    NoEndpoint,
    /// Verified, but this server has no such order. Not acknowledged: the
    /// provider keeps retrying, so nothing is lost while someone looks into it.
    UnknownOrder,
    /// Forged, malformed or unverifiable.
    Rejected,
}

/// How the detached completion ended.
enum Completed {
    Done(PaymentRecord),
    /// Couldn't confirm with the provider; the money may or may not have moved.
    Unconfirmed(PaymentRecord),
    Busy,
    Invalid,
}

impl Payments {
    /// The shopper's browser comes back from the bank / provider.
    pub async fn complete_callback(self: &Arc<Self>, req: CallbackRequest) -> Result<CallbackOutcome, AppError> {
        let CallbackRequest { provider, order_id, query, form } = req;
        let Some(gateway) = self.gateways.find(&provider).cloned() else {
            return Ok(CallbackOutcome::UnknownProvider);
        };
        let Some(rec) = self.find(&order_id)?.filter(|r| r.provider == provider) else {
            return Ok(CallbackOutcome::NotFound);
        };

        if gateway.completion() == Completion::ServerNotification {
            // The provider reports the result server-to-server; this is only the
            // shopper coming back, so it never changes the record.
            let failed = query.get("result").map(String::as_str) == Some("fail");
            return Ok(CallbackOutcome::Redirect(rec.notification_return_url(failed)));
        }

        let mut fields = query;
        fields.extend(form);
        let callback = Callback::new(fields);

        // Refuse callbacks for another order *before* any money can move.
        let claims = gateway.callback_claims(&callback);
        if !rec.accepts_callback(&claims, || self.vault.resume(&order_id).is_some()) {
            tracing::warn!(%order_id, %provider, claimed = ?claims.order_id, "callback does not belong to this order");
            return Ok(CallbackOutcome::Invalid);
        }
        if rec.is_final() {
            return Ok(CallbackOutcome::Redirect(rec.return_url()));
        }

        // The capture runs on its own task and keeps the order lock until the
        // result is stored, even if the shopper closes the tab meanwhile.
        let me = self.clone();
        let completed = detached(async move {
            let Some(_lock) = me.locks.try_lock(&order_id) else { return Ok(Completed::Busy) };
            let Some(rec) = me.find(&order_id)? else { return Ok(Completed::Invalid) };
            if rec.is_final() {
                return Ok(Completed::Done(rec));
            }
            let resume = me.vault.resume(&order_id);
            Ok::<_, AppError>(match gateway.complete_3ds_resumed(&callback, resume.as_ref()).await {
                Ok(payment) if payment.order_id != order_id => {
                    tracing::error!(%order_id, callback_order = %payment.order_id, "provider result names another order");
                    Completed::Invalid
                }
                Ok(payment) => {
                    Completed::Done(me.finish(&order_id, &payment, ResultSource::Callback)?.unwrap_or(rec))
                }
                Err(GatewayError::InvalidSignature(what)) => {
                    tracing::warn!(%order_id, provider = %rec.provider, what, "rejected a callback with a bad signature");
                    Completed::Invalid
                }
                Err(e) => {
                    tracing::error!(%order_id, provider = %rec.provider, error = %e, "could not complete 3D Secure");
                    Completed::Unconfirmed(rec)
                }
            })
        })
        .await??;

        Ok(match completed {
            Completed::Done(rec) => CallbackOutcome::Redirect(rec.return_url()),
            // Left pending: the reconciler (or GET ?refresh=true) settles it.
            Completed::Unconfirmed(rec) => CallbackOutcome::Redirect(rec.unconfirmed_return_url()),
            Completed::Busy => CallbackOutcome::Busy,
            Completed::Invalid => CallbackOutcome::Invalid,
        })
    }

    /// Server-to-server notification (PayTR "Bildirim URL").
    pub async fn notify(
        self: &Arc<Self>,
        provider: String,
        fields: BTreeMap<String, String>,
    ) -> Result<NotifyOutcome, AppError> {
        let Some(gateway) =
            self.gateways.find(&provider).filter(|g| g.completion() == Completion::ServerNotification).cloned()
        else {
            return Ok(NotifyOutcome::NoEndpoint);
        };
        let callback = Callback::new(fields);
        let me = self.clone();
        detached(async move {
            let payment = match gateway.complete_3ds(&callback).await {
                Ok(payment) => payment,
                Err(e) => {
                    tracing::warn!(error = %e, "rejected a notification");
                    return Ok(NotifyOutcome::Rejected);
                }
            };
            match me.find(&payment.order_id)? {
                Some(rec) if rec.provider == provider => {
                    me.finish(&payment.order_id, &payment, ResultSource::Notification)?;
                    Ok(NotifyOutcome::Acknowledged)
                }
                _ => {
                    tracing::error!(order_id = %payment.order_id, %provider, "verified notification for an unknown order");
                    Ok(NotifyOutcome::UnknownOrder)
                }
            }
        })
        .await?
    }
}
