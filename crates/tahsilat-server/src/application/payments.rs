//! Starting and reading payments.

use std::sync::Arc;

use serde::Deserialize;
use tahsilat::crypto::random_alphanumeric;
use tahsilat::{
    Amount, BasketItem, Card, Currency, Customer, HostedRequest, InstallmentInfo, InstallmentQuery, Locale,
    PaymentRequest, PaymentStatus,
};

use super::error::AppError;
use super::ports::{EventInfo, PaymentQuery};
use super::service::{detached, Payments};
use crate::domain::payment::{NewPayment, PaymentRecord, ResultSource, Violation};
use crate::domain::unix_now;

/// A request to start a payment. Deserialized straight from the API body: the
/// wire format and the command are the same thing.
#[derive(Deserialize)]
pub struct CreatePayment {
    pub provider: String,
    pub order_id: String,
    pub amount: Amount,
    #[serde(default)]
    pub currency: Currency,
    #[serde(default = "one")]
    pub installment: u8,
    /// Leave out to take the payment on the provider's hosted page instead
    /// (iyzico Checkout Form, PayTR iFrame): card data then never reaches you.
    #[serde(default)]
    pub card: Option<Card>,
    /// Hosted page only: highest installment count to offer.
    #[serde(default)]
    pub max_installment: Option<u8>,
    /// Only hold the amount (ön provizyon); capture it later with /capture.
    #[serde(default)]
    pub preauth: bool,
    pub customer: Customer,
    #[serde(default)]
    pub basket: Vec<BasketItem>,
    /// Where the shopper lands after paying; `?order_id=…&status=…` is appended.
    pub success_url: String,
    /// Defaults to `success_url`.
    #[serde(default)]
    pub failure_url: Option<String>,
    #[serde(default)]
    pub locale: Locale,
    /// Anything you want back in webhooks (cart id, customer id…). At most 4 KB.
    #[serde(default)]
    pub metadata: Option<serde_json::Value>,
}

fn one() -> u8 {
    1
}

/// Where to send the shopper to continue.
pub struct Created {
    pub order_id: String,
    pub redirect_url: String,
}

#[derive(Deserialize)]
pub struct ListPayments {
    #[serde(default)]
    pub status: Option<String>,
    /// `next_cursor` from the previous page.
    #[serde(default)]
    pub cursor: Option<String>,
    #[serde(default)]
    pub limit: Option<u32>,
}

pub struct PaymentPage {
    pub payments: Vec<PaymentRecord>,
    pub next_cursor: Option<String>,
}

/// How a payment is started: with card details (3D Secure) or on the provider's page.
enum Start {
    Card(PaymentRequest),
    Preauth(PaymentRequest),
    Hosted(HostedRequest),
}

impl Payments {
    pub async fn create(self: &Arc<Self>, cmd: CreatePayment) -> Result<Created, AppError> {
        let gateway = self.gateways.get(&cmd.provider)?.clone();
        tahsilat::validate_order_id(&cmd.order_id)?;
        let record = PaymentRecord::open(
            NewPayment {
                order_id: cmd.order_id.clone(),
                provider: cmd.provider.clone(),
                amount: cmd.amount,
                currency: cmd.currency,
                installment: cmd.installment,
                preauth: cmd.preauth,
                metadata: cmd.metadata,
                success_url: cmd.success_url,
                failure_url: cmd.failure_url,
            },
            unix_now(),
        )?;
        if cmd.preauth && cmd.card.is_none() {
            return Err(Violation::Invalid("preauth needs card details; hosted pages take sales only".into()).into());
        }
        if !self.store.insert(&record)? {
            return Err(AppError::DuplicateOrder(Box::new(self.record(&cmd.order_id)?)));
        }

        let callback_url = format!("{}/v1/callback/{}/{}", self.public_url, cmd.provider, cmd.order_id);
        let start = match cmd.card {
            Some(card) => {
                let req = PaymentRequest {
                    callback_url,
                    order_id: cmd.order_id.clone(),
                    amount: cmd.amount,
                    currency: cmd.currency,
                    installment: cmd.installment,
                    card,
                    customer: cmd.customer,
                    basket: cmd.basket,
                    locale: cmd.locale,
                };
                if cmd.preauth {
                    Start::Preauth(req)
                } else {
                    Start::Card(req)
                }
            }
            None => Start::Hosted(HostedRequest {
                order_id: cmd.order_id.clone(),
                amount: cmd.amount,
                currency: cmd.currency,
                max_installment: cmd.max_installment,
                customer: cmd.customer,
                basket: cmd.basket,
                callback_url,
                locale: cmd.locale,
            }),
        };

        // On its own task: the payment is reserved and the provider called, so a
        // dropped client must not leave the two halves out of step.
        let me = self.clone();
        let (order_id, amount, provider) = (cmd.order_id, cmd.amount, cmd.provider);
        let token = {
            let order_id = order_id.clone();
            detached(async move {
                let started = match &start {
                    Start::Card(req) => gateway.start_3ds(req).await,
                    Start::Preauth(req) => gateway.start_3ds_preauth(req).await,
                    Start::Hosted(req) => gateway.start_hosted(req).await,
                };
                let session = match started {
                    Ok(session) => session,
                    Err(e) => {
                        me.store.remove(&order_id)?;
                        tracing::warn!(%order_id, %provider, error = %e, "could not start 3D Secure");
                        return Err(AppError::from(e));
                    }
                };
                let token = random_alphanumeric(32);
                me.store.set_provider_payment_id(&order_id, session.provider_payment_id.clone())?;
                if let Some(resume) = session.resume.clone() {
                    me.vault.put_resume(&order_id, resume);
                }
                me.vault.put_page(&order_id, token.clone(), session.next_action.to_html());
                tracing::info!(%order_id, %provider, %amount, "3D Secure started");
                Ok(token)
            })
            .await??
        };
        let redirect_url = format!("{}/v1/3ds/{}?t={token}", self.public_url, order_id);
        Ok(Created { order_id, redirect_url })
    }

    /// The hand-off page to the bank, once, against its one-time token.
    pub fn open_page(&self, order_id: &str, token: &str) -> Option<String> {
        self.vault.take_page(order_id, token)
    }

    /// `refresh` asks the provider about a payment whose result never arrived.
    /// It only moves `pending` forward: finished payments are never rolled back
    /// by a provider's coarser status view.
    pub async fn get(self: &Arc<Self>, order_id: &str, refresh: bool) -> Result<PaymentRecord, AppError> {
        let rec = self.record(order_id)?;
        if !(refresh && !rec.is_final()) {
            return Ok(rec);
        }
        self.with_order(order_id, |me, rec| async move {
            if !rec.is_final() {
                me.settle_from_status(&rec).await?;
            }
            Ok(())
        })
        .await?;
        self.record(order_id)
    }

    /// Asks the provider for the payment's state and stores it if final.
    /// `Pending` (and anything else not final) proves nothing, so it is ignored.
    pub(super) async fn settle_from_status(&self, rec: &PaymentRecord) -> Result<Option<PaymentStatus>, AppError> {
        let gateway = self.gateways.get(&rec.provider)?;
        let payment = gateway
            .status(&tahsilat::StatusRequest {
                order_id: rec.order_id.clone(),
                provider_payment_id: rec.provider_payment_id.clone(),
            })
            .await?;
        if !matches!(payment.status, PaymentStatus::Approved | PaymentStatus::Authorized | PaymentStatus::Declined) {
            return Ok(None);
        }
        self.finish(&rec.order_id, &payment, ResultSource::Callback)?;
        Ok(Some(payment.status))
    }

    pub fn list(&self, q: ListPayments) -> Result<PaymentPage, AppError> {
        let limit = q.limit.unwrap_or(50).clamp(1, 200);
        let after = q.cursor.as_deref().map(parse_cursor).transpose()?;
        let payments = self.store.list(&PaymentQuery { status: q.status.as_deref(), after, limit })?;
        let next_cursor = (payments.len() == limit as usize)
            .then(|| payments.last().map(|p| format!("{}.{}", p.created_at, p.order_id)))
            .flatten();
        Ok(PaymentPage { payments, next_cursor })
    }

    pub fn events(&self, order_id: &str) -> Result<Vec<EventInfo>, AppError> {
        self.record(order_id)?;
        Ok(self.store.events_for(order_id)?)
    }

    pub fn resend_event(&self, event_id: &str) -> Result<(), AppError> {
        if !self.webhooks_enabled {
            return Err(AppError::WebhooksDisabled);
        }
        if !self.store.resend_event(event_id)? {
            return Err(AppError::EventNotFound(event_id.to_string()));
        }
        Ok(())
    }

    pub async fn installments(&self, provider: &str, bin: String, amount: Amount) -> Result<InstallmentInfo, AppError> {
        Ok(self.gateways.get(provider)?.installments(&InstallmentQuery { bin, amount }).await?)
    }
}

/// The cursor is `{created_at}.{order_id}`; order ids never contain a dot.
fn parse_cursor(cursor: &str) -> Result<(u64, &str), AppError> {
    cursor
        .split_once('.')
        .and_then(|(at, id)| Some((at.parse::<u64>().ok()?, id)))
        .ok_or_else(|| Violation::Invalid("invalid cursor".into()).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursors_name_a_timestamp_and_an_order() {
        assert_eq!(parse_cursor("102.C").unwrap(), (102, "C"));
        assert!(parse_cursor("nonsense").is_err());
        assert!(parse_cursor("x.C").is_err());
    }
}
