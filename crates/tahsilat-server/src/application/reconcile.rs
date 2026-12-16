//! Background upkeep: expire unopened pages and settle payments whose result
//! never arrived (the shopper closed the tab, a callback was lost).

use std::sync::{Arc, Weak};
use std::time::Duration;

use super::error::AppError;
use super::service::Payments;
use crate::domain::unix_now;

/// A pending payment is checked with the provider once it is this old…
const RECONCILE_AFTER_SECS: u64 = 20 * 60;
/// …and again at most this often.
const RECONCILE_EVERY_SECS: u64 = 10 * 60;
/// Payments checked per round.
const BATCH: u32 = 20;

/// Every minute, until the last `Arc<Payments>` is gone.
pub fn spawn_maintenance(payments: Weak<Payments>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            let Some(payments) = payments.upgrade() else { break };
            payments.vault.sweep();
            payments.reconcile_stale().await;
        }
    });
}

impl Payments {
    async fn reconcile_stale(self: &Arc<Self>) {
        let now = unix_now();
        let due = self.store.stale_pending(
            now.saturating_sub(RECONCILE_AFTER_SECS),
            now.saturating_sub(RECONCILE_EVERY_SECS),
            BATCH,
        );
        match due {
            Ok(order_ids) => {
                for order_id in order_ids {
                    if let Err(e) = self.reconcile(&order_id).await {
                        tracing::warn!(%order_id, error = %e, "status check failed");
                    }
                }
            }
            Err(e) => tracing::warn!(error = %e, "could not list stale payments"),
        }
    }

    /// Asks the provider about one pending payment and settles it if the answer is final.
    async fn reconcile(&self, order_id: &str) -> Result<(), AppError> {
        self.store.mark_checked(order_id)?;
        let Some(_lock) = self.locks.try_lock(order_id) else { return Ok(()) };
        let Some(rec) = self.find(order_id)?.filter(|r| !r.is_final()) else { return Ok(()) };
        match self.settle_from_status(&rec).await {
            Ok(Some(status)) => {
                tracing::info!(%order_id, status = crate::domain::payment::status_name(status), "settled a pending payment from the provider's status");
                Ok(())
            }
            Ok(None) | Err(AppError::UnknownProvider(_) | AppError::Gateway(tahsilat::Error::Unsupported { .. })) => {
                Ok(())
            }
            Err(e) => Err(e),
        }
    }
}
