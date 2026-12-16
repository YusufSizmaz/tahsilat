use std::future::Future;
use std::sync::Arc;

use tahsilat::Payment;

use super::error::AppError;
use super::gateways::Gateways;
use super::ports::{OrderLocks, PaymentStore, SessionVault};
use crate::domain::payment::{status_name, PaymentRecord, ResultSource};
use crate::domain::unix_now;

/// The adapters the use cases run on.
pub struct Ports {
    pub store: Arc<dyn PaymentStore>,
    pub vault: Arc<dyn SessionVault>,
    pub locks: Arc<dyn OrderLocks>,
}

/// Every use case of the server. The use cases live in sibling modules; this
/// file holds what they share: lookup, the per-order lock and the one place a
/// provider result is stored.
pub struct Payments {
    pub(super) gateways: Gateways,
    pub(super) store: Arc<dyn PaymentStore>,
    pub(super) vault: Arc<dyn SessionVault>,
    pub(super) locks: Arc<dyn OrderLocks>,
    /// Where shoppers' browsers and providers reach this server, without a trailing `/`.
    pub(super) public_url: String,
    pub(super) webhooks_enabled: bool,
}

impl Payments {
    pub fn new(gateways: Gateways, ports: Ports, public_url: &str, webhooks_enabled: bool) -> Self {
        Payments {
            gateways,
            store: ports.store,
            vault: ports.vault,
            locks: ports.locks,
            public_url: public_url.trim_end_matches('/').to_string(),
            webhooks_enabled,
        }
    }

    pub fn gateways(&self) -> &Gateways {
        &self.gateways
    }

    pub fn is_ready(&self) -> bool {
        self.store.ping()
    }

    pub fn find(&self, order_id: &str) -> Result<Option<PaymentRecord>, AppError> {
        Ok(self.store.get(order_id)?)
    }

    pub(super) fn record(&self, order_id: &str) -> Result<PaymentRecord, AppError> {
        self.find(order_id)?.ok_or_else(|| AppError::PaymentNotFound(order_id.to_string()))
    }

    /// Stores a provider result once and queues its webhook in the same
    /// transaction. Returns the record afterwards; `None` if the order is unknown.
    pub(super) fn finish(
        &self,
        order_id: &str,
        payment: &Payment,
        source: ResultSource,
    ) -> Result<Option<PaymentRecord>, AppError> {
        let now = unix_now();
        let Some(t) = self.store.transition(order_id, &mut |r| r.settle(payment, source, now))? else {
            return Ok(None);
        };
        if t.changed {
            self.vault.forget(order_id);
            tracing::info!(%order_id, status = status_name(t.record.status), "payment finished");
        }
        Ok(Some(t.record))
    }

    /// Runs one operation on an order, alone. The order must exist (404 before
    /// "busy"); the record is read again under the lock, so nothing else can
    /// change it until `op` is done.
    ///
    /// `op` runs on its own task: a client that disconnects halfway can't
    /// abandon a capture or refund between "money moved" and "result stored".
    pub(super) async fn with_order<T, Fut>(
        self: &Arc<Self>,
        order_id: &str,
        op: impl FnOnce(Arc<Payments>, PaymentRecord) -> Fut + Send + 'static,
    ) -> Result<T, AppError>
    where
        T: Send + 'static,
        Fut: Future<Output = Result<T, AppError>> + Send,
    {
        self.record(order_id)?;
        let me = self.clone();
        let order_id = order_id.to_string();
        detached(async move {
            let _lock = me.locks.try_lock(&order_id).ok_or(AppError::OperationInProgress)?;
            let rec = me.record(&order_id)?;
            op(me, rec).await
        })
        .await?
    }
}

/// Runs `fut` on its own task, so it finishes even if the caller is dropped.
pub(super) async fn detached<T: Send + 'static>(fut: impl Future<Output = T> + Send + 'static) -> Result<T, AppError> {
    tokio::spawn(fut).await.map_err(|e| {
        tracing::error!(error = %e, "operation task failed");
        AppError::Internal
    })
}
