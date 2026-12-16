//! The composition root: the one place that knows which adapters implement
//! which ports.

use std::sync::Arc;

use crate::application::{spawn_maintenance, Payments, Ports};
use crate::config::Config;
use crate::http::AppState;
use crate::infrastructure::locks::MemoryLocks;
use crate::infrastructure::sqlite::SqliteStore;
use crate::infrastructure::vault::MemoryVault;
use crate::infrastructure::webhook;

impl AppState {
    /// Builds the providers, opens the database and, when running inside a
    /// tokio runtime, starts the webhook worker and the maintenance task.
    pub fn new(config: Config) -> Result<Arc<AppState>, String> {
        let gateways = config.build_gateways()?;
        let store = Arc::new(SqliteStore::open(config.database.as_deref(), config.webhook.is_some())?);
        let payments = Arc::new(Payments::new(
            gateways,
            Ports {
                store: store.clone(),
                vault: Arc::new(MemoryVault::default()),
                locks: Arc::new(MemoryLocks::default()),
            },
            &config.public_url,
            config.webhook.is_some(),
        ));
        if tokio::runtime::Handle::try_current().is_ok() {
            if let Some(webhook) = config.webhook {
                webhook::spawn_worker(Arc::downgrade(&store), webhook, store.wake());
            }
            spawn_maintenance(Arc::downgrade(&payments));
        }
        Ok(Arc::new(AppState { payments, api_keys: config.api_keys, demo: config.demo }))
    }
}
