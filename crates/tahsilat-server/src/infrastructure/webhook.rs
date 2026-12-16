//! Signed webhooks to the merchant, delivered from the outbox in the store.
//!
//! Header: `Tahsilat-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<body>")>`.
//! Verify it, reject timestamps older than a few minutes, and de-duplicate on `id`.
//!
//! Events are written in the same database transaction as the payment change,
//! so a crash or restart never loses one: the worker picks up whatever is due.

use std::sync::{Arc, Weak};
use std::time::Duration;

use tahsilat::crypto::hmac_sha256_hex;

use super::sqlite::SqliteStore;
use crate::config::WebhookConfig;
use crate::domain::unix_now;

/// Seconds to wait after delivery attempt N fails; after the last one we stop.
pub const WEBHOOK_BACKOFF: [u64; 6] = [1, 5, 25, 120, 600, 3600];

pub fn signature_header(secret: &str, timestamp: u64, body: &str) -> String {
    format!("t={timestamp},v1={}", hmac_sha256_hex(secret, &format!("{timestamp}.{body}")))
}

/// Delivers due events until the store is dropped.
pub fn spawn_worker(store: Weak<SqliteStore>, config: WebhookConfig, wake: Arc<tokio::sync::Notify>) {
    let http = reqwest::Client::builder().timeout(Duration::from_secs(10)).build().expect("static client config");
    tokio::spawn(async move {
        loop {
            {
                let Some(store) = store.upgrade() else { break };
                for event in store.due_events(unix_now(), 20) {
                    let sig = signature_header(&config.secret, unix_now(), &event.body);
                    let result = http
                        .post(&config.url)
                        .header("Content-Type", "application/json")
                        .header("Tahsilat-Signature", sig)
                        .header("Tahsilat-Event-Id", &event.id)
                        .body(event.body.clone())
                        .send()
                        .await;
                    let error = match result {
                        Ok(r) if r.status().is_success() => None,
                        Ok(r) => Some(format!("HTTP {}", r.status())),
                        Err(e) => Some(e.to_string()),
                    };
                    match error {
                        None => {
                            tracing::info!(event = %event.id, kind = %event.kind, "webhook delivered");
                            store.event_delivered(&event.id);
                        }
                        Some(e) => {
                            tracing::warn!(event = %event.id, kind = %event.kind, attempt = event.attempts + 1, error = %e, "webhook failed");
                            store.event_failed(&event.id, event.attempts, &e);
                        }
                    }
                }
            }
            tokio::select! {
                _ = wake.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    #[test]
    fn signature_format() {
        let h = super::signature_header("whsec", 1_700_000_000, "{}");
        assert!(h.starts_with("t=1700000000,v1="));
        assert_eq!(h.len(), "t=1700000000,v1=".len() + 64);
    }
}
