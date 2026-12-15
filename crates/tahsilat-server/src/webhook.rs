//! Signed webhooks to the merchant.
//!
//! Header: `Tahsilat-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256(secret, "<t>.<body>")>`.
//! Verify it, reject timestamps older than a few minutes, and de-duplicate on `id`.

use std::time::Duration;

use serde::Serialize;
use tahsilat::crypto::{hmac_sha256_hex, random_alphanumeric};

use crate::config::WebhookConfig;
use crate::store::{now, PaymentRecord};

#[derive(Debug, Serialize)]
pub struct Event<'a> {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: &'a str,
    pub created_at: u64,
    pub data: &'a PaymentRecord,
}

pub fn signature_header(secret: &str, timestamp: u64, body: &str) -> String {
    format!("t={timestamp},v1={}", hmac_sha256_hex(secret, &format!("{timestamp}.{body}")))
}

#[derive(Clone)]
pub struct Webhooks {
    config: Option<std::sync::Arc<WebhookConfig>>,
    http: reqwest::Client,
}

impl Webhooks {
    pub fn new(config: Option<WebhookConfig>) -> Self {
        let http = reqwest::Client::builder().timeout(Duration::from_secs(10)).build().expect("static client config");
        Webhooks { config: config.map(std::sync::Arc::new), http }
    }

    /// Sends in the background, retrying with backoff (1s, 5s, 25s, 2m, 10m).
    pub fn send(&self, kind: &str, record: &PaymentRecord) {
        let Some(config) = self.config.clone() else { return };
        let event = Event { id: format!("evt_{}", random_alphanumeric(24)), kind, created_at: now(), data: record };
        let body = serde_json::to_string(&event).expect("events serialize");
        let http = self.http.clone();
        let (id, kind) = (event.id.clone(), kind.to_string());
        tokio::spawn(async move {
            for (attempt, wait) in [0u64, 1, 5, 25, 120, 600].into_iter().enumerate() {
                tokio::time::sleep(Duration::from_secs(wait)).await;
                let sig = signature_header(&config.secret, now(), &body);
                let result = http
                    .post(&config.url)
                    .header("Content-Type", "application/json")
                    .header("Tahsilat-Signature", sig)
                    .header("Tahsilat-Event-Id", &id)
                    .body(body.clone())
                    .send()
                    .await;
                match result {
                    Ok(r) if r.status().is_success() => {
                        tracing::info!(event = %id, %kind, attempt, "webhook delivered");
                        return;
                    }
                    Ok(r) => tracing::warn!(event = %id, %kind, attempt, status = %r.status(), "webhook rejected"),
                    Err(e) => tracing::warn!(event = %id, %kind, attempt, error = %e, "webhook failed"),
                }
            }
            tracing::error!(event = %id, %kind, "webhook gave up after retries");
        });
    }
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
