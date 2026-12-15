//! In-memory payment records. One process, no external database: enough for a
//! single instance; the `Store` API is the seam for Redis or Postgres later.

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tahsilat::{Amount, Currency, Decline, Payment, PaymentStatus};
use tokio::sync::RwLock;

#[derive(Clone, Debug, Serialize)]
pub struct PaymentRecord {
    pub order_id: String,
    pub provider: String,
    pub status: PaymentStatus,
    pub amount: Amount,
    pub currency: Currency,
    pub installment: u8,
    /// What the shopper actually paid, when the provider reports it (installment interest included).
    pub paid_amount: Option<Amount>,
    pub refunded_amount: Amount,
    pub provider_payment_id: Option<String>,
    pub auth_code: Option<String>,
    pub host_reference: Option<String>,
    pub decline: Option<Decline>,
    pub success_url: String,
    pub failure_url: String,
    pub created_at: u64,
    pub updated_at: u64,
    /// The 3D Secure page, served once at `/v1/3ds/{order_id}?t={token}`.
    #[serde(skip)]
    pub pending_page: Option<PendingPage>,
}

#[derive(Clone, Debug)]
pub struct PendingPage {
    pub token: String,
    pub html: String,
}

impl PaymentRecord {
    pub fn is_final(&self) -> bool {
        self.status != PaymentStatus::Pending
    }

    pub fn apply(&mut self, p: &Payment) {
        self.status = p.status;
        self.paid_amount = p.amount.or(self.paid_amount);
        self.provider_payment_id = p.provider_payment_id.clone().or_else(|| self.provider_payment_id.take());
        self.auth_code = p.auth_code.clone().or_else(|| self.auth_code.take());
        self.host_reference = p.host_reference.clone().or_else(|| self.host_reference.take());
        self.decline = p.decline.clone();
        self.updated_at = now();
    }

    /// Where to send the shopper's browser, with the outcome in the query.
    pub fn return_url(&self) -> String {
        let base = if self.status == PaymentStatus::Declined { &self.failure_url } else { &self.success_url };
        match url::Url::parse(base) {
            Ok(mut u) => {
                u.query_pairs_mut()
                    .append_pair("order_id", &self.order_id)
                    .append_pair("status", status_str(self.status));
                u.to_string()
            }
            Err(_) => base.clone(),
        }
    }
}

pub fn status_str(s: PaymentStatus) -> &'static str {
    match s {
        PaymentStatus::Approved => "approved",
        PaymentStatus::Declined => "declined",
        PaymentStatus::Pending => "pending",
        PaymentStatus::Refunded => "refunded",
        PaymentStatus::PartiallyRefunded => "partially_refunded",
        PaymentStatus::Cancelled => "cancelled",
    }
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default()
}

#[derive(Default)]
pub struct Store {
    records: RwLock<HashMap<String, PaymentRecord>>,
}

impl Store {
    /// Inserts a new record; `false` if the order id is taken.
    pub async fn insert(&self, record: PaymentRecord) -> bool {
        let mut map = self.records.write().await;
        if map.contains_key(&record.order_id) {
            return false;
        }
        map.insert(record.order_id.clone(), record);
        true
    }

    pub async fn get(&self, order_id: &str) -> Option<PaymentRecord> {
        self.records.read().await.get(order_id).cloned()
    }

    pub async fn remove(&self, order_id: &str) {
        self.records.write().await.remove(order_id);
    }

    /// Runs `f` on the record under the write lock and returns its result.
    pub async fn update<T>(&self, order_id: &str, f: impl FnOnce(&mut PaymentRecord) -> T) -> Option<T> {
        self.records.write().await.get_mut(order_id).map(f)
    }

    /// Hands out the 3D Secure page once.
    pub async fn take_page(&self, order_id: &str, token: &str) -> Option<String> {
        let mut map = self.records.write().await;
        let record = map.get_mut(order_id)?;
        match &record.pending_page {
            Some(p) if tahsilat::crypto::ct_eq(&p.token, token) => record.pending_page.take().map(|p| p.html),
            _ => None,
        }
    }
}
