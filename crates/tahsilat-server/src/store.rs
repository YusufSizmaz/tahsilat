//! In-memory payment records. One process, no external database: enough for a
//! single instance; the `Store` API is the seam for Redis or Postgres later.

use std::collections::{HashMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tahsilat::{Amount, Currency, Decline, Payment, PaymentStatus};
use tokio::sync::RwLock;
use zeroize::Zeroize;

/// How long a 3D Secure hand-off page (which may contain card fields) lives.
pub const PAGE_TTL_SECS: u64 = 15 * 60;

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
}

/// The 3D Secure page for one order. Kept apart from [`PaymentRecord`] so it is
/// never cloned, printed or serialized, and wiped from memory when dropped.
pub struct PendingPage {
    pub token: String,
    pub html: String,
    pub expires_at: u64,
}

impl std::fmt::Debug for PendingPage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingPage").field("expires_at", &self.expires_at).finish_non_exhaustive()
    }
}

impl Drop for PendingPage {
    fn drop(&mut self) {
        self.html.zeroize();
        self.token.zeroize();
    }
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

    /// Where to send the shopper's browser, with `status` in the query.
    pub fn return_url_with(&self, status: PaymentStatus) -> String {
        let base = if status == PaymentStatus::Declined { &self.failure_url } else { &self.success_url };
        match url::Url::parse(base) {
            Ok(mut u) => {
                u.query_pairs_mut().append_pair("order_id", &self.order_id).append_pair("status", status_str(status));
                u.to_string()
            }
            Err(_) => base.clone(),
        }
    }

    pub fn return_url(&self) -> String {
        self.return_url_with(self.status)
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
    pages: RwLock<HashMap<String, PendingPage>>,
    busy: std::sync::Mutex<HashSet<String>>,
}

/// Held while an operation that talks to the provider runs for an order.
pub struct OrderLock<'a> {
    store: &'a Store,
    order_id: String,
}

impl Drop for OrderLock<'_> {
    fn drop(&mut self) {
        self.store.busy.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.order_id);
    }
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
        self.pages.write().await.remove(order_id);
    }

    /// Runs `f` on the record under the write lock and returns its result.
    pub async fn update<T>(&self, order_id: &str, f: impl FnOnce(&mut PaymentRecord) -> T) -> Option<T> {
        self.records.write().await.get_mut(order_id).map(f)
    }

    /// One provider operation per order at a time (capture, refund, cancel,
    /// refresh). `None` if another one is running.
    pub fn try_lock(&self, order_id: &str) -> Option<OrderLock<'_>> {
        let mut busy = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        busy.insert(order_id.to_string()).then(|| OrderLock { store: self, order_id: order_id.to_string() })
    }

    pub async fn put_page(&self, order_id: &str, token: String, html: String) {
        self.pages
            .write()
            .await
            .insert(order_id.to_string(), PendingPage { token, html, expires_at: now() + PAGE_TTL_SECS });
    }

    /// Hands out the 3D Secure page once, if the token matches and it hasn't expired.
    pub async fn take_page(&self, order_id: &str, token: &str) -> Option<String> {
        let mut pages = self.pages.write().await;
        let page = pages.get(order_id)?;
        if !tahsilat::crypto::ct_eq(&page.token, token) {
            return None;
        }
        let page = pages.remove(order_id)?;
        (page.expires_at > now()).then(|| page.html.clone())
    }

    pub async fn drop_page(&self, order_id: &str) {
        self.pages.write().await.remove(order_id);
    }

    /// Drops expired pages so unopened card data doesn't stay in memory.
    pub async fn sweep_pages(&self) {
        let t = now();
        self.pages.write().await.retain(|_, p| p.expires_at > t);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pages_are_one_time_and_expire() {
        let store = Store::default();
        store.put_page("A", "tok".into(), "<html/>".into()).await;
        assert_eq!(store.take_page("A", "wrong").await, None);
        assert_eq!(store.take_page("A", "tok").await.as_deref(), Some("<html/>"));
        assert_eq!(store.take_page("A", "tok").await, None);

        store.put_page("B", "tok".into(), "card fields".into()).await;
        store.pages.write().await.get_mut("B").unwrap().expires_at = 0;
        assert_eq!(format!("{:?}", store.pages.read().await["B"]), "PendingPage { expires_at: 0, .. }");
        store.sweep_pages().await;
        assert!(store.pages.read().await.is_empty());
    }

    #[test]
    fn order_lock_is_exclusive_and_released_on_drop() {
        let store = Store::default();
        let lock = store.try_lock("A").unwrap();
        assert!(store.try_lock("A").is_none());
        assert!(store.try_lock("B").is_some());
        drop(lock);
        assert!(store.try_lock("A").is_some());
    }
}
