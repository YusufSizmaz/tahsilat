//! Payment records and the webhook outbox, in SQLite.
//!
//! With `database` set in the config, records survive restarts and a webhook
//! that couldn't be delivered is retried after the restart too. Without it the
//! same code runs on an in-memory database (demo, tests).
//!
//! 3D Secure hand-off pages are deliberately **not** stored here: they can
//! contain card fields, so they live only in memory, expire, and are zeroized.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use tahsilat::{Amount, Currency, Decline, Payment, PaymentStatus, ResumeState};
use tokio::sync::{Notify, RwLock};
use zeroize::Zeroize;

/// How long a 3D Secure hand-off page (which may contain card fields) lives.
pub const PAGE_TTL_SECS: u64 = 15 * 60;

/// Seconds to wait after delivery attempt N fails; after the last one we stop.
pub const WEBHOOK_BACKOFF: [u64; 6] = [1, 5, 25, 120, 600, 3600];

#[derive(Clone, Debug, Serialize, Deserialize)]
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
    /// Started as a pre-authorization: success means `authorized`, not `approved`,
    /// whatever a provider's status view calls it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub preauth: bool,
    /// For a pre-authorization captured for less than `amount`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captured_amount: Option<Amount>,
    pub provider_payment_id: Option<String>,
    pub auth_code: Option<String>,
    pub host_reference: Option<String>,
    pub decline: Option<Decline>,
    /// Free-form data the merchant attached at creation; echoed in webhooks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_json::Value>,
    pub success_url: String,
    pub failure_url: String,
    pub created_at: u64,
    pub updated_at: u64,
}

/// The 3D Secure page for one order. Kept apart from [`PaymentRecord`] so it is
/// never cloned, printed or stored, and wiped from memory when dropped.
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
        self.status = match p.status {
            PaymentStatus::Approved if self.preauth => PaymentStatus::Authorized,
            other => other,
        };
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
        PaymentStatus::Authorized => "authorized",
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

/// A webhook event as listed by the API.
#[derive(Clone, Debug, Serialize)]
pub struct EventInfo {
    pub id: String,
    pub order_id: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub created_at: u64,
    pub attempts: u32,
    /// `delivered`, `pending` (will be retried) or `failed` (gave up; resend it).
    pub state: &'static str,
    pub delivered_at: Option<u64>,
    pub last_error: Option<String>,
}

/// An event waiting for delivery.
pub struct DueEvent {
    pub id: String,
    pub kind: String,
    pub body: String,
    pub attempts: u32,
}

pub struct Store {
    db: Mutex<Connection>,
    pages: RwLock<HashMap<String, PendingPage>>,
    /// Provider state between start and completion (may hold card fields). Memory only.
    resume: RwLock<HashMap<String, (ResumeState, u64)>>,
    busy: Mutex<HashSet<String>>,
    events_enabled: bool,
    /// Woken when an event is queued, so delivery starts at once.
    pub(crate) wake: Arc<Notify>,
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

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS payments (
    order_id   TEXT PRIMARY KEY,
    provider   TEXT NOT NULL,
    status     TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    checked_at INTEGER NOT NULL DEFAULT 0,
    data       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS payments_status ON payments (status, created_at);
CREATE TABLE IF NOT EXISTS events (
    id           TEXT PRIMARY KEY,
    order_id     TEXT NOT NULL,
    type         TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    body         TEXT NOT NULL,
    attempts     INTEGER NOT NULL DEFAULT 0,
    next_at      INTEGER,
    delivered_at INTEGER,
    last_error   TEXT
);
CREATE INDEX IF NOT EXISTS events_due ON events (next_at) WHERE next_at IS NOT NULL;
CREATE INDEX IF NOT EXISTS events_order ON events (order_id);
";

fn db_err(e: rusqlite::Error) -> String {
    format!("database: {e}")
}

impl Store {
    /// Opens (or creates) the database at `path`; `None` keeps everything in memory.
    pub fn open(path: Option<&str>, events_enabled: bool) -> Result<Store, String> {
        let conn = match path {
            Some(p) => Connection::open(p).map_err(|e| format!("cannot open database {p}: {e}"))?,
            None => Connection::open_in_memory().map_err(db_err)?,
        };
        conn.pragma_update(None, "journal_mode", "WAL").map_err(db_err)?;
        // A payment result must survive a power cut once we've told anyone about it.
        conn.pragma_update(None, "synchronous", "FULL").map_err(db_err)?;
        conn.busy_timeout(std::time::Duration::from_secs(5)).map_err(db_err)?;
        conn.execute_batch(SCHEMA).map_err(db_err)?;
        Ok(Store {
            db: Mutex::new(conn),
            pages: RwLock::default(),
            resume: RwLock::default(),
            busy: Mutex::default(),
            events_enabled,
            wake: Arc::new(Notify::new()),
        })
    }

    pub fn in_memory() -> Store {
        Store::open(None, false).expect("in-memory sqlite")
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.db.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn read(conn: &Connection, order_id: &str) -> Option<PaymentRecord> {
        let data: Option<String> = conn
            .query_row("SELECT data FROM payments WHERE order_id = ?1", [order_id], |r| r.get(0))
            .optional()
            .unwrap_or_else(|e| panic!("database read failed: {e}"));
        data.map(|d| serde_json::from_str(&d).expect("stored records deserialize"))
    }

    fn write(conn: &Connection, r: &PaymentRecord) {
        conn.execute(
            "UPDATE payments SET status = ?2, updated_at = ?3, data = ?4 WHERE order_id = ?1",
            params![
                r.order_id,
                status_str(r.status),
                r.updated_at,
                serde_json::to_string(r).expect("records serialize")
            ],
        )
        .unwrap_or_else(|e| panic!("database write failed: {e}"));
    }

    /// Inserts a new record; `false` if the order id is taken.
    pub async fn insert(&self, record: PaymentRecord) -> bool {
        let conn = self.conn();
        conn.execute(
            "INSERT OR IGNORE INTO payments (order_id, provider, status, created_at, updated_at, data)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                record.order_id,
                record.provider,
                status_str(record.status),
                record.created_at,
                record.updated_at,
                serde_json::to_string(&record).expect("records serialize")
            ],
        )
        .unwrap_or_else(|e| panic!("database write failed: {e}"))
            == 1
    }

    pub async fn get(&self, order_id: &str) -> Option<PaymentRecord> {
        Self::read(&self.conn(), order_id)
    }

    /// Newest first. `before` is a `created_at` cursor for paging.
    /// Newest first. `after` is the `(created_at, order_id)` of the last record
    /// of the previous page, so records sharing a second are never skipped.
    pub async fn list(&self, status: Option<&str>, after: Option<(u64, &str)>, limit: u32) -> Vec<PaymentRecord> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare(
                "SELECT data FROM payments
                 WHERE (?1 IS NULL OR status = ?1)
                   AND (?2 IS NULL OR created_at < ?2 OR (created_at = ?2 AND order_id < ?3))
                 ORDER BY created_at DESC, order_id DESC LIMIT ?4",
            )
            .expect("static sql");
        let (at, id) = after.map_or((None, ""), |(at, id)| (Some(at), id));
        stmt.query_map(params![status, at, id, limit], |r| r.get::<_, String>(0))
            .and_then(|rows| rows.collect::<Result<Vec<_>, _>>())
            .unwrap_or_else(|e| panic!("database read failed: {e}"))
            .iter()
            .map(|d| serde_json::from_str(d).expect("stored records deserialize"))
            .collect()
    }

    pub async fn remove(&self, order_id: &str) {
        self.conn().execute("DELETE FROM payments WHERE order_id = ?1", [order_id]).ok();
        self.pages.write().await.remove(order_id);
    }

    /// Runs `f` on the record and stores the result.
    pub async fn update<T>(&self, order_id: &str, f: impl FnOnce(&mut PaymentRecord) -> T) -> Option<T> {
        let conn = self.conn();
        let mut record = Self::read(&conn, order_id)?;
        let out = f(&mut record);
        Self::write(&conn, &record);
        Some(out)
    }

    /// Changes a record and queues its webhook in one transaction. `f` returns
    /// the event type when it changed something, `None` to leave the record as is.
    /// Returns the record after the change and whether it changed.
    pub async fn transition(
        &self,
        order_id: &str,
        f: impl FnOnce(&mut PaymentRecord) -> Option<&'static str>,
    ) -> Option<(PaymentRecord, bool)> {
        let mut conn = self.conn();
        let tx = conn.transaction().unwrap_or_else(|e| panic!("database: {e}"));
        let mut record = Self::read(&tx, order_id)?;
        let Some(kind) = f(&mut record) else { return Some((record, false)) };
        Self::write(&tx, &record);
        if self.events_enabled {
            let id = format!("evt_{}", tahsilat::crypto::random_alphanumeric(24));
            let created = now();
            let body = serde_json::json!({ "id": id, "type": kind, "created_at": created, "data": record });
            tx.execute(
                "INSERT INTO events (id, order_id, type, created_at, body, next_at) VALUES (?1, ?2, ?3, ?4, ?5, ?4)",
                params![id, order_id, kind, created, body.to_string()],
            )
            .unwrap_or_else(|e| panic!("database write failed: {e}"));
        }
        tx.commit().unwrap_or_else(|e| panic!("database commit failed: {e}"));
        drop(conn);
        self.wake.notify_one();
        Some((record, true))
    }

    /// Pending payments created before `created_before` that nobody checked since `checked_before`.
    pub async fn stale_pending(&self, created_before: u64, checked_before: u64, limit: u32) -> Vec<String> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare(
                "SELECT order_id FROM payments WHERE status = 'pending' AND created_at < ?1 AND checked_at < ?2
                 ORDER BY checked_at, created_at LIMIT ?3",
            )
            .expect("static sql");
        stmt.query_map(params![created_before, checked_before, limit], |r| r.get(0))
            .and_then(|rows| rows.collect::<Result<Vec<String>, _>>())
            .unwrap_or_default()
    }

    pub async fn mark_checked(&self, order_id: &str) {
        self.conn().execute("UPDATE payments SET checked_at = ?2 WHERE order_id = ?1", params![order_id, now()]).ok();
    }

    // ---------------------------------------------------------------- webhook outbox

    pub async fn due_events(&self, at: u64, limit: u32) -> Vec<DueEvent> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare(
                "SELECT id, type, body, attempts FROM events WHERE next_at IS NOT NULL AND next_at <= ?1
                 ORDER BY next_at LIMIT ?2",
            )
            .expect("static sql");
        stmt.query_map(params![at, limit], |r| {
            Ok(DueEvent { id: r.get(0)?, kind: r.get(1)?, body: r.get(2)?, attempts: r.get(3)? })
        })
        .and_then(|rows| rows.collect())
        .unwrap_or_default()
    }

    pub async fn event_delivered(&self, id: &str) {
        self.conn()
            .execute(
                "UPDATE events SET attempts = attempts + 1, next_at = NULL, delivered_at = ?2, last_error = NULL
                 WHERE id = ?1",
                params![id, now()],
            )
            .ok();
    }

    /// Records a failed attempt and schedules the next one (or gives up).
    pub async fn event_failed(&self, id: &str, attempts_before: u32, error: &str) {
        let next = WEBHOOK_BACKOFF.get(attempts_before as usize).map(|wait| now() + wait);
        self.conn()
            .execute(
                "UPDATE events SET attempts = attempts + 1, next_at = ?2, last_error = ?3 WHERE id = ?1",
                params![id, next, error],
            )
            .ok();
    }

    pub async fn events_for(&self, order_id: &str) -> Vec<EventInfo> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare(
                "SELECT id, order_id, type, created_at, attempts, next_at, delivered_at, last_error
                 FROM events WHERE order_id = ?1 ORDER BY created_at, rowid",
            )
            .expect("static sql");
        stmt.query_map([order_id], |r| {
            let next_at: Option<u64> = r.get(5)?;
            let delivered_at: Option<u64> = r.get(6)?;
            Ok(EventInfo {
                id: r.get(0)?,
                order_id: r.get(1)?,
                kind: r.get(2)?,
                created_at: r.get(3)?,
                attempts: r.get(4)?,
                state: match (delivered_at, next_at) {
                    (Some(_), _) => "delivered",
                    (None, Some(_)) => "pending",
                    (None, None) => "failed",
                },
                delivered_at,
                last_error: r.get(7)?,
            })
        })
        .and_then(|rows| rows.collect())
        .unwrap_or_default()
    }

    /// Queues an event again (also a delivered one). `false` if there is no such event.
    pub async fn resend_event(&self, id: &str) -> bool {
        let changed = self
            .conn()
            .execute(
                "UPDATE events SET attempts = 0, next_at = ?2, delivered_at = NULL WHERE id = ?1",
                params![id, now()],
            )
            .unwrap_or(0);
        self.wake.notify_one();
        changed == 1
    }

    // ---------------------------------------------------------------- order locks

    /// One provider operation per order at a time (capture, refund, cancel,
    /// refresh). `None` if another one is running.
    pub fn try_lock(&self, order_id: &str) -> Option<OrderLock<'_>> {
        let mut busy = self.busy.lock().unwrap_or_else(|e| e.into_inner());
        busy.insert(order_id.to_string()).then(|| OrderLock { store: self, order_id: order_id.to_string() })
    }

    // ---------------------------------------------------------------- 3D Secure pages (memory only)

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

    /// Forgets everything held in memory for a finished order.
    pub async fn drop_page(&self, order_id: &str) {
        self.pages.write().await.remove(order_id);
        self.resume.write().await.remove(order_id);
    }

    pub async fn put_resume(&self, order_id: &str, state: ResumeState) {
        // Same lifetime as the page plus time for the shopper at the bank.
        self.resume.write().await.insert(order_id.to_string(), (state, now() + 2 * PAGE_TTL_SECS));
    }

    pub async fn get_resume(&self, order_id: &str) -> Option<ResumeState> {
        self.resume.read().await.get(order_id).filter(|(_, exp)| *exp > now()).map(|(s, _)| s.clone())
    }

    /// Drops expired pages and resume state so unused card data doesn't stay in memory.
    pub async fn sweep_pages(&self) {
        let t = now();
        self.pages.write().await.retain(|_, p| p.expires_at > t);
        self.resume.write().await.retain(|_, (_, exp)| *exp > t);
    }

    /// For readiness checks.
    pub fn ping(&self) -> bool {
        self.conn().query_row("SELECT 1", [], |r| r.get::<_, i64>(0)).is_ok()
    }
}

impl Default for Store {
    fn default() -> Self {
        Store::in_memory()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(order_id: &str) -> PaymentRecord {
        PaymentRecord {
            order_id: order_id.into(),
            provider: "mock".into(),
            status: PaymentStatus::Pending,
            amount: Amount::from_minor(100),
            currency: Currency::Try,
            installment: 1,
            paid_amount: None,
            refunded_amount: Amount::ZERO,
            preauth: false,
            captured_amount: None,
            provider_payment_id: None,
            auth_code: None,
            host_reference: None,
            decline: None,
            metadata: None,
            success_url: "https://shop.example/ok".into(),
            failure_url: "https://shop.example/fail".into(),
            created_at: 10,
            updated_at: 10,
        }
    }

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

    #[tokio::test]
    async fn records_and_events_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("tahsilat-test-{}", tahsilat::crypto::random_alphanumeric(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.db");
        let path = path.to_str().unwrap();
        {
            let store = Store::open(Some(path), true).unwrap();
            assert!(store.insert(record("A")).await);
            assert!(!store.insert(record("A")).await, "order ids are unique");
            let (rec, changed) = store
                .transition("A", |r| {
                    r.status = PaymentStatus::Approved;
                    Some("payment.approved")
                })
                .await
                .unwrap();
            assert!(changed);
            assert_eq!(rec.status, PaymentStatus::Approved);
        }
        let store = Store::open(Some(path), true).unwrap();
        assert_eq!(store.get("A").await.unwrap().status, PaymentStatus::Approved);
        let due = store.due_events(now(), 10).await;
        assert_eq!(due.len(), 1, "the undelivered webhook is still queued");
        assert_eq!(due[0].kind, "payment.approved");

        store.event_failed(&due[0].id, 0, "connection refused").await;
        assert!(store.due_events(now(), 10).await.is_empty(), "backoff");
        assert_eq!(store.events_for("A").await[0].state, "pending");
        for attempt in 1..WEBHOOK_BACKOFF.len() as u32 + 1 {
            store.event_failed(&due[0].id, attempt, "still down").await;
        }
        assert_eq!(store.events_for("A").await[0].state, "failed");
        assert!(store.resend_event(&due[0].id).await);
        assert_eq!(store.due_events(now(), 10).await.len(), 1);
        store.event_delivered(&due[0].id).await;
        assert_eq!(store.events_for("A").await[0].state, "delivered");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn a_pre_authorization_never_becomes_approved_from_a_status_view() {
        let mut r = record("P");
        r.preauth = true;
        let payment = Payment {
            order_id: "P".into(),
            status: PaymentStatus::Approved,
            amount: None,
            currency: None,
            installment: None,
            provider_payment_id: None,
            auth_code: None,
            host_reference: None,
            decline: None,
            raw: serde_json::Value::Null,
        };
        r.apply(&payment);
        assert_eq!(r.status, PaymentStatus::Authorized);
    }

    #[tokio::test]
    async fn listing_and_stale_pending() {
        let store = Store::default();
        for (i, id) in ["A", "B", "C"].into_iter().enumerate() {
            let mut r = record(id);
            r.created_at = 100 + i as u64;
            store.insert(r).await;
        }
        store.update("B", |r| r.status = PaymentStatus::Declined).await;
        let all: Vec<_> = store.list(None, None, 10).await.into_iter().map(|r| r.order_id).collect();
        assert_eq!(all, ["C", "B", "A"]);
        let page: Vec<_> = store.list(None, Some((102, "C")), 1).await.into_iter().map(|r| r.order_id).collect();
        assert_eq!(page, ["B"]);
        assert_eq!(store.list(Some("pending"), None, 10).await.len(), 2);
        assert_eq!(store.stale_pending(200, 1, 10).await, ["A", "C"]);
        store.mark_checked("A").await;
        assert_eq!(store.stale_pending(200, 50, 10).await, ["C"]);
        // Two records in the same second: paging walks through both.
        let mut d = record("D");
        d.created_at = 101;
        store.insert(d).await;
        let page: Vec<_> = store.list(None, Some((101, "D")), 10).await.into_iter().map(|r| r.order_id).collect();
        assert_eq!(page, ["B", "A"]);
    }
}
