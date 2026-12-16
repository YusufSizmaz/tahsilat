//! Payments and the webhook outbox, in SQLite.
//!
//! With a path, records survive restarts and a webhook that couldn't be
//! delivered is retried after the restart too. Without one the same code runs
//! on an in-memory database (demo, tests).

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use rusqlite::{params, Connection, OptionalExtension};
use tokio::sync::Notify;

use super::webhook::WEBHOOK_BACKOFF;
use crate::application::ports::{EventInfo, PaymentQuery, PaymentStore, StoreError, StoreResult, Transition};
use crate::domain::payment::{status_name, EventKind, PaymentRecord};
use crate::domain::unix_now;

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

fn db(e: rusqlite::Error) -> StoreError {
    StoreError(format!("database: {e}"))
}

fn json(e: serde_json::Error) -> StoreError {
    StoreError(format!("stored record: {e}"))
}

/// An event waiting for delivery.
pub struct DueEvent {
    pub id: String,
    pub kind: String,
    pub body: String,
    pub attempts: u32,
}

pub struct SqliteStore {
    conn: Mutex<Connection>,
    events_enabled: bool,
    /// Woken when an event is queued, so delivery starts at once.
    wake: Arc<Notify>,
}

impl SqliteStore {
    /// Opens (or creates) the database at `path`; `None` keeps everything in memory.
    /// `events_enabled`: queue webhook events (only when a `[webhook]` is configured).
    pub fn open(path: Option<&str>, events_enabled: bool) -> Result<SqliteStore, String> {
        let conn = match path {
            Some(p) => Connection::open(p).map_err(|e| format!("cannot open database {p}: {e}"))?,
            None => Connection::open_in_memory().map_err(|e| db(e).0)?,
        };
        let setup = || -> rusqlite::Result<()> {
            conn.pragma_update(None, "journal_mode", "WAL")?;
            // A payment result must survive a power cut once we've told anyone about it.
            conn.pragma_update(None, "synchronous", "FULL")?;
            conn.busy_timeout(Duration::from_secs(5))?;
            conn.execute_batch(SCHEMA)
        };
        setup().map_err(|e| db(e).0)?;
        Ok(SqliteStore { conn: Mutex::new(conn), events_enabled, wake: Arc::new(Notify::new()) })
    }

    /// Woken whenever an event is queued.
    pub fn wake(&self) -> Arc<Notify> {
        self.wake.clone()
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn read(conn: &Connection, order_id: &str) -> StoreResult<Option<PaymentRecord>> {
        let data: Option<String> = conn
            .query_row("SELECT data FROM payments WHERE order_id = ?1", [order_id], |r| r.get(0))
            .optional()
            .map_err(db)?;
        data.map(|d| serde_json::from_str(&d).map_err(json)).transpose()
    }

    fn write(conn: &Connection, r: &PaymentRecord) -> StoreResult<()> {
        conn.execute(
            "UPDATE payments SET status = ?2, updated_at = ?3, data = ?4 WHERE order_id = ?1",
            params![r.order_id, status_name(r.status), r.updated_at, serde_json::to_string(r).map_err(json)?],
        )
        .map_err(db)?;
        Ok(())
    }

    // ---------------------------------------------------------------- outbox delivery

    pub fn due_events(&self, at: u64, limit: u32) -> Vec<DueEvent> {
        let conn = self.conn();
        let Ok(mut stmt) = conn.prepare(
            "SELECT id, type, body, attempts FROM events WHERE next_at IS NOT NULL AND next_at <= ?1
             ORDER BY next_at LIMIT ?2",
        ) else {
            return Vec::new();
        };
        stmt.query_map(params![at, limit], |r| {
            Ok(DueEvent { id: r.get(0)?, kind: r.get(1)?, body: r.get(2)?, attempts: r.get(3)? })
        })
        .and_then(|rows| rows.collect())
        .unwrap_or_default()
    }

    pub fn event_delivered(&self, id: &str) {
        self.conn()
            .execute(
                "UPDATE events SET attempts = attempts + 1, next_at = NULL, delivered_at = ?2, last_error = NULL
                 WHERE id = ?1",
                params![id, unix_now()],
            )
            .ok();
    }

    /// Records a failed attempt and schedules the next one (or gives up).
    pub fn event_failed(&self, id: &str, attempts_before: u32, error: &str) {
        let next = WEBHOOK_BACKOFF.get(attempts_before as usize).map(|wait| unix_now() + wait);
        self.conn()
            .execute(
                "UPDATE events SET attempts = attempts + 1, next_at = ?2, last_error = ?3 WHERE id = ?1",
                params![id, next, error],
            )
            .ok();
    }
}

impl PaymentStore for SqliteStore {
    fn insert(&self, record: &PaymentRecord) -> StoreResult<bool> {
        let inserted = self
            .conn()
            .execute(
                "INSERT OR IGNORE INTO payments (order_id, provider, status, created_at, updated_at, data)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    record.order_id,
                    record.provider,
                    status_name(record.status),
                    record.created_at,
                    record.updated_at,
                    serde_json::to_string(record).map_err(json)?
                ],
            )
            .map_err(db)?;
        Ok(inserted == 1)
    }

    fn get(&self, order_id: &str) -> StoreResult<Option<PaymentRecord>> {
        Self::read(&self.conn(), order_id)
    }

    fn remove(&self, order_id: &str) -> StoreResult<()> {
        self.conn().execute("DELETE FROM payments WHERE order_id = ?1", [order_id]).map_err(db)?;
        Ok(())
    }

    fn list(&self, query: &PaymentQuery<'_>) -> StoreResult<Vec<PaymentRecord>> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare(
                "SELECT data FROM payments
                 WHERE (?1 IS NULL OR status = ?1)
                   AND (?2 IS NULL OR created_at < ?2 OR (created_at = ?2 AND order_id < ?3))
                 ORDER BY created_at DESC, order_id DESC LIMIT ?4",
            )
            .map_err(db)?;
        let (at, id) = query.after.map_or((None, ""), |(at, id)| (Some(at), id));
        let rows = stmt
            .query_map(params![query.status, at, id, query.limit], |r| r.get::<_, String>(0))
            .and_then(|rows| rows.collect::<Result<Vec<_>, _>>())
            .map_err(db)?;
        rows.iter().map(|d| serde_json::from_str(d).map_err(json)).collect()
    }

    fn set_provider_payment_id(&self, order_id: &str, id: Option<String>) -> StoreResult<()> {
        let mut conn = self.conn();
        let tx = conn.transaction().map_err(db)?;
        if let Some(mut record) = Self::read(&tx, order_id)? {
            record.provider_payment_id = id;
            Self::write(&tx, &record)?;
        }
        tx.commit().map_err(db)
    }

    fn transition(
        &self,
        order_id: &str,
        change: &mut dyn FnMut(&mut PaymentRecord) -> Option<EventKind>,
    ) -> StoreResult<Option<Transition>> {
        let mut conn = self.conn();
        let tx = conn.transaction().map_err(db)?;
        let Some(mut record) = Self::read(&tx, order_id)? else { return Ok(None) };
        let Some(kind) = change(&mut record) else { return Ok(Some(Transition { record, changed: false })) };
        Self::write(&tx, &record)?;
        if self.events_enabled {
            let id = format!("evt_{}", tahsilat::crypto::random_alphanumeric(24));
            let created = unix_now();
            let body = serde_json::json!({ "id": id, "type": kind.as_str(), "created_at": created, "data": record });
            tx.execute(
                "INSERT INTO events (id, order_id, type, created_at, body, next_at) VALUES (?1, ?2, ?3, ?4, ?5, ?4)",
                params![id, order_id, kind.as_str(), created, body.to_string()],
            )
            .map_err(db)?;
        }
        tx.commit().map_err(db)?;
        drop(conn);
        self.wake.notify_one();
        Ok(Some(Transition { record, changed: true }))
    }

    fn stale_pending(&self, created_before: u64, checked_before: u64, limit: u32) -> StoreResult<Vec<String>> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare(
                "SELECT order_id FROM payments WHERE status = 'pending' AND created_at < ?1 AND checked_at < ?2
                 ORDER BY checked_at, created_at LIMIT ?3",
            )
            .map_err(db)?;
        stmt.query_map(params![created_before, checked_before, limit], |r| r.get(0))
            .and_then(|rows| rows.collect())
            .map_err(db)
    }

    fn mark_checked(&self, order_id: &str) -> StoreResult<()> {
        self.conn()
            .execute("UPDATE payments SET checked_at = ?2 WHERE order_id = ?1", params![order_id, unix_now()])
            .map_err(db)?;
        Ok(())
    }

    fn events_for(&self, order_id: &str) -> StoreResult<Vec<EventInfo>> {
        let conn = self.conn();
        let mut stmt = conn
            .prepare(
                "SELECT id, order_id, type, created_at, attempts, next_at, delivered_at, last_error
                 FROM events WHERE order_id = ?1 ORDER BY created_at, rowid",
            )
            .map_err(db)?;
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
        .map_err(db)
    }

    fn resend_event(&self, event_id: &str) -> StoreResult<bool> {
        let changed = self
            .conn()
            .execute(
                "UPDATE events SET attempts = 0, next_at = ?2, delivered_at = NULL WHERE id = ?1",
                params![event_id, unix_now()],
            )
            .map_err(db)?;
        self.wake.notify_one();
        Ok(changed == 1)
    }

    fn ping(&self) -> bool {
        self.conn().query_row("SELECT 1", [], |r| r.get::<_, i64>(0)).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use tahsilat::{Amount, Currency, PaymentStatus};

    use super::*;
    use crate::domain::payment::NewPayment;

    fn record(order_id: &str) -> PaymentRecord {
        PaymentRecord::open(
            NewPayment {
                order_id: order_id.into(),
                provider: "mock".into(),
                amount: Amount::from_minor(100),
                currency: Currency::Try,
                installment: 1,
                preauth: false,
                metadata: None,
                success_url: "https://shop.example/ok".into(),
                failure_url: Some("https://shop.example/fail".into()),
            },
            10,
        )
        .unwrap()
    }

    fn memory() -> SqliteStore {
        SqliteStore::open(None, false).unwrap()
    }

    #[test]
    fn records_and_events_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("tahsilat-test-{}", tahsilat::crypto::random_alphanumeric(8)));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.db");
        let path = path.to_str().unwrap();
        {
            let store = SqliteStore::open(Some(path), true).unwrap();
            assert!(store.insert(&record("A")).unwrap());
            assert!(!store.insert(&record("A")).unwrap(), "order ids are unique");
            let t = store
                .transition("A", &mut |r| {
                    r.status = PaymentStatus::Approved;
                    Some(EventKind::Approved)
                })
                .unwrap()
                .unwrap();
            assert!(t.changed);
            assert_eq!(t.record.status, PaymentStatus::Approved);
        }
        let store = SqliteStore::open(Some(path), true).unwrap();
        assert_eq!(store.get("A").unwrap().unwrap().status, PaymentStatus::Approved);
        let due = store.due_events(unix_now(), 10);
        assert_eq!(due.len(), 1, "the undelivered webhook is still queued");
        assert_eq!(due[0].kind, "payment.approved");

        store.event_failed(&due[0].id, 0, "connection refused");
        assert!(store.due_events(unix_now(), 10).is_empty(), "backoff");
        assert_eq!(store.events_for("A").unwrap()[0].state, "pending");
        for attempt in 1..WEBHOOK_BACKOFF.len() as u32 + 1 {
            store.event_failed(&due[0].id, attempt, "still down");
        }
        assert_eq!(store.events_for("A").unwrap()[0].state, "failed");
        assert!(store.resend_event(&due[0].id).unwrap());
        assert_eq!(store.due_events(unix_now(), 10).len(), 1);
        store.event_delivered(&due[0].id);
        assert_eq!(store.events_for("A").unwrap()[0].state, "delivered");
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn an_unchanged_transition_writes_nothing_and_queues_nothing() {
        let store = SqliteStore::open(None, true).unwrap();
        store.insert(&record("A")).unwrap();
        let t = store.transition("A", &mut |_| None).unwrap().unwrap();
        assert!(!t.changed);
        assert!(store.events_for("A").unwrap().is_empty());
        assert!(store.transition("missing", &mut |_| None).unwrap().is_none());
    }

    #[test]
    fn listing_and_stale_pending() {
        let store = memory();
        for (i, id) in ["A", "B", "C"].into_iter().enumerate() {
            let mut r = record(id);
            r.created_at = 100 + i as u64;
            store.insert(&r).unwrap();
        }
        store
            .transition("B", &mut |r| {
                r.status = PaymentStatus::Declined;
                Some(EventKind::Declined)
            })
            .unwrap();
        let list = |status, after, limit| -> Vec<String> {
            store.list(&PaymentQuery { status, after, limit }).unwrap().into_iter().map(|r| r.order_id).collect()
        };
        assert_eq!(list(None, None, 10), ["C", "B", "A"]);
        assert_eq!(list(None, Some((102, "C")), 1), ["B"]);
        assert_eq!(list(Some("pending"), None, 10).len(), 2);
        assert_eq!(store.stale_pending(200, 1, 10).unwrap(), ["A", "C"]);
        store.mark_checked("A").unwrap();
        assert_eq!(store.stale_pending(200, 50, 10).unwrap(), ["C"]);
        // Two records in the same second: paging walks through both.
        let mut d = record("D");
        d.created_at = 101;
        store.insert(&d).unwrap();
        assert_eq!(list(None, Some((101, "D")), 10), ["B", "A"]);
    }
}
