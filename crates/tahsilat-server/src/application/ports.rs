//! What the use cases need from the outside. Implemented in `infrastructure`.
//!
//! Everything here is synchronous on purpose: the implementations are local
//! (SQLite, memory) and never hold a lock across an `.await`.

use std::fmt;

use serde::Serialize;
use tahsilat::ResumeState;

use crate::domain::payment::{EventKind, PaymentRecord};

#[derive(Debug)]
pub struct StoreError(pub String);

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for StoreError {}

pub type StoreResult<T> = Result<T, StoreError>;

/// A record after [`PaymentStore::transition`], and whether the change applied.
pub struct Transition {
    pub record: PaymentRecord,
    pub changed: bool,
}

/// Newest first. `after` is the `(created_at, order_id)` of the last record of
/// the previous page, so records sharing a second are never skipped.
pub struct PaymentQuery<'a> {
    pub status: Option<&'a str>,
    pub after: Option<(u64, &'a str)>,
    pub limit: u32,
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

/// Payments and their webhook outbox. A state change and its event are written
/// in one transaction, so an event is never lost or sent for a change that
/// didn't happen.
pub trait PaymentStore: Send + Sync {
    /// Inserts a new record; `false` if the order id is taken.
    fn insert(&self, record: &PaymentRecord) -> StoreResult<bool>;
    fn get(&self, order_id: &str) -> StoreResult<Option<PaymentRecord>>;
    fn remove(&self, order_id: &str) -> StoreResult<()>;
    fn list(&self, query: &PaymentQuery<'_>) -> StoreResult<Vec<PaymentRecord>>;
    /// Remembers the id the provider assigned at start. Not a state change: no event.
    fn set_provider_payment_id(&self, order_id: &str, id: Option<String>) -> StoreResult<()>;
    /// Applies `change` to the record and queues the event it returns, atomically.
    /// `change` returns `None` to leave the record as it is. `None` back when
    /// there is no such order.
    fn transition(
        &self,
        order_id: &str,
        change: &mut dyn FnMut(&mut PaymentRecord) -> Option<EventKind>,
    ) -> StoreResult<Option<Transition>>;

    /// Pending payments created before `created_before` that nobody checked since `checked_before`.
    fn stale_pending(&self, created_before: u64, checked_before: u64, limit: u32) -> StoreResult<Vec<String>>;
    fn mark_checked(&self, order_id: &str) -> StoreResult<()>;

    fn events_for(&self, order_id: &str) -> StoreResult<Vec<EventInfo>>;
    /// Queues an event again (also a delivered one). `false` if there is no such event.
    fn resend_event(&self, event_id: &str) -> StoreResult<bool>;

    /// For readiness checks.
    fn ping(&self) -> bool;
}

/// Memory-only state between starting a payment and its callback. It can hold
/// card fields, so it is never persisted, expires, and is wiped when dropped.
pub trait SessionVault: Send + Sync {
    fn put_page(&self, order_id: &str, token: String, html: String);
    /// Hands the 3D Secure page out once, if the token matches and it hasn't expired.
    fn take_page(&self, order_id: &str, token: &str) -> Option<String>;
    /// Provider state the completion step needs again (see `ThreeDsSession::resume`).
    fn put_resume(&self, order_id: &str, state: ResumeState);
    fn resume(&self, order_id: &str) -> Option<ResumeState>;
    /// Forgets everything held for a finished order.
    fn forget(&self, order_id: &str);
    /// Drops what expired.
    fn sweep(&self);
}

/// Dropping the guard releases the lock.
pub type OrderGuard = Box<dyn Send>;

/// One provider operation per order at a time (capture, refund, cancel, refresh).
pub trait OrderLocks: Send + Sync {
    /// `None` if another operation holds the order.
    fn try_lock(&self, order_id: &str) -> Option<OrderGuard>;
}
