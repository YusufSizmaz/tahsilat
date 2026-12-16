//! Adapters for the application's ports: SQLite, in-memory secrets, locks and
//! the webhook dispatcher.

pub mod locks;
pub mod sqlite;
pub mod vault;
pub mod webhook;
