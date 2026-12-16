//! `tahsilat-server`: one REST API and signed webhooks over every provider the
//! `tahsilat` crate supports. See the README for the API reference.
//!
//! Layers, innermost first; each may only use the ones before it:
//!
//! - [`domain`]: the payment record and its state rules. Pure.
//! - [`application`]: the use cases, written against the ports they need.
//! - [`infrastructure`] (SQLite, memory, webhook delivery) and `http` (axum)
//!   plug into those ports from either side.
//! - [`config`] and `app` wire it together at startup.

mod app;
pub mod application;
pub mod config;
pub mod domain;
mod http;
pub mod infrastructure;

pub use http::{router, AppState};
