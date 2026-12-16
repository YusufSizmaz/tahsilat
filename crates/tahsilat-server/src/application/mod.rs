//! Use cases. Talks to the outside world only through [`ports`] and the
//! `tahsilat` gateways, so it runs the same under HTTP, a CLI or a test.

mod callbacks;
pub mod error;
mod gateways;
mod operations;
mod payments;
pub mod ports;
mod reconcile;
mod service;

pub use callbacks::{CallbackOutcome, CallbackRequest, NotifyOutcome};
pub use error::AppError;
pub use gateways::Gateways;
pub use operations::{Outcome, Refunded};
pub use payments::{CreatePayment, Created, ListPayments, PaymentPage};
pub use reconcile::spawn_maintenance;
pub use service::{Payments, Ports};
