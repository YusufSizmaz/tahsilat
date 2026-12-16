//! # tahsilat
//!
//! One API for Turkish payment providers, with 3D Secure built in.
//!
//! | Provider (feature) | 3D Secure | Hosted page | Pre-auth + capture | Refund | Cancel | Status | Installments |
//! |---|---|---|---|---|---|---|---|
//! | iyzico (`iyzico`) | ✅ | ✅ Checkout Form | ✅ | ✅ | ✅ | ✅ | ✅ |
//! | PayTR (`paytr`) | ✅ Direct API | ✅ iFrame | — | ✅ | via refund | ✅ | ✅ |
//! | NestPay / EST (`nestpay`): İşbank, Halkbank, Ziraat, TEB, … | ✅ | — | ✅ | ✅ | ✅ | ✅ | — |
//! | Garanti BBVA (`garanti`) | ✅ | — | — | ✅ | ✅ | ✅ | — |
//! | PayFor (`payfor`): QNB | ✅ | — | — | ✅ | ✅ | ✅ | — |
//! | InterPos (`interpos`): DenizBank | ✅ | — | — | ✅ | ✅ | ✅ | — |
//! | PosNet (`posnet`): Yapı Kredi | ✅ | — | — | ✅ | ✅ | ✅ | — |
//! | PayFlex (`payflex`): VakıfBank | ✅ | — | — | ✅ | ✅ | ✅ | — |
//! | Mock (`mock`, no account needed) | ✅ | ✅ | ✅ | ✅ | ✅ | — | ✅ |
//!
//! ```no_run
//! # #[cfg(feature = "iyzico")]
//! # async fn run(req: tahsilat::PaymentRequest) -> tahsilat::Result<()> {
//! use tahsilat::{providers::iyzico::{Iyzico, IyzicoConfig}, Gateway};
//!
//! let gateway = Iyzico::new(IyzicoConfig::sandbox("api-key", "secret-key"));
//! let session = gateway.start_3ds(&req).await?;
//! // send session.next_action.to_html() to the shopper's browser
//! # Ok(()) }
//! ```
//!
//! Every hash and signature is checked against the providers' own reference
//! implementations; see `tests/` for the vectors.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod crypto;
mod error;
mod gateway;
mod money;
pub mod providers;
mod secret;
mod types;

#[doc(hidden)]
pub mod testing;

pub use error::{Error, Result};
pub use gateway::{CallbackClaims, Completion, Gateway, ProviderKind};
pub use money::{Amount, Currency, ParseAmountError};
pub use secret::Secret;
pub use types::*;

/// The HTTP client providers use unless you pass your own.
pub fn default_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(45))
        .connect_timeout(std::time::Duration::from_secs(10))
        .user_agent(concat!("tahsilat/", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("static client configuration is valid")
}
