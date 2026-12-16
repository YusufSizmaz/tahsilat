//! Provider implementations. Each one is behind a cargo feature of the same name.

#[cfg(feature = "garanti")]
pub mod garanti;
#[cfg(feature = "interpos")]
pub mod interpos;
#[cfg(feature = "iyzico")]
pub mod iyzico;
#[allow(dead_code)] // each provider uses the parts it needs
pub(crate) mod kit;
#[cfg(feature = "mock")]
pub mod mock;
#[cfg(feature = "nestpay")]
pub mod nestpay;
#[cfg(feature = "payflex")]
pub mod payflex;
#[cfg(feature = "payfor")]
pub mod payfor;
#[cfg(feature = "paytr")]
pub mod paytr;
#[cfg(feature = "posnet")]
pub mod posnet;
#[cfg(feature = "xml")]
pub(crate) mod xml;
