use std::fmt;

/// Everything that can go wrong. A *declined* payment is not an error: it is a
/// [`Payment`](crate::Payment) with status `Declined`.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The request was rejected before reaching the provider.
    #[error("validation failed: {0}")]
    Validation(String),

    /// This provider does not offer the operation.
    #[error("{provider} does not support {operation}")]
    Unsupported { provider: &'static str, operation: &'static str },

    /// A hash or signature did not match. Treat the data as forged.
    #[error("signature mismatch: {0}")]
    InvalidSignature(&'static str),

    /// The provider rejected the request itself (bad credentials, bad field…).
    #[error("provider error {code}: {message}")]
    Provider { code: String, message: String },

    /// The provider answered with something we could not understand.
    #[error("unexpected provider response: {0}")]
    Protocol(String),

    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
}

impl Error {
    #[cfg_attr(not(any(feature = "iyzico", feature = "paytr", feature = "nestpay")), allow(dead_code))]
    pub(crate) fn provider(code: impl fmt::Display, message: impl fmt::Display) -> Self {
        Error::Provider { code: code.to_string(), message: message.to_string() }
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;
