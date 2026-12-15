use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::types::*;

/// Which provider a gateway talks to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    Iyzico,
    Paytr,
    Nestpay,
    Garanti,
    Payfor,
    Interpos,
    Posnet,
    Payflex,
    Mock,
}

impl ProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ProviderKind::Iyzico => "iyzico",
            ProviderKind::Paytr => "paytr",
            ProviderKind::Nestpay => "nestpay",
            ProviderKind::Garanti => "garanti",
            ProviderKind::Payfor => "payfor",
            ProviderKind::Interpos => "interpos",
            ProviderKind::Posnet => "posnet",
            ProviderKind::Payflex => "payflex",
            ProviderKind::Mock => "mock",
        }
    }
}

/// How the final 3D Secure result reaches you.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Completion {
    /// The shopper's browser POSTs the result to `callback_url`; pass those
    /// fields to [`Gateway::complete_3ds`] (iyzico, NestPay).
    BrowserCallback,
    /// The provider calls your server-to-server notification URL; pass that
    /// request to [`Gateway::complete_3ds`]. The browser return only tells you
    /// the shopper is back (PayTR).
    ServerNotification,
}

/// What a callback *claims* to be about, read without verifying anything.
///
/// Servers compare this with the order they expect **before** calling
/// [`Gateway::complete_3ds`], so a valid callback for order A posted to order
/// B's URL is refused before any money moves.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallbackClaims {
    pub order_id: Option<String>,
    /// iyzico `paymentId`; `None` for providers that assign no id up front.
    pub provider_payment_id: Option<String>,
}

/// One interface over every provider.
///
/// ```no_run
/// # async fn run(gateway: &dyn tahsilat::Gateway, req: tahsilat::PaymentRequest, cb: tahsilat::Callback) -> tahsilat::Result<()> {
/// // 1. start 3D Secure and send the HTML to the shopper's browser
/// let session = gateway.start_3ds(&req).await?;
/// let html = session.next_action.to_html();
/// // 2. later, the bank posts back to your callback_url
/// let payment = gateway.complete_3ds(&cb).await?;
/// if payment.is_approved() { /* ship it */ }
/// # Ok(()) }
/// ```
#[async_trait]
pub trait Gateway: Send + Sync {
    fn kind(&self) -> ProviderKind;

    fn completion(&self) -> Completion {
        Completion::BrowserCallback
    }

    /// Starts a 3D Secure payment. Validates the request first.
    async fn start_3ds(&self, req: &PaymentRequest) -> Result<ThreeDsSession>;

    /// The order id (and provider payment id) a callback claims, unverified.
    fn callback_claims(&self, callback: &Callback) -> CallbackClaims;

    /// Verifies what the provider sent back and, where the provider needs it,
    /// asks it to capture the money. Forged data returns
    /// [`Error::InvalidSignature`]; a declined card returns `Ok` with
    /// `PaymentStatus::Declined`.
    async fn complete_3ds(&self, callback: &Callback) -> Result<Payment>;

    /// [`Gateway::complete_3ds`] with the [`ThreeDsSession::resume`] state
    /// `start_3ds` returned. Providers that need no state ignore it.
    async fn complete_3ds_resumed(&self, callback: &Callback, resume: Option<&ResumeState>) -> Result<Payment> {
        let _ = resume;
        self.complete_3ds(callback).await
    }

    /// Like [`Gateway::start_3ds`] but only holds the amount on the card
    /// (ön provizyon). The payment completes as [`PaymentStatus::Authorized`];
    /// take the money with [`Gateway::capture`] or release it with [`Gateway::cancel`].
    async fn start_3ds_preauth(&self, req: &PaymentRequest) -> Result<ThreeDsSession> {
        let _ = req;
        Err(Error::Unsupported { provider: self.kind().as_str(), operation: "pre-authorization" })
    }

    /// Captures a pre-authorized payment, fully or partly.
    async fn capture(&self, req: &CaptureRequest) -> Result<OperationResult> {
        let _ = req;
        Err(Error::Unsupported { provider: self.kind().as_str(), operation: "capture" })
    }

    /// Starts a payment on the provider's hosted page; no card data passes
    /// through you. Completes through the same callback / notification as 3D Secure.
    async fn start_hosted(&self, req: &HostedRequest) -> Result<ThreeDsSession> {
        let _ = req;
        Err(Error::Unsupported { provider: self.kind().as_str(), operation: "hosted payment page" })
    }

    async fn refund(&self, req: &RefundRequest) -> Result<OperationResult>;

    /// Voids a payment, usually only possible on the same day before settlement.
    async fn cancel(&self, req: &CancelRequest) -> Result<OperationResult>;

    async fn status(&self, req: &StatusRequest) -> Result<Payment>;

    async fn installments(&self, _query: &InstallmentQuery) -> Result<InstallmentInfo> {
        Err(Error::Unsupported { provider: self.kind().as_str(), operation: "installment lookup" })
    }
}
