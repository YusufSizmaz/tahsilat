//! The payment record and the rules that move it between states.
//!
//! ```text
//! pending ──(verified callback / notification)──▶ approved ──refund──▶ partially_refunded ──▶ refunded
//!    │                                               └──cancel──▶ cancelled
//!    ├──(pre-authorization)──▶ authorized ──capture──▶ approved
//!    │                              └──cancel──▶ cancelled
//!    └──▶ declined ──(PayTR: signed success for a retry)──▶ approved
//! ```
//!
//! Every method that changes a record takes the current time as an argument and
//! returns the webhook [`EventKind`] the change emits, so the caller can store
//! the change and its event in one transaction.

use std::fmt;

use serde::{Deserialize, Serialize};
use tahsilat::{Amount, CallbackClaims, Currency, Decline, Payment, PaymentStatus};

/// Largest `metadata` object, serialized.
pub const METADATA_LIMIT: usize = 4 * 1024;

/// The wire name of a status (`partially_refunded`), as used in URLs and messages.
pub fn status_name(status: PaymentStatus) -> &'static str {
    match status {
        PaymentStatus::Approved => "approved",
        PaymentStatus::Authorized => "authorized",
        PaymentStatus::Declined => "declined",
        PaymentStatus::Pending => "pending",
        PaymentStatus::Refunded => "refunded",
        PaymentStatus::PartiallyRefunded => "partially_refunded",
        PaymentStatus::Cancelled => "cancelled",
    }
}

/// What a state change tells the merchant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    Approved,
    Authorized,
    Declined,
    Captured,
    Refunded,
    Cancelled,
}

impl EventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EventKind::Approved => "payment.approved",
            EventKind::Authorized => "payment.authorized",
            EventKind::Declined => "payment.declined",
            EventKind::Captured => "payment.captured",
            EventKind::Refunded => "payment.refunded",
            EventKind::Cancelled => "payment.cancelled",
        }
    }

    /// The event for a payment that just reached `status`; a payment that is
    /// still `Pending` has nothing to report.
    fn reaching(status: PaymentStatus) -> Option<EventKind> {
        match status {
            PaymentStatus::Approved => Some(EventKind::Approved),
            PaymentStatus::Authorized => Some(EventKind::Authorized),
            PaymentStatus::Declined => Some(EventKind::Declined),
            PaymentStatus::Refunded | PaymentStatus::PartiallyRefunded => Some(EventKind::Refunded),
            PaymentStatus::Cancelled => Some(EventKind::Cancelled),
            PaymentStatus::Pending => None,
        }
    }
}

/// Who reported a result. A browser callback is bound to the shopper's session;
/// a server notification is signed by the provider and may correct a decline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResultSource {
    Callback,
    Notification,
}

/// Which of the merchant's two return pages the shopper lands on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Landing {
    Success,
    Failure,
}

/// A rule the request breaks. Never about the provider or the transport.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Violation {
    /// The request itself is malformed or out of range.
    Invalid(String),
    NotRefundable(PaymentStatus),
    NotCancellable(PaymentStatus),
    NotCapturable(PaymentStatus),
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Violation::Invalid(message) => f.write_str(message),
            Violation::NotRefundable(s) | Violation::NotCancellable(s) => write!(f, "payment is {}", status_name(*s)),
            Violation::NotCapturable(s) => {
                write!(f, "payment is {}; only authorized payments can be captured", status_name(*s))
            }
        }
    }
}

impl std::error::Error for Violation {}

/// What a merchant asks for when opening a payment.
pub struct NewPayment {
    pub order_id: String,
    pub provider: String,
    pub amount: Amount,
    pub currency: Currency,
    pub installment: u8,
    pub preauth: bool,
    pub metadata: Option<serde_json::Value>,
    pub success_url: String,
    /// Defaults to `success_url`.
    pub failure_url: Option<String>,
}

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

impl PaymentRecord {
    /// A new `pending` record, after checking what the shopper will be sent back to.
    pub fn open(new: NewPayment, now: u64) -> Result<PaymentRecord, Violation> {
        let failure_url = new.failure_url.unwrap_or_else(|| new.success_url.clone());
        for u in [&new.success_url, &failure_url] {
            url::Url::parse(u).map_err(|e| Violation::Invalid(format!("bad return url `{u}`: {e}")))?;
        }
        if new.metadata.as_ref().is_some_and(|m| m.to_string().len() > METADATA_LIMIT) {
            return Err(Violation::Invalid("metadata is larger than 4 KB".into()));
        }
        Ok(PaymentRecord {
            order_id: new.order_id,
            provider: new.provider,
            status: PaymentStatus::Pending,
            amount: new.amount,
            currency: new.currency,
            installment: new.installment,
            paid_amount: None,
            refunded_amount: Amount::ZERO,
            preauth: new.preauth,
            captured_amount: None,
            provider_payment_id: None,
            auth_code: None,
            host_reference: None,
            decline: None,
            metadata: new.metadata,
            success_url: new.success_url,
            failure_url,
            created_at: now,
            updated_at: now,
        })
    }

    /// Anything but `pending` is a result; a record leaves `pending` once.
    pub fn is_final(&self) -> bool {
        self.status != PaymentStatus::Pending
    }

    // ------------------------------------------------------------ results

    /// Stores a provider result. A `Pending` result proves nothing and changes
    /// nothing; a finished record is never rolled back, with one exception: a
    /// provider-signed *success notification* may replace a decline, because
    /// PayTR's hosted page lets the shopper retry after a failed card.
    pub fn settle(&mut self, payment: &Payment, source: ResultSource, now: u64) -> Option<EventKind> {
        let late_success = source == ResultSource::Notification
            && self.status == PaymentStatus::Declined
            && payment.status == PaymentStatus::Approved;
        if (self.is_final() && !late_success) || payment.status == PaymentStatus::Pending {
            return None;
        }
        self.status = match payment.status {
            // A held amount is only ever *authorized*, whatever a status view calls it.
            PaymentStatus::Approved if self.preauth => PaymentStatus::Authorized,
            other => other,
        };
        self.paid_amount = payment.amount.or(self.paid_amount);
        self.provider_payment_id = payment.provider_payment_id.clone().or_else(|| self.provider_payment_id.take());
        self.auth_code = payment.auth_code.clone().or_else(|| self.auth_code.take());
        self.host_reference = payment.host_reference.clone().or_else(|| self.host_reference.take());
        self.decline = payment.decline.clone();
        self.updated_at = now;
        EventKind::reaching(self.status)
    }

    // ------------------------------------------------------------ refund / capture / cancel

    /// What can still be refunded: the captured amount (the full amount unless
    /// a pre-authorization was captured for less) minus earlier refunds.
    fn refundable(&self) -> Amount {
        let captured = self.captured_amount.unwrap_or(self.amount);
        Amount::from_minor(captured.minor().saturating_sub(self.refunded_amount.minor()))
    }

    /// The amount to refund: `requested`, or everything still refundable.
    pub fn plan_refund(&self, requested: Option<Amount>) -> Result<Amount, Violation> {
        if !matches!(self.status, PaymentStatus::Approved | PaymentStatus::PartiallyRefunded) {
            return Err(Violation::NotRefundable(self.status));
        }
        let remaining = self.refundable();
        let amount = requested.unwrap_or(remaining);
        if amount == Amount::ZERO || amount > remaining {
            return Err(Violation::Invalid(format!("refund amount must be between 0.01 and {remaining}")));
        }
        Ok(amount)
    }

    pub fn record_refund(&mut self, amount: Amount, now: u64) -> EventKind {
        self.refunded_amount = self.refunded_amount.checked_add(amount).unwrap_or(self.refunded_amount);
        self.status = if self.refunded_amount >= self.captured_amount.unwrap_or(self.amount) {
            PaymentStatus::Refunded
        } else {
            PaymentStatus::PartiallyRefunded
        };
        self.updated_at = now;
        EventKind::Refunded
    }

    /// The amount to capture: `requested`, or the whole authorized amount.
    pub fn plan_capture(&self, requested: Option<Amount>) -> Result<Amount, Violation> {
        if self.status != PaymentStatus::Authorized {
            return Err(Violation::NotCapturable(self.status));
        }
        if requested.is_some_and(|a| a == Amount::ZERO || a > self.amount) {
            return Err(Violation::Invalid(format!("capture amount must be between 0.01 and {}", self.amount)));
        }
        Ok(requested.unwrap_or(self.amount))
    }

    pub fn record_capture(&mut self, amount: Amount, now: u64) -> EventKind {
        self.status = PaymentStatus::Approved;
        self.captured_amount = Some(amount);
        self.updated_at = now;
        EventKind::Captured
    }

    /// Voiding works on taken money and on a held amount alike.
    pub fn plan_cancel(&self) -> Result<(), Violation> {
        match self.status {
            PaymentStatus::Approved | PaymentStatus::Authorized => Ok(()),
            other => Err(Violation::NotCancellable(other)),
        }
    }

    pub fn record_cancel(&mut self, now: u64) -> EventKind {
        self.status = PaymentStatus::Cancelled;
        self.updated_at = now;
        EventKind::Cancelled
    }

    // ------------------------------------------------------------ callback binding

    /// Whether a callback may belong to this order, judged on what it merely
    /// *claims* (nothing is verified yet). Checked before any money can move.
    ///
    /// `resume_saved` is asked only for banks that echo no order id (PosNet,
    /// PayFlex): they bind the callback to the session state saved at start,
    /// which is keyed by this order, so a callback for another order fails
    /// inside the provider's own verification.
    pub fn accepts_callback(&self, claims: &CallbackClaims, resume_saved: impl FnOnce() -> bool) -> bool {
        let order_matches = match claims.order_id.as_deref() {
            Some(claimed) => claimed == self.order_id,
            None => resume_saved(),
        };
        // Providers that echo their payment id (iyzico) must echo the one we
        // got at start. Without one, the provider's completion refuses the callback.
        let payment_matches = match (&self.provider_payment_id, &claims.provider_payment_id) {
            (Some(expected), Some(got)) => tahsilat::crypto::ct_eq(expected, got),
            _ => true,
        };
        order_matches && payment_matches
    }

    // ------------------------------------------------------------ where the shopper goes

    /// The merchant page for the stored result.
    pub fn return_url(&self) -> String {
        let landing = if self.status == PaymentStatus::Declined { Landing::Failure } else { Landing::Success };
        self.redirect(landing, self.status)
    }

    /// For a result that could not be confirmed with the provider: the failure
    /// page, with `status=pending` since the money may or may not have moved.
    pub fn unconfirmed_return_url(&self) -> String {
        self.redirect(Landing::Failure, PaymentStatus::Pending)
    }

    /// For providers that report the result server-to-server (PayTR): the
    /// shopper's return never changes the record, so it shows the stored result
    /// or `pending`. `shopper_reports_failure` only picks the failure page.
    pub fn notification_return_url(&self, shopper_reports_failure: bool) -> String {
        let shown = if self.is_final() { self.status } else { PaymentStatus::Pending };
        let failed = shown == PaymentStatus::Declined || (!self.is_final() && shopper_reports_failure);
        self.redirect(if failed { Landing::Failure } else { Landing::Success }, shown)
    }

    fn redirect(&self, landing: Landing, status: PaymentStatus) -> String {
        let base = match landing {
            Landing::Success => &self.success_url,
            Landing::Failure => &self.failure_url,
        };
        match url::Url::parse(base) {
            Ok(mut u) => {
                u.query_pairs_mut().append_pair("order_id", &self.order_id).append_pair("status", status_name(status));
                u.to_string()
            }
            Err(_) => base.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(order_id: &str) -> PaymentRecord {
        PaymentRecord::open(
            NewPayment {
                order_id: order_id.into(),
                provider: "mock".into(),
                amount: Amount::from_minor(10_000),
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

    fn payment(order_id: &str, status: PaymentStatus) -> Payment {
        Payment {
            order_id: order_id.into(),
            status,
            amount: None,
            currency: None,
            installment: None,
            provider_payment_id: None,
            auth_code: None,
            host_reference: None,
            decline: None,
            raw: serde_json::Value::Null,
        }
    }

    #[test]
    fn a_pre_authorization_never_becomes_approved_from_a_status_view() {
        let mut r = record("P");
        r.preauth = true;
        let event = r.settle(&payment("P", PaymentStatus::Approved), ResultSource::Callback, 20);
        assert_eq!(r.status, PaymentStatus::Authorized);
        assert_eq!(event, Some(EventKind::Authorized));
    }

    #[test]
    fn pending_never_finalizes_and_a_result_is_stored_once() {
        let mut r = record("A");
        assert_eq!(r.settle(&payment("A", PaymentStatus::Pending), ResultSource::Callback, 20), None);
        assert!(!r.is_final());
        assert_eq!(
            r.settle(&payment("A", PaymentStatus::Declined), ResultSource::Callback, 20),
            Some(EventKind::Declined)
        );
        assert_eq!(r.settle(&payment("A", PaymentStatus::Approved), ResultSource::Callback, 30), None);
        assert_eq!(r.status, PaymentStatus::Declined);
        assert_eq!(r.updated_at, 20);
    }

    #[test]
    fn only_a_signed_notification_may_replace_a_decline_with_a_success() {
        let mut r = record("A");
        r.settle(&payment("A", PaymentStatus::Declined), ResultSource::Notification, 20);
        assert_eq!(r.settle(&payment("A", PaymentStatus::Declined), ResultSource::Notification, 30), None);
        let event = r.settle(&payment("A", PaymentStatus::Approved), ResultSource::Notification, 40);
        assert_eq!((r.status, event), (PaymentStatus::Approved, Some(EventKind::Approved)));
        // ...and an approval is final for notifications too.
        assert_eq!(r.settle(&payment("A", PaymentStatus::Declined), ResultSource::Notification, 50), None);

        let mut browser = record("B");
        browser.settle(&payment("B", PaymentStatus::Declined), ResultSource::Callback, 20);
        assert_eq!(browser.settle(&payment("B", PaymentStatus::Approved), ResultSource::Callback, 30), None);
    }

    #[test]
    fn refunds_stop_at_the_captured_amount() {
        let mut r = record("A");
        r.preauth = true;
        assert_eq!(r.plan_refund(None), Err(Violation::NotRefundable(PaymentStatus::Pending)));
        r.settle(&payment("A", PaymentStatus::Approved), ResultSource::Callback, 20);
        assert_eq!(r.plan_capture(None), Ok(Amount::from_minor(10_000)));
        assert!(matches!(r.plan_capture(Some(Amount::from_minor(10_001))), Err(Violation::Invalid(_))));
        let event = r.record_capture(Amount::from_minor(6_000), 30);
        assert_eq!(event, EventKind::Captured);
        assert_eq!(r.plan_capture(None), Err(Violation::NotCapturable(PaymentStatus::Approved)));

        assert_eq!(r.plan_refund(None), Ok(Amount::from_minor(6_000)));
        assert!(matches!(r.plan_refund(Some(Amount::from_minor(6_001))), Err(Violation::Invalid(_))));
        assert!(matches!(r.plan_refund(Some(Amount::ZERO)), Err(Violation::Invalid(_))));
        r.record_refund(Amount::from_minor(2_000), 40);
        assert_eq!(r.status, PaymentStatus::PartiallyRefunded);
        assert_eq!(r.plan_refund(None), Ok(Amount::from_minor(4_000)));
        assert_eq!(r.record_refund(Amount::from_minor(4_000), 50), EventKind::Refunded);
        assert_eq!(r.status, PaymentStatus::Refunded);
        assert_eq!(r.plan_refund(None), Err(Violation::NotRefundable(PaymentStatus::Refunded)));
    }

    #[test]
    fn cancel_works_on_taken_and_held_money_once() {
        let mut r = record("A");
        assert_eq!(r.plan_cancel(), Err(Violation::NotCancellable(PaymentStatus::Pending)));
        r.settle(&payment("A", PaymentStatus::Approved), ResultSource::Callback, 20);
        assert_eq!(r.plan_cancel(), Ok(()));
        assert_eq!(r.record_cancel(30), EventKind::Cancelled);
        assert_eq!(r.plan_cancel(), Err(Violation::NotCancellable(PaymentStatus::Cancelled)));
        assert_eq!(Violation::NotCancellable(PaymentStatus::Cancelled).to_string(), "payment is cancelled");
    }

    #[test]
    fn opening_checks_return_urls_and_metadata() {
        let new = |success: &str, metadata| NewPayment {
            order_id: "A".into(),
            provider: "mock".into(),
            amount: Amount::from_minor(1),
            currency: Currency::Try,
            installment: 1,
            preauth: false,
            metadata,
            success_url: success.into(),
            failure_url: None,
        };
        let bad = PaymentRecord::open(new("not a url", None), 1).unwrap_err();
        assert!(bad.to_string().starts_with("bad return url `not a url`"));
        let big = serde_json::Value::String("x".repeat(METADATA_LIMIT));
        assert_eq!(
            PaymentRecord::open(new("https://a.example/", Some(big)), 1).unwrap_err(),
            Violation::Invalid("metadata is larger than 4 KB".into())
        );
        let ok = PaymentRecord::open(new("https://a.example/", None), 1).unwrap();
        assert_eq!(ok.failure_url, ok.success_url, "the failure page defaults to the success page");
    }

    #[test]
    fn callbacks_must_name_this_order_and_payment() {
        let mut r = record("A");
        let claims = |order: Option<&str>, payment: Option<&str>| CallbackClaims {
            order_id: order.map(String::from),
            provider_payment_id: payment.map(String::from),
        };
        assert!(r.accepts_callback(&claims(Some("A"), None), || false));
        assert!(!r.accepts_callback(&claims(Some("B"), None), || true));
        assert!(!r.accepts_callback(&claims(None, None), || false), "no echoed order and no saved session");
        assert!(r.accepts_callback(&claims(None, None), || true));
        r.provider_payment_id = Some("pay-1".into());
        assert!(r.accepts_callback(&claims(Some("A"), Some("pay-1")), || false));
        assert!(!r.accepts_callback(&claims(Some("A"), Some("pay-2")), || false));
        assert!(r.accepts_callback(&claims(Some("A"), None), || false));
    }

    #[test]
    fn return_urls_carry_order_and_status() {
        let mut r = record("A");
        assert_eq!(r.notification_return_url(false), "https://shop.example/ok?order_id=A&status=pending");
        assert_eq!(r.notification_return_url(true), "https://shop.example/fail?order_id=A&status=pending");
        assert_eq!(r.unconfirmed_return_url(), "https://shop.example/fail?order_id=A&status=pending");
        r.settle(&payment("A", PaymentStatus::Declined), ResultSource::Callback, 2);
        assert_eq!(r.return_url(), "https://shop.example/fail?order_id=A&status=declined");
        assert_eq!(r.notification_return_url(false), "https://shop.example/fail?order_id=A&status=declined");
        r.success_url = "not a url".into();
        r.status = PaymentStatus::Approved;
        assert_eq!(r.return_url(), "not a url", "an unparseable stored URL is returned as is");
    }
}
