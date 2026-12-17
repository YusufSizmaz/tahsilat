//! A local provider that needs no account. It renders its own "bank" page where
//! you approve or decline the payment, signs the result like a real bank, and
//! verifies it on the way back. Use it for demos, tests and local development.
//!
//! Test cards:
//! - `4111 1111 1111 1111` and any other valid card: the bank page lets you choose
//! - `4000 0000 0000 0002`: always declined (insufficient funds)

use async_trait::async_trait;

use crate::crypto::{ct_eq, hmac_sha256_hex};
use crate::error::{Error, Result};
use crate::gateway::{CallbackClaims, Gateway, ProviderKind};
use crate::money::{Amount, Currency};
use crate::providers::kit;
use crate::secret::Secret;
use crate::types::*;

pub const DECLINED_CARD: &str = "4000000000000002";

#[derive(Debug)]
pub struct Mock {
    secret: Secret,
}

impl Mock {
    /// `secret` signs the simulated bank responses.
    pub fn new(secret: impl Into<String>) -> Self {
        Mock { secret: Secret::new(secret) }
    }

    fn sign(&self, order_id: &str, amount: &str, currency: &str, outcome: &str) -> String {
        hmac_sha256_hex(&self.secret, &format!("{order_id}|{amount}|{currency}|{outcome}"))
    }

    fn bank_page(&self, req: &PaymentRequest, preauth: bool) -> String {
        let page = Page {
            order_id: &req.order_id,
            amount: req.amount,
            currency: req.currency,
            installment: req.installment,
            callback_url: &req.callback_url,
            card: Some(req.card.masked_number()),
            always_declined: req.card.number == DECLINED_CARD,
            preauth,
        };
        self.render(&page)
    }

    fn render(&self, p: &Page<'_>) -> String {
        let amount = p.amount.to_decimal_string();
        let currency = p.currency.code();
        let approve = if p.preauth { "authorized" } else { "approved" };
        let form = |outcome: &str, label: &str, class: &str| {
            let sig = self.sign(p.order_id, &amount, currency, outcome);
            format!(
                r#"<form method="post" action="{action}"><input type="hidden" name="order_id" value="{order}"><input type="hidden" name="amount" value="{amount}"><input type="hidden" name="currency" value="{currency}"><input type="hidden" name="installment" value="{inst}"><input type="hidden" name="outcome" value="{outcome}"><input type="hidden" name="signature" value="{sig}"><button class="{class}">{label}</button></form>"#,
                action = html_escape(p.callback_url),
                order = html_escape(p.order_id),
                inst = p.installment,
            )
        };
        let buttons = if p.always_declined {
            format!(
                "<p class=\"warn\">Bu kart test için her zaman reddedilir.</p>{}",
                form("declined", "Devam et", "secondary")
            )
        } else {
            format!("{}{}", form(approve, "Onayla", "primary"), form("declined", "Reddet", "secondary"))
        };
        let title = match (p.card.is_some(), p.preauth) {
            (false, _) => "Ödeme sayfası",
            (true, true) => "3D Secure doğrulama (ön provizyon)",
            (true, false) => "3D Secure doğrulama",
        };
        let card = p.card.clone().unwrap_or_else(|| "Bu sayfada girilir".into());
        format!(
            r#"<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Mock 3D Secure</title>
<style>*{{box-sizing:border-box}}body{{margin:0;font:15px/1.5 system-ui,sans-serif;color:#111;background:#fff}}header{{padding:14px 20px;border-bottom:1px solid #ddd;font-weight:600}}main{{max-width:400px;margin:40px auto;padding:0 20px}}h1{{font-size:18px;font-weight:600;margin:0 0 4px}}.note{{color:#666;font-size:13px;margin:0 0 20px}}table{{width:100%;border-collapse:collapse;margin-bottom:24px}}td{{padding:6px 0;border-bottom:1px solid #e5e5e5}}td:last-child{{text-align:right;font-variant-numeric:tabular-nums}}form{{display:inline}}button{{padding:8px 18px;margin-right:8px;border:1px solid #111;border-radius:4px;font:inherit;cursor:pointer}}.primary{{background:#111;color:#fff}}.secondary{{background:#fff;color:#111}}.warn{{font-size:14px}}</style></head>
<body><header>Mock Bank</header><main><h1>{title}</h1><p class="note">Test bankası, gerçek para çekilmez.</p>
<table><tr><td>Sipariş</td><td>{order}</td></tr><tr><td>Tutar</td><td>{shown}</td></tr><tr><td>Taksit</td><td>{inst}</td></tr><tr><td>Kart</td><td>{card}</td></tr></table>{buttons}</main></body></html>"#,
            order = html_escape(p.order_id),
            inst = p.installment,
            card = html_escape(&card),
            shown = p.amount.to_display_string(p.currency),
        )
    }
}

/// The session for a rendered mock bank page.
fn html_session(order_id: &str, html: String) -> ThreeDsSession {
    ThreeDsSession {
        order_id: order_id.to_string(),
        provider_payment_id: Some(format!("mock_{order_id}")),
        next_action: NextAction::Html { html },
        resume: None,
    }
}

/// The mock bank always accepts capture, refund and cancel.
fn succeeded(operation: &str, order_id: &str) -> OperationResult {
    OperationResult {
        success: true,
        order_id: order_id.to_string(),
        reference: Some(format!("mock_{operation}_{order_id}")),
        decline: None,
        raw: serde_json::Value::Null,
    }
}

/// What the simulated bank page shows.
struct Page<'a> {
    order_id: &'a str,
    amount: Amount,
    currency: Currency,
    installment: u8,
    callback_url: &'a str,
    /// Masked card, or `None` for the hosted page (the card is "typed" there).
    card: Option<String>,
    always_declined: bool,
    preauth: bool,
}

#[async_trait]
impl Gateway for Mock {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Mock
    }

    fn callback_claims(&self, cb: &Callback) -> CallbackClaims {
        CallbackClaims { order_id: cb.get("order_id").map(Into::into), provider_payment_id: None }
    }

    async fn start_3ds(&self, req: &PaymentRequest) -> Result<ThreeDsSession> {
        req.validate()?;
        Ok(html_session(&req.order_id, self.bank_page(req, false)))
    }

    async fn start_3ds_preauth(&self, req: &PaymentRequest) -> Result<ThreeDsSession> {
        req.validate()?;
        Ok(html_session(&req.order_id, self.bank_page(req, true)))
    }

    async fn start_hosted(&self, req: &HostedRequest) -> Result<ThreeDsSession> {
        req.validate()?;
        let page = Page {
            order_id: &req.order_id,
            amount: req.amount,
            currency: req.currency,
            installment: 1,
            callback_url: &req.callback_url,
            card: None,
            always_declined: false,
            preauth: false,
        };
        Ok(html_session(&req.order_id, self.render(&page)))
    }

    async fn capture(&self, req: &CaptureRequest) -> Result<OperationResult> {
        Ok(succeeded("capture", &req.order_id))
    }

    async fn complete_3ds(&self, cb: &Callback) -> Result<Payment> {
        let order_id = cb.require("order_id")?;
        let amount = cb.require("amount")?;
        let currency = cb.require("currency")?;
        let outcome = cb.require("outcome")?;
        if !ct_eq(&self.sign(order_id, amount, currency, outcome), cb.require("signature")?) {
            return Err(Error::InvalidSignature("mock bank signature"));
        }
        let approved = matches!(outcome, "approved" | "authorized");
        Ok(Payment {
            order_id: order_id.into(),
            status: match outcome {
                "approved" => PaymentStatus::Approved,
                "authorized" => PaymentStatus::Authorized,
                _ => PaymentStatus::Declined,
            },
            amount: amount.parse::<Amount>().ok(),
            currency: Currency::from_code(currency),
            installment: cb.get("installment").and_then(|i| i.parse().ok()),
            provider_payment_id: Some(format!("mock_{order_id}")),
            auth_code: approved.then(|| "123456".into()),
            host_reference: approved.then(|| format!("RRN{}", &cb.fields["signature"][..9]).to_uppercase()),
            decline: (!approved)
                .then(|| Decline { code: Some("51".into()), message: Some("Insufficient funds (mock)".into()) }),
            raw: kit::callback_raw(cb),
        })
    }

    async fn refund(&self, req: &RefundRequest) -> Result<OperationResult> {
        Ok(succeeded("refund", &req.order_id))
    }

    async fn cancel(&self, req: &CancelRequest) -> Result<OperationResult> {
        Ok(succeeded("cancel", &req.order_id))
    }

    async fn status(&self, _req: &StatusRequest) -> Result<Payment> {
        Err(Error::Unsupported { provider: "mock", operation: "status (the mock bank keeps no state)" })
    }

    async fn installments(&self, q: &InstallmentQuery) -> Result<InstallmentInfo> {
        // 0% for 1-3 months, then 2% per extra month, rounded to the kuruş.
        let options = [1u8, 2, 3, 6, 9, 12]
            .into_iter()
            .filter_map(|count| {
                let rate_bp = if count <= 3 { 0 } else { u128::from(count - 3) * 200 };
                let total = u64::try_from((u128::from(q.amount.minor()) * (10_000 + rate_bp) + 5_000) / 10_000).ok()?;
                let monthly = (total + u64::from(count) / 2) / u64::from(count);
                Some(InstallmentOption {
                    count,
                    monthly: Amount::from_minor(monthly),
                    total: Amount::from_minor(total),
                })
            })
            .collect();
        Ok(InstallmentInfo {
            bank_name: Some("Mock Bank".into()),
            card_family: Some("Mock".into()),
            card_type: Some("CREDIT_CARD".into()),
            options,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::sample_request;

    fn extract_form(html: &str, outcome: &str) -> Callback {
        let start = html.find(&format!("name=\"outcome\" value=\"{outcome}\"")).unwrap();
        let form_start = html[..start].rfind("<form").unwrap();
        let form_end = start + html[start..].find("</form>").unwrap();
        let form = &html[form_start..form_end];
        let mut cb = Callback::default();
        for part in form.split("<input").skip(1) {
            let name = part.split("name=\"").nth(1).unwrap().split('"').next().unwrap();
            let value = part.split("value=\"").nth(1).unwrap().split('"').next().unwrap();
            cb.fields.insert(name.into(), value.into());
        }
        cb
    }

    #[tokio::test]
    async fn approve_and_decline_round_trip() {
        let mock = Mock::new("s3cret");
        let session = mock.start_3ds(&sample_request("https://shop.example/cb")).await.unwrap();
        let html = session.next_action.to_html();

        let ok = mock.complete_3ds(&extract_form(&html, "approved")).await.unwrap();
        assert!(ok.is_approved());
        assert_eq!(ok.amount, Some(Amount::from_minor(14_990)));

        let no = mock.complete_3ds(&extract_form(&html, "declined")).await.unwrap();
        assert_eq!(no.status, PaymentStatus::Declined);
    }

    #[test]
    fn debug_never_prints_the_secret() {
        assert!(!format!("{:?}", Mock::new("s3cret-value")).contains("s3cret-value"));
    }

    #[tokio::test]
    async fn tampered_amount_is_rejected() {
        let mock = Mock::new("s3cret");
        let html = mock.start_3ds(&sample_request("https://shop.example/cb")).await.unwrap().next_action.to_html();
        let mut cb = extract_form(&html, "approved");
        cb.fields.insert("amount".into(), "0.01".into());
        assert!(matches!(mock.complete_3ds(&cb).await, Err(Error::InvalidSignature(_))));
    }
}
