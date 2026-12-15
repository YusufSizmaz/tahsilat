//! Full round trips through the HTTP API: create → 3D Secure page → bank
//! callback → redirect → webhook → refund.

use std::time::Duration;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tahsilat::crypto::hmac_sha256_hex;
use tahsilat_server::config::Config;
use tahsilat_server::{router, AppState};
use tower::ServiceExt;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, Request as WireRequest, ResponseTemplate};

const KEY: &str = "sk_test_0123456789abcdef";
const WEBHOOK_SECRET: &str = "whsec_test";

fn app(webhook_url: Option<&str>) -> Router {
    let webhook =
        webhook_url.map(|u| format!("[webhook]\nurl = \"{u}\"\nsecret = \"{WEBHOOK_SECRET}\"\n")).unwrap_or_default();
    let config = Config::from_toml(&format!(
        r#"
        public_url = "https://pay.example.com"
        api_keys = ["{KEY}"]
        {webhook}
        [providers.mock]
        type = "mock"
        secret = "mock-secret"

        [providers.paytr]
        type = "paytr"
        merchant_id = "123456"
        merchant_key = "testkey1234567890"
        merchant_salt = "testsalt12345"
        test_mode = true
        "#
    ))
    .unwrap();
    router(AppState::new(config).unwrap())
}

async fn call(
    app: &Router,
    method: Method,
    uri: &str,
    body: Option<Value>,
    form: Option<String>,
) -> (StatusCode, axum::http::HeaderMap, String) {
    let mut req = Request::builder().method(method).uri(uri).header(header::AUTHORIZATION, format!("Bearer {KEY}"));
    let body = if let Some(json) = body {
        req = req.header(header::CONTENT_TYPE, "application/json");
        Body::from(json.to_string())
    } else if let Some(form) = form {
        req = req.header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        Body::from(form)
    } else {
        Body::empty()
    };
    let res = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, headers, String::from_utf8_lossy(&bytes).into_owned())
}

fn payment_body(provider: &str, order_id: &str, card: &str) -> Value {
    json!({
        "provider": provider,
        "order_id": order_id,
        "amount": "149.90",
        "currency": "TRY",
        "card": { "holder_name": "Ali Yilmaz", "number": card, "expiry_month": 12, "expiry_year": 2030, "cvv": "123" },
        "customer": { "id": "C1", "first_name": "Ali", "last_name": "Yilmaz", "email": "ali@example.com", "ip": "85.34.78.112",
                      "address": { "line": "Moda Cd. 1", "city": "Istanbul" } },
        "success_url": "https://shop.example.com/thanks",
        "failure_url": "https://shop.example.com/failed"
    })
}

/// Pulls the hidden fields of the form whose `outcome` is `outcome` out of the mock bank page.
fn bank_form(html: &str, outcome: &str) -> (String, String) {
    let marker = format!("name=\"outcome\" value=\"{outcome}\"");
    let at = html.find(&marker).unwrap();
    let start = html[..at].rfind("<form").unwrap();
    let end = at + html[at..].find("</form>").unwrap();
    let form = &html[start..end];
    let action = form.split("action=\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for part in form.split("<input").skip(1) {
        let name = part.split("name=\"").nth(1).unwrap().split('"').next().unwrap();
        let value = part.split("value=\"").nth(1).unwrap().split('"').next().unwrap();
        ser.append_pair(name, value);
    }
    (action, ser.finish())
}

#[tokio::test]
async fn mock_payment_round_trip_with_webhook_and_refund() {
    let hooks = MockServer::start().await;
    Mock::given(method("POST")).and(path("/hooks")).respond_with(ResponseTemplate::new(200)).mount(&hooks).await;
    let app = app(Some(&format!("{}/hooks", hooks.uri())));

    // 1. create
    let (status, _, body) =
        call(&app, Method::POST, "/v1/payments", Some(payment_body("mock", "ORD-1", "4111111111111111")), None).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let created: Value = serde_json::from_str(&body).unwrap();
    let redirect = created["redirect_url"].as_str().unwrap().replace("https://pay.example.com", "");

    // 2. the 3D Secure page is served exactly once
    let (status, headers, page) = call(&app, Method::GET, &redirect, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");
    assert!(page.contains("411111******1111"));
    assert!(!page.contains("4111111111111111"), "full card number must not reach the page");
    let (status, _, _) = call(&app, Method::GET, &redirect, None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 3. the shopper approves at the bank; the bank posts back to our callback
    let (action, form) = bank_form(&page, "approved");
    assert_eq!(action, "https://pay.example.com/v1/callback/mock/ORD-1");
    let (status, headers, _) = call(&app, Method::POST, "/v1/callback/mock/ORD-1", None, Some(form.clone())).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers[header::LOCATION], "https://shop.example.com/thanks?order_id=ORD-1&status=approved");

    // a replayed callback changes nothing
    let (status, headers, _) = call(&app, Method::POST, "/v1/callback/mock/ORD-1", None, Some(form)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(headers[header::LOCATION], "https://shop.example.com/thanks?order_id=ORD-1&status=approved");

    // 4. state
    let (_, _, body) = call(&app, Method::GET, "/v1/payments/ORD-1", None, None).await;
    let rec: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rec["status"], "approved");
    assert_eq!(rec["amount"], "149.90");
    assert_eq!(rec["auth_code"], "123456");

    // 5. partial then full refund
    let (status, _, body) =
        call(&app, Method::POST, "/v1/payments/ORD-1/refund", Some(json!({ "amount": "49.90" })), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["payment"]["status"], "partially_refunded");
    let (status, _, body) =
        call(&app, Method::POST, "/v1/payments/ORD-1/refund", Some(json!({ "amount": "100.01" })), None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "over-refund must be refused: {body}");
    let (_, _, body) = call(&app, Method::POST, "/v1/payments/ORD-1/refund", None, None).await;
    let refunded: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(refunded["amount"], "100.00");
    assert_eq!(refunded["payment"]["status"], "refunded");

    // 6. webhooks arrive signed
    let mut received: Vec<WireRequest> = Vec::new();
    for _ in 0..50 {
        received = hooks.received_requests().await.unwrap();
        if received.len() >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(received.len(), 3);
    let mut kinds = Vec::new();
    for req in &received {
        let body = String::from_utf8_lossy(&req.body);
        let sig = req.headers.get("tahsilat-signature").unwrap().to_str().unwrap();
        let (t, v1) = sig.split_once(",v1=").unwrap();
        let t = t.trim_start_matches("t=");
        assert_eq!(v1, hmac_sha256_hex(WEBHOOK_SECRET, &format!("{t}.{body}")));
        let event: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(event["data"]["order_id"], "ORD-1");
        kinds.push(event["type"].as_str().unwrap().to_string());
    }
    kinds.sort();
    assert_eq!(kinds, ["payment.approved", "payment.refunded", "payment.refunded"]);
}

#[tokio::test]
async fn declined_card_goes_to_failure_url() {
    let app = app(None);
    let (_, _, body) =
        call(&app, Method::POST, "/v1/payments", Some(payment_body("mock", "ORD-2", "4000000000000002")), None).await;
    let redirect = serde_json::from_str::<Value>(&body).unwrap()["redirect_url"]
        .as_str()
        .unwrap()
        .replace("https://pay.example.com", "");
    let (_, _, page) = call(&app, Method::GET, &redirect, None, None).await;
    assert!(!page.contains("value=\"approved\""), "the decline test card cannot be approved");
    let (_, form) = bank_form(&page, "declined");
    let (_, headers, _) = call(&app, Method::POST, "/v1/callback/mock/ORD-2", None, Some(form)).await;
    assert_eq!(headers[header::LOCATION], "https://shop.example.com/failed?order_id=ORD-2&status=declined");
}

#[tokio::test]
async fn forged_callback_is_rejected_and_payment_stays_pending() {
    let app = app(None);
    call(&app, Method::POST, "/v1/payments", Some(payment_body("mock", "ORD-3", "4111111111111111")), None).await;
    let forged = "order_id=ORD-3&amount=149.90&currency=TRY&installment=1&outcome=approved&signature=deadbeef";
    let (status, _, _) = call(&app, Method::POST, "/v1/callback/mock/ORD-3", None, Some(forged.into())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (_, _, body) = call(&app, Method::GET, "/v1/payments/ORD-3", None, None).await;
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["status"], "pending");
}

#[tokio::test]
async fn paytr_notification_finishes_the_payment_once() {
    let app = app(None);
    let (status, _, body) =
        call(&app, Method::POST, "/v1/payments", Some(payment_body("paytr", "ORD4", "4355084355084358")), None).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");

    // shopper returns before the notification: pending
    let (_, headers, _) = call(&app, Method::GET, "/v1/callback/paytr/ORD4?result=ok", None, None).await;
    assert_eq!(headers[header::LOCATION], "https://shop.example.com/thanks?order_id=ORD4&status=pending");

    let paytr = tahsilat::providers::paytr::Paytr::new(tahsilat::providers::paytr::PaytrConfig::new(
        "123456",
        "testkey1234567890",
        "testsalt12345",
    ));
    let hash = paytr.callback_hash("ORD4", "success", "14990");
    let form: String = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("merchant_oid", "ORD4"),
            ("status", "success"),
            ("total_amount", "14990"),
            ("payment_amount", "14990"),
            ("currency", "TL"),
            ("installment_count", "1"),
            ("hash", &hash),
        ])
        .finish();
    for _ in 0..2 {
        let (status, headers, body) = call(&app, Method::POST, "/v1/notify/paytr", None, Some(form.clone())).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "OK"));
        assert_eq!(headers[header::CONTENT_TYPE], "text/plain");
    }
    let (_, _, body) = call(&app, Method::GET, "/v1/payments/ORD4", None, None).await;
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["status"], "approved");

    let (status, _, body) = call(&app, Method::POST, "/v1/notify/paytr", None, Some(form.replace("14990", "1"))).await;
    assert_eq!((status, body.as_str()), (StatusCode::BAD_REQUEST, "bad hash"));
}

#[tokio::test]
async fn api_guards() {
    let app = app(None);
    let res = app.clone().oneshot(Request::builder().uri("/v1/payments/X").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

    let (status, _, _) =
        call(&app, Method::POST, "/v1/payments", Some(payment_body("mock", "DUP", "4111111111111111")), None).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _, body) =
        call(&app, Method::POST, "/v1/payments", Some(payment_body("mock", "DUP", "4111111111111111")), None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");

    let (status, _, body) =
        call(&app, Method::POST, "/v1/payments", Some(payment_body("mock", "BADCARD", "4111111111111112")), None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(body.contains("Luhn"));

    let (status, _, _) =
        call(&app, Method::POST, "/v1/payments", Some(payment_body("nope", "X1", "4111111111111111")), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _, body) =
        call(&app, Method::GET, "/v1/installments?provider=mock&bin=411111&amount=100.00", None, None).await;
    assert_eq!(status, StatusCode::OK);
    let info: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(info["options"][0], json!({ "count": 1, "monthly": "100.00", "total": "100.00" }));
}

async fn open_bank_page(app: &Router, order_id: &str, card: &str) -> String {
    let (status, _, body) =
        call(app, Method::POST, "/v1/payments", Some(payment_body("mock", order_id, card)), None).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let redirect = serde_json::from_str::<Value>(&body).unwrap()["redirect_url"]
        .as_str()
        .unwrap()
        .replace("https://pay.example.com", "");
    call(app, Method::GET, &redirect, None, None).await.2
}

async fn status_of(app: &Router, order_id: &str) -> String {
    let (_, _, body) = call(app, Method::GET, &format!("/v1/payments/{order_id}"), None, None).await;
    serde_json::from_str::<Value>(&body).unwrap()["status"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn a_callback_for_another_order_is_refused_before_completion() {
    let app = app(None);
    let page_a = open_bank_page(&app, "ORD-A", "4111111111111111").await;
    open_bank_page(&app, "ORD-B", "4111111111111111").await;

    // A's valid, signed approval replayed against B: refused, and neither order moves.
    let (_, form_a) = bank_form(&page_a, "approved");
    let (status, _, _) = call(&app, Method::POST, "/v1/callback/mock/ORD-B", None, Some(form_a.clone())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(status_of(&app, "ORD-A").await, "pending");
    assert_eq!(status_of(&app, "ORD-B").await, "pending");

    // A's own callback still completes A.
    let (status, _, _) = call(&app, Method::POST, "/v1/callback/mock/ORD-A", None, Some(form_a)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    assert_eq!(status_of(&app, "ORD-A").await, "approved");
}

#[tokio::test]
async fn browser_callback_providers_have_no_notify_endpoint() {
    let app = app(None);
    let page = open_bank_page(&app, "ORD-N", "4111111111111111").await;
    let (_, form) = bank_form(&page, "declined");
    let (status, _, _) = call(&app, Method::POST, "/v1/notify/mock", None, Some(form)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(status_of(&app, "ORD-N").await, "pending");
}

#[tokio::test]
async fn refresh_never_rolls_back_a_finished_payment() {
    let app = app(None);
    let page = open_bank_page(&app, "ORD-R", "4111111111111111").await;
    let (_, form) = bank_form(&page, "approved");
    call(&app, Method::POST, "/v1/callback/mock/ORD-R", None, Some(form)).await;
    call(&app, Method::POST, "/v1/payments/ORD-R/refund", None, None).await;
    // The mock provider has no status endpoint; a finished payment doesn't ask it.
    let (status, _, body) = call(&app, Method::GET, "/v1/payments/ORD-R?refresh=true", None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["status"], "refunded");
}

#[tokio::test]
async fn concurrent_refunds_never_exceed_the_captured_amount() {
    let app = app(None);
    let page = open_bank_page(&app, "ORD-C", "4111111111111111").await;
    let (_, form) = bank_form(&page, "approved");
    call(&app, Method::POST, "/v1/callback/mock/ORD-C", None, Some(form)).await;

    let refunds = (0..8).map(|_| call(&app, Method::POST, "/v1/payments/ORD-C/refund", None, None));
    let results = futures_join_all(refunds).await;
    let ok = results.iter().filter(|(s, _, b)| *s == StatusCode::OK && b.contains("\"success\":true")).count();
    assert_eq!(ok, 1, "exactly one full refund may succeed: {results:?}");
    let (_, _, body) = call(&app, Method::GET, "/v1/payments/ORD-C", None, None).await;
    let rec: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(rec["refunded_amount"], "149.90");
    assert_eq!(rec["status"], "refunded");
}

async fn futures_join_all<F: std::future::Future>(futures: impl Iterator<Item = F>) -> Vec<F::Output> {
    let handles: Vec<_> = futures.map(Box::pin).collect();
    let mut out = Vec::new();
    // Poll them together so they genuinely interleave on the test runtime.
    let mut pending: Vec<_> = handles.into_iter().map(Some).collect();
    std::future::poll_fn(|cx| {
        let mut done = true;
        for slot in pending.iter_mut() {
            if let Some(f) = slot {
                match f.as_mut().poll(cx) {
                    std::task::Poll::Ready(v) => {
                        out.push(v);
                        *slot = None;
                    }
                    std::task::Poll::Pending => done = false,
                }
            }
        }
        if done {
            std::task::Poll::Ready(())
        } else {
            std::task::Poll::Pending
        }
    })
    .await;
    out
}
