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
const WEBHOOK_SECRET: &str = "whsec_test_0123456789";

fn app(webhook_url: Option<&str>) -> Router {
    app_with_db(webhook_url, None)
}

fn app_with_db(webhook_url: Option<&str>, database: Option<&str>) -> Router {
    let webhook =
        webhook_url.map(|u| format!("[webhook]\nurl = \"{u}\"\nsecret = \"{WEBHOOK_SECRET}\"\n")).unwrap_or_default();
    let database = database.map(|d| format!("database = \"{d}\"\n")).unwrap_or_default();
    let config = Config::from_toml(&format!(
        r#"
        public_url = "https://pay.example.com"
        api_keys = ["{KEY}"]
        {database}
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
        # Never the real PayTR: a closed local port, so provider calls fail fast.
        base_url = "http://127.0.0.1:9"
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

async fn approve(app: &Router, order_id: &str) {
    let page = open_bank_page(app, order_id, "4111111111111111").await;
    let (_, form) = bank_form(&page, "approved");
    let (status, _, _) = call(app, Method::POST, &format!("/v1/callback/mock/{order_id}"), None, Some(form)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn payments_survive_a_restart() {
    let dir = std::env::temp_dir().join(format!("tahsilat-api-{}", tahsilat::crypto::random_alphanumeric(8)));
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("t.db");
    let db = db.to_str().unwrap();
    approve(&app_with_db(None, Some(db)), "ORD-P").await;

    let restarted = app_with_db(None, Some(db));
    assert_eq!(status_of(&restarted, "ORD-P").await, "approved");
    let (status, _, body) = call(&restarted, Method::POST, "/v1/payments/ORD-P/refund", None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _, body) =
        call(&restarted, Method::POST, "/v1/payments", Some(payment_body("mock", "ORD-P", "4111111111111111")), None)
            .await;
    assert_eq!(status, StatusCode::CONFLICT, "order ids stay taken after a restart: {body}");
    let err: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(err["error"]["code"], "duplicate_order");
    assert_eq!(err["payment"]["status"], "refunded", "the 409 carries the existing payment");
    std::fs::remove_dir_all(dir).ok();
}

#[tokio::test]
async fn list_payments_newest_first_with_paging() {
    let app = app(None);
    for id in ["L1", "L2", "L3"] {
        open_bank_page(&app, id, "4111111111111111").await;
    }
    approve(&app, "L4").await;
    let (status, _, body) = call(&app, Method::GET, "/v1/payments?status=pending&limit=2", None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(page["payments"].as_array().unwrap().len(), 2);
    assert!(page["payments"].as_array().unwrap().iter().all(|p| p["status"] == "pending"));
    let cursor = page["next_cursor"].as_str().unwrap();
    let (_, _, body) =
        call(&app, Method::GET, &format!("/v1/payments?status=pending&limit=2&cursor={cursor}"), None, None).await;
    let rest: Value = serde_json::from_str(&body).unwrap();
    let mut seen: Vec<&str> =
        page["payments"].as_array().unwrap().iter().map(|p| p["order_id"].as_str().unwrap()).collect();
    seen.extend(rest["payments"].as_array().unwrap().iter().map(|p| p["order_id"].as_str().unwrap()));
    seen.sort();
    assert_eq!(seen, ["L1", "L2", "L3"], "created in the same second, none skipped or repeated");
    let (status, _, _) = call(&app, Method::GET, "/v1/payments?cursor=nonsense", None, None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (_, _, body) = call(&app, Method::GET, "/v1/payments?status=approved", None, None).await;
    let approved: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(approved["payments"][0]["order_id"], "L4");
    assert!(approved["next_cursor"].is_null());
}

#[tokio::test]
async fn failed_webhooks_are_listed_and_can_be_resent() {
    let hooks = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/hooks"))
        .respond_with(ResponseTemplate::new(500))
        .up_to_n_times(1)
        .mount(&hooks)
        .await;
    Mock::given(method("POST")).and(path("/hooks")).respond_with(ResponseTemplate::new(200)).mount(&hooks).await;
    let app = app(Some(&format!("{}/hooks", hooks.uri())));
    approve(&app, "ORD-W").await;

    let mut events = Value::Null;
    for _ in 0..60 {
        let (_, _, body) = call(&app, Method::GET, "/v1/payments/ORD-W/events", None, None).await;
        events = serde_json::from_str(&body).unwrap();
        if events["events"][0]["attempts"].as_u64() >= Some(1) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let event = &events["events"][0];
    assert_eq!(event["type"], "payment.approved");
    assert_eq!(event["state"], "pending", "a 500 schedules a retry: {events}");
    assert_eq!(event["last_error"], "HTTP 500 Internal Server Error");

    // Don't wait for the backoff: resend now.
    let id = event["id"].as_str().unwrap().to_string();
    let (status, _, body) = call(&app, Method::POST, &format!("/v1/events/{id}/resend"), None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for _ in 0..60 {
        let (_, _, body) = call(&app, Method::GET, "/v1/payments/ORD-W/events", None, None).await;
        events = serde_json::from_str(&body).unwrap();
        if events["events"][0]["state"] == "delivered" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(events["events"][0]["state"], "delivered");
    let (status, _, _) = call(&app, Method::POST, "/v1/events/evt_nope/resend", None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn errors_are_json_and_requests_carry_an_id() {
    let app = app(None);
    let req = Request::builder()
        .method(Method::POST)
        .uri("/v1/payments")
        .header(header::AUTHORIZATION, format!("Bearer {KEY}"))
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from("{not json"))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert!(res.headers().get("x-request-id").unwrap().to_str().unwrap().starts_with("req_"));
    let body: Value = serde_json::from_slice(&res.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["error"]["code"], "invalid_request");

    // An amount as a JSON number is refused with the same error shape.
    let mut payment = payment_body("mock", "ORD-J", "4111111111111111");
    payment["amount"] = json!(149.9);
    let (status, _, body) = call(&app, Method::POST, "/v1/payments", Some(payment), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["error"]["code"], "invalid_request");

    let big = "x".repeat(70 * 1024);
    let (status, _, _) = call(&app, Method::POST, "/v1/notify/paytr", None, Some(big)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

    let (status, _, body) = call(&app, Method::GET, "/v1/nope", None, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["error"]["code"], "not_found");
    let (status, _, _) = call(&app, Method::GET, "/readyz", None, None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_verified_notification_for_an_unknown_order_is_not_acknowledged() {
    let app = app(None);
    let paytr = tahsilat::providers::paytr::Paytr::new(tahsilat::providers::paytr::PaytrConfig::new(
        "123456",
        "testkey1234567890",
        "testsalt12345",
    ));
    let hash = paytr.callback_hash("GHOST1", "success", "100");
    let form: String = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([("merchant_oid", "GHOST1"), ("status", "success"), ("total_amount", "100"), ("hash", &hash)])
        .finish();
    let (status, _, body) = call(&app, Method::POST, "/v1/notify/paytr", None, Some(form)).await;
    assert_ne!(body, "OK", "PayTR must keep retrying instead of the payment being lost");
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn cancel_voids_an_approved_payment_once() {
    let app = app(None);
    approve(&app, "ORD-V").await;
    let (status, _, body) = call(&app, Method::POST, "/v1/payments/ORD-V/cancel", None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["payment"]["status"], "cancelled");
    let (status, _, _) = call(&app, Method::POST, "/v1/payments/ORD-V/cancel", None, None).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _, _) = call(&app, Method::POST, "/v1/payments/ORD-V/refund", None, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "a cancelled payment can't be refunded");
}

/// Creates a payment from `body`, opens its page and posts the bank's `outcome` form.
async fn pay_with(app: &Router, body: Value, outcome: &str) -> String {
    let order_id = body["order_id"].as_str().unwrap().to_string();
    let (status, _, created) = call(app, Method::POST, "/v1/payments", Some(body), None).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let redirect = serde_json::from_str::<Value>(&created).unwrap()["redirect_url"]
        .as_str()
        .unwrap()
        .replace("https://pay.example.com", "");
    let page = call(app, Method::GET, &redirect, None, None).await.2;
    let (_, form) = bank_form(&page, outcome);
    let (status, _, _) = call(app, Method::POST, &format!("/v1/callback/mock/{order_id}"), None, Some(form)).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    page
}

#[tokio::test]
async fn hosted_payment_needs_no_card() {
    let app = app(None);
    let mut body = payment_body("mock", "H1", "");
    body.as_object_mut().unwrap().remove("card");
    body["max_installment"] = json!(6);
    let page = pay_with(&app, body, "approved").await;
    assert!(
        page.contains("Ödeme sayfası") && page.contains("Bu sayfada girilir"),
        "the provider's page takes the card"
    );
    assert_eq!(status_of(&app, "H1").await, "approved");
}

#[tokio::test]
async fn preauth_is_held_then_captured_for_less_and_refunds_stop_there() {
    let app = app(None);
    let mut body = payment_body("mock", "PA1", "4111111111111111");
    body["preauth"] = json!(true);
    pay_with(&app, body, "authorized").await;
    assert_eq!(status_of(&app, "PA1").await, "authorized");

    let (status, _, out) = call(&app, Method::POST, "/v1/payments/PA1/refund", None, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "nothing to refund before capture: {out}");
    let (status, _, out) =
        call(&app, Method::POST, "/v1/payments/PA1/capture", Some(json!({ "amount": "200.00" })), None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "never above the hold: {out}");

    let (status, _, out) =
        call(&app, Method::POST, "/v1/payments/PA1/capture", Some(json!({ "amount": "100.00" })), None).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    let out: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(out["payment"]["status"], "approved");
    assert_eq!(out["payment"]["captured_amount"], "100.00");

    let (status, _, out) = call(&app, Method::POST, "/v1/payments/PA1/capture", None, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "captured once only: {out}");
    let (status, _, out) =
        call(&app, Method::POST, "/v1/payments/PA1/refund", Some(json!({ "amount": "100.01" })), None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "refunds stop at the captured amount: {out}");
    let (status, _, out) = call(&app, Method::POST, "/v1/payments/PA1/refund", None, None).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(status_of(&app, "PA1").await, "refunded");
}

#[tokio::test]
async fn an_authorization_can_be_released() {
    let app = app(None);
    let mut body = payment_body("mock", "PA2", "4111111111111111");
    body["preauth"] = json!(true);
    pay_with(&app, body, "authorized").await;
    let (status, _, out) = call(&app, Method::POST, "/v1/payments/PA2/cancel", None, None).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert_eq!(status_of(&app, "PA2").await, "cancelled");
}

#[tokio::test]
async fn preauth_without_a_card_is_refused() {
    let app = app(None);
    let mut body = payment_body("mock", "PA3", "");
    body.as_object_mut().unwrap().remove("card");
    body["preauth"] = json!(true);
    let (status, _, out) = call(&app, Method::POST, "/v1/payments", Some(body), None).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{out}");
    let (status, _, _) =
        call(&app, Method::POST, "/v1/payments", Some(payment_body("mock", "PA3", "4111111111111111")), None).await;
    assert_eq!(status, StatusCode::CREATED, "the refused order id is free again");
}

#[tokio::test]
async fn a_signed_success_after_a_failed_attempt_wins() {
    // The PayTR iFrame lets the shopper retry with another card after a failure.
    let app = app(None);
    let mut body = payment_body("paytr", "ORD5", "");
    body.as_object_mut().unwrap().remove("card");
    let (status, _, out) = call(&app, Method::POST, "/v1/payments", Some(body), None).await;
    // PayTR points at a closed local port here, so get-token fails; reserve the
    // order through a card payment instead.
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{out}");
    let (status, _, _) =
        call(&app, Method::POST, "/v1/payments", Some(payment_body("paytr", "ORD5", "4355084355084358")), None).await;
    assert_eq!(status, StatusCode::CREATED, "a failed start frees the order id");

    let paytr = tahsilat::providers::paytr::Paytr::new(tahsilat::providers::paytr::PaytrConfig::new(
        "123456",
        "testkey1234567890",
        "testsalt12345",
    ));
    let notify = |status: &str, total: &str| {
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("merchant_oid", "ORD5"),
                ("status", status),
                ("total_amount", total),
                ("hash", &paytr.callback_hash("ORD5", status, total)),
            ])
            .finish()
    };
    call(&app, Method::POST, "/v1/notify/paytr", None, Some(notify("failed", "0"))).await;
    assert_eq!(status_of(&app, "ORD5").await, "declined");
    call(&app, Method::POST, "/v1/notify/paytr", None, Some(notify("success", "14990"))).await;
    assert_eq!(status_of(&app, "ORD5").await, "approved");
    // ...but a late failure never undoes a success.
    call(&app, Method::POST, "/v1/notify/paytr", None, Some(notify("failed", "0"))).await;
    assert_eq!(status_of(&app, "ORD5").await, "approved");
}
