//! The REST API: routing, middleware and thin handlers over the use cases.
//! Handlers decode a request, call one use case and encode the answer; every
//! decision lives in `application` and `domain`.

mod auth;
mod callbacks;
mod demo;
mod dto;
mod error;
mod extract;
mod pages;
mod payments;
mod providers;

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{HeaderName, Request, StatusCode};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use tahsilat::crypto::random_alphanumeric;
use tower_http::request_id::{MakeRequestId, PropagateRequestIdLayer, RequestId, SetRequestIdLayer};
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::application::Payments;

/// Largest request body the API accepts.
const BODY_LIMIT: usize = 64 * 1024;

/// What the handlers need. Built by [`AppState::new`](crate::AppState::new).
pub struct AppState {
    pub(crate) payments: Arc<Payments>,
    /// Bearer tokens accepted on the `/v1` API.
    pub(crate) api_keys: Vec<String>,
    pub(crate) demo: bool,
}

type S = Arc<AppState>;

#[derive(Clone, Default)]
struct RandomRequestId;

impl MakeRequestId for RandomRequestId {
    fn make_request_id<B>(&mut self, _: &Request<B>) -> Option<RequestId> {
        format!("req_{}", random_alphanumeric(20)).parse().ok().map(RequestId::new)
    }
}

pub fn router(state: S) -> Router {
    // Behind the API key: the merchant's own calls.
    let api = Router::new()
        .route("/v1/providers", get(providers::list))
        .route("/v1/installments", get(providers::installments))
        .route("/v1/payments", post(payments::create).get(payments::list))
        .route("/v1/payments/{order_id}", get(payments::get))
        .route("/v1/payments/{order_id}/refund", post(payments::refund))
        .route("/v1/payments/{order_id}/cancel", post(payments::cancel))
        .route("/v1/payments/{order_id}/capture", post(payments::capture))
        .route("/v1/payments/{order_id}/events", get(payments::events))
        .route("/v1/events/{event_id}/resend", post(payments::resend_event))
        .route_layer(middleware::from_fn_with_state(state.clone(), auth::require_api_key));
    // Open: the shopper's browser and the providers, who authenticate by signature.
    let open = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(readyz))
        .route("/v1/3ds/{order_id}", get(callbacks::three_ds_page))
        .route("/v1/callback/{provider}/{order_id}", get(callbacks::callback).post(callbacks::callback))
        .route("/v1/notify/{provider}", post(callbacks::notify));
    let mut router = api.merge(open);
    if state.demo {
        router = router.route("/", get(demo::checkout)).route("/demo/result", get(demo::result));
    }
    let request_id = HeaderName::from_static("x-request-id");
    router
        .fallback(|| async { error::ApiError::NoSuchEndpoint })
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        // Provider calls time out after 45 s; nothing should take longer than this.
        .layer(TimeoutLayer::with_status_code(StatusCode::GATEWAY_TIMEOUT, Duration::from_secs(60)))
        .layer(PropagateRequestIdLayer::new(request_id.clone()))
        .layer(TraceLayer::new_for_http().make_span_with(|req: &Request<_>| {
            let id = req.headers().get("x-request-id").and_then(|v| v.to_str().ok()).unwrap_or_default();
            // The path only: query strings can carry one-time tokens.
            tracing::info_span!("http", method = %req.method(), path = %req.uri().path(), request_id = %id)
        }))
        .layer(SetRequestIdLayer::new(request_id, RandomRequestId))
        .with_state(state)
}

async fn readyz(State(s): State<S>) -> Response {
    if s.payments.is_ready() {
        "ready".into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "database unavailable").into_response()
    }
}
