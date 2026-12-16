//! The browser-facing and provider-facing endpoints. They authenticate by
//! signature (or one-time token), not by API key, and answer with HTML or
//! plain text rather than JSON.

use std::collections::BTreeMap;

use axum::extract::{Path, RawForm, RawQuery, State};
use axum::http::{header, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};

use super::error::ApiError;
use super::{pages, S};
use crate::application::{CallbackOutcome, CallbackRequest, NotifyOutcome};

fn parse_pairs(raw: &[u8]) -> BTreeMap<String, String> {
    url::form_urlencoded::parse(raw).into_owned().collect()
}

/// The 3D Secure hand-off page, once, against its one-time token.
pub async fn three_ds_page(State(s): State<S>, Path(order_id): Path<String>, RawQuery(query): RawQuery) -> Response {
    let token = parse_pairs(query.as_deref().unwrap_or_default().as_bytes()).remove("t").unwrap_or_default();
    match s.payments.open_page(&order_id, &token) {
        Some(html) => ([(header::CACHE_CONTROL, "no-store"), (header::REFERRER_POLICY, "no-referrer")], Html(html))
            .into_response(),
        None => pages::respond(
            StatusCode::NOT_FOUND,
            "Bu ödeme sayfası artık geçerli değil.",
            "This payment page has expired or was already opened.",
        ),
    }
}

/// The shopper's browser comes back here from the bank / provider.
pub async fn callback(
    State(s): State<S>,
    Path((provider, order_id)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    RawForm(form): RawForm,
) -> Response {
    let req = CallbackRequest {
        provider,
        order_id,
        query: parse_pairs(query.as_deref().unwrap_or_default().as_bytes()),
        form: parse_pairs(&form),
    };
    match s.payments.complete_callback(req).await {
        Ok(CallbackOutcome::Redirect(url)) => Redirect::to(&url).into_response(),
        Ok(CallbackOutcome::UnknownProvider) => (StatusCode::NOT_FOUND, "unknown provider").into_response(),
        Ok(CallbackOutcome::NotFound) => pages::payment_not_found(),
        Ok(CallbackOutcome::Invalid) => pages::invalid_callback(),
        Ok(CallbackOutcome::Busy) => pages::respond(
            StatusCode::CONFLICT,
            "Ödemeniz işleniyor, lütfen bekleyin.",
            "Your payment is being processed.",
        ),
        Err(e) => ApiError::from(e).into_response(),
    }
}

/// Server-to-server notification (PayTR "Bildirim URL"). Answers `OK` once the
/// result is verified and stored, including failed and duplicate notifications.
pub async fn notify(State(s): State<S>, Path(provider): Path<String>, RawForm(form): RawForm) -> Response {
    match s.payments.notify(provider, parse_pairs(&form)).await {
        Ok(NotifyOutcome::Acknowledged) => ([(header::CONTENT_TYPE, "text/plain")], "OK").into_response(),
        Ok(NotifyOutcome::NoEndpoint) => {
            (StatusCode::NOT_FOUND, "no notification endpoint for this provider").into_response()
        }
        Ok(NotifyOutcome::UnknownOrder) => (StatusCode::SERVICE_UNAVAILABLE, "unknown order").into_response(),
        Ok(NotifyOutcome::Rejected) => (StatusCode::BAD_REQUEST, "bad hash").into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "error").into_response(),
    }
}
