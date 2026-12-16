use axum::extract::{Request, State};
use axum::http::header;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tahsilat::crypto::ct_eq;

use super::error::ApiError;
use super::S;

/// Rejects a request without a valid `Authorization: Bearer <api key>`.
/// Runs before the body is read, so an unauthenticated caller learns nothing
/// about the request format.
pub async fn require_api_key(State(s): State<S>, req: Request, next: Next) -> Response {
    let token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default();
    if !token.is_empty() && s.api_keys.iter().any(|k| ct_eq(k, token)) {
        next.run(req).await
    } else {
        ApiError::Unauthorized.into_response()
    }
}
