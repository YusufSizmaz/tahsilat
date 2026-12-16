//! How an [`AppError`] is told to API clients: `{"error": {"code", "message"}}`.

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use tahsilat::Error as GatewayError;

use crate::application::AppError;
use crate::domain::payment::Violation;

pub enum ApiError {
    Unauthorized,
    NoSuchEndpoint,
    /// The request could not be decoded.
    InvalidRequest {
        status: StatusCode,
        message: String,
    },
    App(AppError),
}

pub type ApiResult<T> = Result<T, ApiError>;

impl From<AppError> for ApiError {
    fn from(e: AppError) -> Self {
        ApiError::App(e)
    }
}

impl From<JsonRejection> for ApiError {
    fn from(r: JsonRejection) -> Self {
        let status = if r.status() == StatusCode::PAYLOAD_TOO_LARGE { r.status() } else { StatusCode::BAD_REQUEST };
        ApiError::InvalidRequest { status, message: r.body_text() }
    }
}

impl From<QueryRejection> for ApiError {
    fn from(r: QueryRejection) -> Self {
        ApiError::InvalidRequest { status: StatusCode::BAD_REQUEST, message: r.body_text() }
    }
}

/// The status and machine-readable code of an application error.
fn classify(e: &AppError) -> (StatusCode, &'static str) {
    match e {
        AppError::Gateway(g) => match g {
            GatewayError::Validation(_) => (StatusCode::UNPROCESSABLE_ENTITY, "validation_error"),
            GatewayError::Unsupported { .. } => (StatusCode::NOT_IMPLEMENTED, "unsupported"),
            GatewayError::InvalidSignature(_) => (StatusCode::BAD_REQUEST, "invalid_signature"),
            GatewayError::Provider { .. } => (StatusCode::BAD_GATEWAY, "provider_error"),
            GatewayError::Protocol(_) | GatewayError::Http(_) => (StatusCode::BAD_GATEWAY, "provider_unreachable"),
        },
        AppError::Rule(v) => match v {
            Violation::Invalid(_) => (StatusCode::UNPROCESSABLE_ENTITY, "validation_error"),
            Violation::NotRefundable(_) => (StatusCode::CONFLICT, "not_refundable"),
            Violation::NotCancellable(_) => (StatusCode::CONFLICT, "not_cancellable"),
            Violation::NotCapturable(_) => (StatusCode::CONFLICT, "not_capturable"),
        },
        AppError::UnknownProvider(_) => (StatusCode::NOT_FOUND, "unknown_provider"),
        AppError::PaymentNotFound(_) | AppError::EventNotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
        AppError::DuplicateOrder(_) => (StatusCode::CONFLICT, "duplicate_order"),
        AppError::OperationInProgress => (StatusCode::CONFLICT, "operation_in_progress"),
        AppError::WebhooksDisabled => (StatusCode::CONFLICT, "webhooks_disabled"),
        AppError::Internal => (StatusCode::INTERNAL_SERVER_ERROR, "internal_error"),
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message, payment) = match self {
            ApiError::Unauthorized => {
                (StatusCode::UNAUTHORIZED, "unauthorized", "missing or invalid API key".into(), None)
            }
            ApiError::NoSuchEndpoint => (StatusCode::NOT_FOUND, "not_found", "no such endpoint".into(), None),
            ApiError::InvalidRequest { status, message } => (status, "invalid_request", message, None),
            ApiError::App(e) => {
                let (status, code) = classify(&e);
                let message = e.to_string();
                // A retried request can tell itself from a real collision.
                let payment = match e {
                    AppError::DuplicateOrder(existing) => serde_json::to_value(&*existing).ok(),
                    _ => None,
                };
                (status, code, message, payment)
            }
        };
        let mut body = json!({ "error": { "code": code, "message": message } });
        if let Some(payment) = payment {
            body["payment"] = payment;
        }
        (status, Json(body)).into_response()
    }
}
