use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;

use super::dto::{
    CreatedBody, EventsBody, OperationBody, OperationResponse, PaymentListBody, RefreshQuery, ResentBody,
};
use super::error::ApiResult;
use super::extract::{ApiJson, ApiQuery, JsonOrDefault};
use super::S;
use crate::application::{CreatePayment, ListPayments};
use crate::domain::payment::PaymentRecord;

pub async fn create(
    State(s): State<S>,
    ApiJson(body): ApiJson<CreatePayment>,
) -> ApiResult<(StatusCode, Json<CreatedBody>)> {
    Ok((StatusCode::CREATED, Json(s.payments.create(body).await?.into())))
}

pub async fn list(State(s): State<S>, ApiQuery(q): ApiQuery<ListPayments>) -> ApiResult<Json<PaymentListBody>> {
    Ok(Json(s.payments.list(q)?.into()))
}

pub async fn get(
    State(s): State<S>,
    Path(order_id): Path<String>,
    ApiQuery(q): ApiQuery<RefreshQuery>,
) -> ApiResult<Json<PaymentRecord>> {
    Ok(Json(s.payments.get(&order_id, q.refresh).await?))
}

pub async fn events(State(s): State<S>, Path(order_id): Path<String>) -> ApiResult<Json<EventsBody>> {
    Ok(Json(EventsBody { events: s.payments.events(&order_id)? }))
}

pub async fn resend_event(State(s): State<S>, Path(event_id): Path<String>) -> ApiResult<Json<ResentBody>> {
    s.payments.resend_event(&event_id)?;
    Ok(Json(ResentBody { id: event_id, state: "pending" }))
}

pub async fn refund(
    State(s): State<S>,
    Path(order_id): Path<String>,
    JsonOrDefault(body): JsonOrDefault<OperationBody>,
) -> ApiResult<Json<OperationResponse>> {
    Ok(Json(s.payments.refund(&order_id, body.amount, body.ip).await?.into()))
}

pub async fn capture(
    State(s): State<S>,
    Path(order_id): Path<String>,
    JsonOrDefault(body): JsonOrDefault<OperationBody>,
) -> ApiResult<Json<OperationResponse>> {
    Ok(Json(s.payments.capture(&order_id, body.amount, body.ip).await?.into()))
}

pub async fn cancel(
    State(s): State<S>,
    Path(order_id): Path<String>,
    JsonOrDefault(body): JsonOrDefault<OperationBody>,
) -> ApiResult<Json<OperationResponse>> {
    Ok(Json(s.payments.cancel(&order_id, body.ip).await?.into()))
}
