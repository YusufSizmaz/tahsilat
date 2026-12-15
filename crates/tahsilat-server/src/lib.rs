//! `tahsilat-server`: one REST API and signed webhooks over every provider the
//! `tahsilat` crate supports. See the README for the API reference.

pub mod config;
mod demo;
pub mod store;
pub mod webhook;

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{
    DefaultBodyLimit, FromRequest, FromRequestParts, OptionalFromRequest, Path, RawForm, RawQuery, State,
};
use axum::http::{header, request::Parts, HeaderMap, HeaderName, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::json;
use tahsilat::crypto::{ct_eq, random_alphanumeric};
use tahsilat::{
    Amount, BasketItem, Callback, CancelRequest, CaptureRequest, Card, Completion, Currency, Customer,
    Error as GatewayError, Gateway, HostedRequest, InstallmentQuery, Locale, Payment, PaymentRequest, PaymentStatus,
    RefundRequest, StatusRequest,
};
use tower_http::request_id::{MakeRequestId, PropagateRequestIdLayer, RequestId, SetRequestIdLayer};
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;

use crate::config::Config;
use crate::store::{now, status_str, PaymentRecord, Store};

pub struct AppState {
    pub config: Config,
    pub gateways: BTreeMap<String, Arc<dyn Gateway>>,
    pub store: Store,
}

/// A pending payment is checked with the provider once it is this old…
const RECONCILE_AFTER_SECS: u64 = 20 * 60;
/// …and again at most this often.
const RECONCILE_EVERY_SECS: u64 = 10 * 60;
/// Largest request body the API accepts.
const BODY_LIMIT: usize = 64 * 1024;
/// Largest `metadata` object, serialized.
const METADATA_LIMIT: usize = 4 * 1024;

impl AppState {
    pub fn new(config: Config) -> Result<Arc<AppState>, String> {
        let gateways = config.build_gateways()?;
        let store = Store::open(config.database.as_deref(), config.webhook.is_some())?;
        let webhook = config.webhook.clone();
        let wake = store.wake.clone();
        let state = Arc::new(AppState { config, gateways, store });
        if tokio::runtime::Handle::try_current().is_ok() {
            if let Some(webhook) = webhook {
                webhook::spawn_worker(Arc::downgrade(&state), webhook, wake);
            }
            spawn_maintenance(Arc::downgrade(&state));
        }
        Ok(state)
    }

    fn public_url(&self) -> &str {
        self.config.public_url.trim_end_matches('/')
    }
}

/// Every minute: expire unopened 3D Secure pages, and ask providers about
/// payments that stayed pending (the shopper closed the tab, a callback was lost).
fn spawn_maintenance(state: std::sync::Weak<AppState>) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            let Some(state) = state.upgrade() else { break };
            state.store.sweep_pages().await;
            let t = now();
            for order_id in state.store.stale_pending(t - RECONCILE_AFTER_SECS, t - RECONCILE_EVERY_SECS, 20).await {
                reconcile(&state, &order_id).await;
            }
        }
    });
}

/// Asks the provider about one pending payment and settles it if the answer is final.
async fn reconcile(s: &Arc<AppState>, order_id: &str) {
    s.store.mark_checked(order_id).await;
    let Some(_lock) = s.store.try_lock(order_id) else { return };
    let Some(rec) = s.store.get(order_id).await.filter(|r| !r.is_final()) else { return };
    let Some(gw) = s.gateways.get(&rec.provider) else { return };
    let req = StatusRequest { order_id: order_id.to_string(), provider_payment_id: rec.provider_payment_id.clone() };
    match gw.status(&req).await {
        Ok(p) if matches!(p.status, PaymentStatus::Approved | PaymentStatus::Authorized | PaymentStatus::Declined) => {
            tracing::info!(%order_id, status = status_str(p.status), "settled a pending payment from the provider's status");
            finish(s, order_id, &p).await;
        }
        Ok(_) | Err(GatewayError::Unsupported { .. }) => {}
        Err(e) => tracing::warn!(%order_id, error = %e, "status check failed"),
    }
}

type S = Arc<AppState>;

#[derive(Clone, Default)]
struct RandomRequestId;

impl MakeRequestId for RandomRequestId {
    fn make_request_id<B>(&mut self, _: &axum::http::Request<B>) -> Option<RequestId> {
        format!("req_{}", random_alphanumeric(20)).parse().ok().map(RequestId::new)
    }
}

pub fn router(state: S) -> Router {
    let mut router = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/readyz", get(readyz))
        .route("/v1/providers", get(list_providers))
        .route("/v1/payments", post(create_payment).get(list_payments))
        .route("/v1/payments/{order_id}", get(get_payment))
        .route("/v1/payments/{order_id}/refund", post(refund_payment))
        .route("/v1/payments/{order_id}/cancel", post(cancel_payment))
        .route("/v1/payments/{order_id}/capture", post(capture_payment))
        .route("/v1/payments/{order_id}/events", get(payment_events))
        .route("/v1/events/{event_id}/resend", post(resend_event))
        .route("/v1/installments", get(installments))
        .route("/v1/3ds/{order_id}", get(three_ds_page))
        .route("/v1/callback/{provider}/{order_id}", get(callback).post(callback))
        .route("/v1/notify/{provider}", post(notify));
    if state.config.demo {
        router = router.route("/", get(demo::checkout)).route("/demo/result", get(demo::result));
    }
    let request_id = HeaderName::from_static("x-request-id");
    router
        .fallback(|| async { ApiError::new(StatusCode::NOT_FOUND, "not_found", "no such endpoint") })
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        // Provider calls time out after 45 s; nothing should take longer than this.
        .layer(TimeoutLayer::with_status_code(StatusCode::GATEWAY_TIMEOUT, Duration::from_secs(60)))
        .layer(PropagateRequestIdLayer::new(request_id.clone()))
        .layer(TraceLayer::new_for_http().make_span_with(|req: &axum::http::Request<_>| {
            let id = req.headers().get("x-request-id").and_then(|v| v.to_str().ok()).unwrap_or_default();
            // The path only: query strings can carry one-time tokens.
            tracing::info_span!("http", method = %req.method(), path = %req.uri().path(), request_id = %id)
        }))
        .layer(SetRequestIdLayer::new(request_id, RandomRequestId))
        .with_state(state)
}

/// Runs a provider operation on its own task, so a client that disconnects
/// halfway can't abandon a capture or refund between "money moved" and
/// "result stored".
async fn detached<T: Send + 'static>(fut: impl Future<Output = T> + Send + 'static) -> Result<T, ApiError> {
    tokio::spawn(fut).await.map_err(|e| {
        tracing::error!(error = %e, "operation task failed");
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal_error", "the operation failed unexpectedly")
    })
}

// ------------------------------------------------------------------ errors

pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
    details: Option<serde_json::Value>,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        ApiError { status, code, message: message.into(), details: None }
    }

    fn with_payment(mut self, record: &PaymentRecord) -> Self {
        self.details = serde_json::to_value(record).ok();
        self
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = json!({ "error": { "code": self.code, "message": self.message } });
        if let Some(payment) = self.details {
            body["payment"] = payment;
        }
        (self.status, Json(body)).into_response()
    }
}

impl From<GatewayError> for ApiError {
    fn from(e: GatewayError) -> Self {
        let (status, code) = match &e {
            GatewayError::Validation(_) => (StatusCode::UNPROCESSABLE_ENTITY, "validation_error"),
            GatewayError::Unsupported { .. } => (StatusCode::NOT_IMPLEMENTED, "unsupported"),
            GatewayError::InvalidSignature(_) => (StatusCode::BAD_REQUEST, "invalid_signature"),
            GatewayError::Provider { .. } => (StatusCode::BAD_GATEWAY, "provider_error"),
            GatewayError::Protocol(_) | GatewayError::Http(_) => (StatusCode::BAD_GATEWAY, "provider_unreachable"),
        };
        ApiError::new(status, code, e.to_string())
    }
}

impl From<JsonRejection> for ApiError {
    fn from(r: JsonRejection) -> Self {
        let status = if r.status() == StatusCode::PAYLOAD_TOO_LARGE { r.status() } else { StatusCode::BAD_REQUEST };
        ApiError::new(status, "invalid_request", r.body_text())
    }
}

type ApiResult<T> = Result<T, ApiError>;

/// `Json` whose errors use the API's error shape.
struct ApiJson<T>(T);

impl<St: Send + Sync, T: DeserializeOwned> FromRequest<St> for ApiJson<T> {
    type Rejection = ApiError;

    async fn from_request(req: axum::extract::Request, state: &St) -> Result<Self, Self::Rejection> {
        Ok(ApiJson(<Json<T> as FromRequest<St>>::from_request(req, state).await?.0))
    }
}

impl<St: Send + Sync, T: DeserializeOwned> OptionalFromRequest<St> for ApiJson<T> {
    type Rejection = ApiError;

    async fn from_request(req: axum::extract::Request, state: &St) -> Result<Option<Self>, Self::Rejection> {
        let json = <Json<T> as OptionalFromRequest<St>>::from_request(req, state).await?;
        Ok(json.map(|Json(v)| ApiJson(v)))
    }
}

/// `Query` whose errors use the API's error shape.
struct ApiQuery<T>(T);

impl<St: Send + Sync, T: DeserializeOwned> FromRequestParts<St> for ApiQuery<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &St) -> Result<Self, Self::Rejection> {
        <axum::extract::Query<T> as FromRequestParts<St>>::from_request_parts(parts, state)
            .await
            .map(|q| ApiQuery(q.0))
            .map_err(|r: QueryRejection| ApiError::new(StatusCode::BAD_REQUEST, "invalid_request", r.body_text()))
    }
}

fn authorize(state: &AppState, headers: &HeaderMap) -> ApiResult<()> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default();
    if !token.is_empty() && state.config.api_keys.iter().any(|k| ct_eq(k, token)) {
        Ok(())
    } else {
        Err(ApiError::new(StatusCode::UNAUTHORIZED, "unauthorized", "missing or invalid API key"))
    }
}

fn gateway<'a>(state: &'a AppState, name: &str) -> ApiResult<&'a Arc<dyn Gateway>> {
    state.gateways.get(name).ok_or_else(|| {
        ApiError::new(StatusCode::NOT_FOUND, "unknown_provider", format!("no provider named `{name}` is configured"))
    })
}

async fn record(state: &AppState, order_id: &str) -> ApiResult<PaymentRecord> {
    state.store.get(order_id).await.ok_or_else(|| {
        ApiError::new(StatusCode::NOT_FOUND, "not_found", format!("no payment with order_id `{order_id}`"))
    })
}

fn busy() -> ApiError {
    ApiError::new(StatusCode::CONFLICT, "operation_in_progress", "another operation on this payment is running; retry")
}

/// The webhook for a payment that reached `status`.
fn event_for(status: PaymentStatus) -> Option<&'static str> {
    match status {
        PaymentStatus::Approved => Some("payment.approved"),
        PaymentStatus::Authorized => Some("payment.authorized"),
        PaymentStatus::Declined => Some("payment.declined"),
        PaymentStatus::Refunded | PaymentStatus::PartiallyRefunded => Some("payment.refunded"),
        PaymentStatus::Cancelled => Some("payment.cancelled"),
        PaymentStatus::Pending => None,
    }
}

// ------------------------------------------------------------------ API

async fn readyz(State(s): State<S>) -> Response {
    if s.store.ping() {
        "ready".into_response()
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "database unavailable").into_response()
    }
}

async fn list_providers(State(s): State<S>, headers: HeaderMap) -> ApiResult<Json<serde_json::Value>> {
    authorize(&s, &headers)?;
    let list: Vec<_> = s
        .gateways
        .iter()
        .map(|(name, g)| json!({ "name": name, "kind": g.kind(), "completion": g.completion() }))
        .collect();
    Ok(Json(json!({ "providers": list })))
}

#[derive(Deserialize)]
struct CreatePayment {
    provider: String,
    order_id: String,
    amount: Amount,
    #[serde(default)]
    currency: Currency,
    #[serde(default = "one")]
    installment: u8,
    /// Leave out to take the payment on the provider's hosted page instead
    /// (iyzico Checkout Form, PayTR iFrame): card data then never reaches you.
    #[serde(default)]
    card: Option<Card>,
    /// Hosted page only: highest installment count to offer.
    #[serde(default)]
    max_installment: Option<u8>,
    /// Only hold the amount (ön provizyon); capture it later with /capture.
    #[serde(default)]
    preauth: bool,
    customer: Customer,
    #[serde(default)]
    basket: Vec<BasketItem>,
    /// Where the shopper lands after paying; `?order_id=…&status=…` is appended.
    success_url: String,
    /// Defaults to `success_url`.
    #[serde(default)]
    failure_url: Option<String>,
    #[serde(default)]
    locale: Locale,
    /// Anything you want back in webhooks (cart id, customer id…). At most 4 KB.
    #[serde(default)]
    metadata: Option<serde_json::Value>,
}

fn one() -> u8 {
    1
}

/// How a payment is started: with card details (3D Secure) or on the provider's page.
enum Start {
    Card(PaymentRequest, bool),
    Hosted(HostedRequest),
}

struct StartSummary {
    order_id: String,
    amount: Amount,
}

impl Start {
    fn summary(&self) -> StartSummary {
        match self {
            Start::Card(r, _) => StartSummary { order_id: r.order_id.clone(), amount: r.amount },
            Start::Hosted(r) => StartSummary { order_id: r.order_id.clone(), amount: r.amount },
        }
    }
}

async fn create_payment(
    State(s): State<S>,
    headers: HeaderMap,
    ApiJson(body): ApiJson<CreatePayment>,
) -> ApiResult<(StatusCode, Json<serde_json::Value>)> {
    authorize(&s, &headers)?;
    let gw = gateway(&s, &body.provider)?.clone();
    tahsilat::validate_order_id(&body.order_id)?;
    let failure_url = body.failure_url.clone().unwrap_or_else(|| body.success_url.clone());
    for u in [&body.success_url, &failure_url] {
        url::Url::parse(u).map_err(|e| {
            ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "validation_error", format!("bad return url `{u}`: {e}"))
        })?;
    }
    if body.metadata.as_ref().is_some_and(|m| m.to_string().len() > METADATA_LIMIT) {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation_error",
            "metadata is larger than 4 KB",
        ));
    }

    let created = now();
    let reserved = s
        .store
        .insert(PaymentRecord {
            order_id: body.order_id.clone(),
            provider: body.provider.clone(),
            status: PaymentStatus::Pending,
            amount: body.amount,
            currency: body.currency,
            installment: body.installment,
            paid_amount: None,
            refunded_amount: Amount::ZERO,
            preauth: body.preauth && body.card.is_some(),
            captured_amount: None,
            provider_payment_id: None,
            auth_code: None,
            host_reference: None,
            decline: None,
            metadata: body.metadata.clone(),
            success_url: body.success_url.clone(),
            failure_url,
            created_at: created,
            updated_at: created,
        })
        .await;
    if !reserved {
        let existing = record(&s, &body.order_id).await?;
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "duplicate_order",
            format!("order_id `{}` was already used; every attempt needs a new order_id", body.order_id),
        )
        .with_payment(&existing));
    }

    let callback_url = format!("{}/v1/callback/{}/{}", s.public_url(), body.provider, body.order_id);
    let order_id = body.order_id.clone();
    let start = match body.card {
        Some(card) => Start::Card(
            PaymentRequest {
                callback_url,
                order_id: body.order_id.clone(),
                amount: body.amount,
                currency: body.currency,
                installment: body.installment,
                card,
                customer: body.customer,
                basket: body.basket,
                locale: body.locale,
            },
            body.preauth,
        ),
        None if body.preauth => {
            s.store.remove(&order_id).await;
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation_error",
                "preauth needs card details; hosted pages take sales only",
            ));
        }
        None => Start::Hosted(HostedRequest {
            order_id: body.order_id.clone(),
            amount: body.amount,
            currency: body.currency,
            max_installment: body.max_installment,
            customer: body.customer,
            basket: body.basket,
            callback_url,
            locale: body.locale,
        }),
    };
    let provider = body.provider;
    let state = s.clone();
    let token = detached(async move {
        let started = match &start {
            Start::Card(req, false) => gw.start_3ds(req).await,
            Start::Card(req, true) => gw.start_3ds_preauth(req).await,
            Start::Hosted(req) => gw.start_hosted(req).await,
        };
        let req = start.summary();
        let session = match started {
            Ok(session) => session,
            Err(e) => {
                state.store.remove(&req.order_id).await;
                tracing::warn!(order_id = %req.order_id, %provider, error = %e, "could not start 3D Secure");
                return Err(ApiError::from(e));
            }
        };
        let token = random_alphanumeric(32);
        state.store.update(&req.order_id, |r| r.provider_payment_id = session.provider_payment_id.clone()).await;
        if let Some(resume) = session.resume.clone() {
            state.store.put_resume(&req.order_id, resume).await;
        }
        state.store.put_page(&req.order_id, token.clone(), session.next_action.to_html()).await;
        tracing::info!(order_id = %req.order_id, %provider, amount = %req.amount, "3D Secure started");
        Ok(token)
    })
    .await??;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "order_id": order_id,
            "status": "pending",
            "redirect_url": format!("{}/v1/3ds/{}?t={token}", s.public_url(), order_id),
        })),
    ))
}

#[derive(Deserialize)]
struct ListQuery {
    #[serde(default)]
    status: Option<String>,
    /// `next_cursor` from the previous page.
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    limit: Option<u32>,
}

async fn list_payments(
    State(s): State<S>,
    headers: HeaderMap,
    ApiQuery(q): ApiQuery<ListQuery>,
) -> ApiResult<Json<serde_json::Value>> {
    authorize(&s, &headers)?;
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    // The cursor is `{created_at}.{order_id}`; order ids never contain a dot.
    let after = match q.cursor.as_deref() {
        None => None,
        Some(c) => Some(
            c.split_once('.')
                .and_then(|(at, id)| Some((at.parse::<u64>().ok()?, id)))
                .ok_or_else(|| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, "validation_error", "invalid cursor"))?,
        ),
    };
    let payments = s.store.list(q.status.as_deref(), after, limit).await;
    let next = (payments.len() == limit as usize)
        .then(|| payments.last().map(|p| format!("{}.{}", p.created_at, p.order_id)))
        .flatten();
    Ok(Json(json!({ "payments": payments, "next_cursor": next })))
}

#[derive(Deserialize)]
struct GetQuery {
    #[serde(default)]
    refresh: bool,
}

async fn get_payment(
    State(s): State<S>,
    headers: HeaderMap,
    Path(order_id): Path<String>,
    ApiQuery(q): ApiQuery<GetQuery>,
) -> ApiResult<Json<PaymentRecord>> {
    authorize(&s, &headers)?;
    let rec = record(&s, &order_id).await?;
    // Refresh only settles payments whose result never arrived. Finished
    // payments are never rolled back by a provider's coarser status view.
    if q.refresh && !rec.is_final() {
        let gw = gateway(&s, &rec.provider)?.clone();
        let state = s.clone();
        let id = order_id.clone();
        detached(async move {
            let _lock = state.store.try_lock(&id).ok_or_else(busy)?;
            let payment = gw
                .status(&StatusRequest { order_id: id.clone(), provider_payment_id: rec.provider_payment_id.clone() })
                .await?;
            if matches!(payment.status, PaymentStatus::Approved | PaymentStatus::Authorized | PaymentStatus::Declined) {
                finish(&state, &id, &payment).await;
            }
            Ok::<_, ApiError>(())
        })
        .await??;
    }
    Ok(Json(record(&s, &order_id).await?))
}

async fn payment_events(
    State(s): State<S>,
    headers: HeaderMap,
    Path(order_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    authorize(&s, &headers)?;
    record(&s, &order_id).await?;
    Ok(Json(json!({ "events": s.store.events_for(&order_id).await })))
}

async fn resend_event(
    State(s): State<S>,
    headers: HeaderMap,
    Path(event_id): Path<String>,
) -> ApiResult<Json<serde_json::Value>> {
    authorize(&s, &headers)?;
    if s.config.webhook.is_none() {
        return Err(ApiError::new(StatusCode::CONFLICT, "webhooks_disabled", "no [webhook] is configured"));
    }
    if !s.store.resend_event(&event_id).await {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "not_found", format!("no event `{event_id}`")));
    }
    Ok(Json(json!({ "id": event_id, "state": "pending" })))
}

#[derive(Deserialize, Default)]
struct RefundBody {
    /// Defaults to everything not yet refunded.
    #[serde(default)]
    amount: Option<Amount>,
    #[serde(default)]
    ip: Option<String>,
}

async fn refund_payment(
    State(s): State<S>,
    headers: HeaderMap,
    Path(order_id): Path<String>,
    body: Option<ApiJson<RefundBody>>,
) -> ApiResult<Json<serde_json::Value>> {
    authorize(&s, &headers)?;
    let body = body.map(|ApiJson(b)| b).unwrap_or_default();
    record(&s, &order_id).await?;
    let state = s.clone();
    detached(async move {
        let _lock = state.store.try_lock(&order_id).ok_or_else(busy)?;
        // Read again under the lock: nothing else can change it until we are done.
        let rec = record(&state, &order_id).await?;
        if !matches!(rec.status, PaymentStatus::Approved | PaymentStatus::PartiallyRefunded) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "not_refundable",
                format!("payment is {}", status_str(rec.status)),
            ));
        }
        let captured = rec.captured_amount.unwrap_or(rec.amount);
        let remaining = Amount::from_minor(captured.minor().saturating_sub(rec.refunded_amount.minor()));
        let amount = body.amount.unwrap_or(remaining);
        if amount == Amount::ZERO || amount > remaining {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation_error",
                format!("refund amount must be between 0.01 and {remaining}"),
            ));
        }
        let gw = gateway(&state, &rec.provider)?;
        let result = gw
            .refund(&RefundRequest {
                order_id: order_id.clone(),
                provider_payment_id: rec.provider_payment_id.clone(),
                amount,
                currency: rec.currency,
                ip: body.ip,
            })
            .await?;
        let mut payment = rec;
        if result.success {
            if let Some((u, _)) = state
                .store
                .transition(&order_id, |r| {
                    r.refunded_amount = r.refunded_amount.checked_add(amount).unwrap_or(r.refunded_amount);
                    r.status = if r.refunded_amount >= r.captured_amount.unwrap_or(r.amount) {
                        PaymentStatus::Refunded
                    } else {
                        PaymentStatus::PartiallyRefunded
                    };
                    r.updated_at = now();
                    Some("payment.refunded")
                })
                .await
            {
                payment = u;
            }
        }
        Ok(Json(json!({ "success": result.success, "amount": amount, "decline": result.decline, "payment": payment })))
    })
    .await?
}

#[derive(Deserialize, Default)]
struct CaptureBody {
    /// Defaults to the whole authorized amount.
    #[serde(default)]
    amount: Option<Amount>,
    #[serde(default)]
    ip: Option<String>,
}

async fn capture_payment(
    State(s): State<S>,
    headers: HeaderMap,
    Path(order_id): Path<String>,
    body: Option<ApiJson<CaptureBody>>,
) -> ApiResult<Json<serde_json::Value>> {
    authorize(&s, &headers)?;
    let body = body.map(|ApiJson(b)| b).unwrap_or_default();
    record(&s, &order_id).await?;
    let state = s.clone();
    detached(async move {
        let _lock = state.store.try_lock(&order_id).ok_or_else(busy)?;
        let rec = record(&state, &order_id).await?;
        if rec.status != PaymentStatus::Authorized {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "not_capturable",
                format!("payment is {}; only authorized payments can be captured", status_str(rec.status)),
            ));
        }
        if body.amount.is_some_and(|a| a == Amount::ZERO || a > rec.amount) {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "validation_error",
                format!("capture amount must be between 0.01 and {}", rec.amount),
            ));
        }
        let gw = gateway(&state, &rec.provider)?;
        let result = gw
            .capture(&CaptureRequest {
                order_id: order_id.clone(),
                provider_payment_id: rec.provider_payment_id.clone(),
                amount: Some(body.amount.unwrap_or(rec.amount)),
                currency: rec.currency,
                ip: body.ip,
            })
            .await?;
        let mut payment = rec;
        if result.success {
            let captured = body.amount.unwrap_or(payment.amount);
            if let Some((u, _)) = state
                .store
                .transition(&order_id, |r| {
                    r.status = PaymentStatus::Approved;
                    r.captured_amount = Some(captured);
                    r.updated_at = now();
                    Some("payment.captured")
                })
                .await
            {
                payment = u;
            }
        }
        Ok(Json(json!({ "success": result.success, "decline": result.decline, "payment": payment })))
    })
    .await?
}

#[derive(Deserialize, Default)]
struct CancelBody {
    #[serde(default)]
    ip: Option<String>,
}

async fn cancel_payment(
    State(s): State<S>,
    headers: HeaderMap,
    Path(order_id): Path<String>,
    body: Option<ApiJson<CancelBody>>,
) -> ApiResult<Json<serde_json::Value>> {
    authorize(&s, &headers)?;
    let body = body.map(|ApiJson(b)| b).unwrap_or_default();
    record(&s, &order_id).await?;
    let state = s.clone();
    detached(async move {
        let _lock = state.store.try_lock(&order_id).ok_or_else(busy)?;
        let rec = record(&state, &order_id).await?;
        if !matches!(rec.status, PaymentStatus::Approved | PaymentStatus::Authorized) {
            return Err(ApiError::new(
                StatusCode::CONFLICT,
                "not_cancellable",
                format!("payment is {}", status_str(rec.status)),
            ));
        }
        let gw = gateway(&state, &rec.provider)?;
        let result = gw
            .cancel(&CancelRequest {
                order_id: order_id.clone(),
                provider_payment_id: rec.provider_payment_id.clone(),
                ip: body.ip,
            })
            .await?;
        let mut payment = rec;
        if result.success {
            if let Some((u, _)) = state
                .store
                .transition(&order_id, |r| {
                    r.status = PaymentStatus::Cancelled;
                    r.updated_at = now();
                    Some("payment.cancelled")
                })
                .await
            {
                payment = u;
            }
        }
        Ok(Json(json!({ "success": result.success, "decline": result.decline, "payment": payment })))
    })
    .await?
}

#[derive(Deserialize)]
struct InstallmentParams {
    provider: String,
    bin: String,
    amount: Amount,
}

async fn installments(
    State(s): State<S>,
    headers: HeaderMap,
    ApiQuery(q): ApiQuery<InstallmentParams>,
) -> ApiResult<Json<tahsilat::InstallmentInfo>> {
    authorize(&s, &headers)?;
    let gw = gateway(&s, &q.provider)?;
    Ok(Json(gw.installments(&InstallmentQuery { bin: q.bin, amount: q.amount }).await?))
}

// ------------------------------------------------------------------ browser + provider callbacks

async fn three_ds_page(State(s): State<S>, Path(order_id): Path<String>, RawQuery(query): RawQuery) -> Response {
    let token = parse_pairs(query.as_deref().unwrap_or_default().as_bytes()).remove("t").unwrap_or_default();
    match s.store.take_page(&order_id, &token).await {
        Some(html) => ([(header::CACHE_CONTROL, "no-store"), (header::REFERRER_POLICY, "no-referrer")], Html(html))
            .into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Html(message_page(
                "Bu ödeme sayfası artık geçerli değil.",
                "This payment page has expired or was already opened.",
            )),
        )
            .into_response(),
    }
}

fn parse_pairs(raw: &[u8]) -> HashMap<String, String> {
    url::form_urlencoded::parse(raw).into_owned().collect()
}

fn invalid_callback() -> Response {
    (StatusCode::BAD_REQUEST, Html(message_page("Geçersiz ödeme dönüşü.", "Invalid payment callback."))).into_response()
}

enum CallbackOutcome {
    Done(PaymentRecord),
    /// Couldn't confirm with the provider; the money may or may not have moved.
    Unconfirmed(PaymentRecord),
    Busy,
    Invalid,
}

/// The shopper's browser comes back here from the bank / provider.
async fn callback(
    State(s): State<S>,
    Path((provider, order_id)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    RawForm(form): RawForm,
) -> Response {
    let Ok(gw) = gateway(&s, &provider).cloned() else {
        return (StatusCode::NOT_FOUND, "unknown provider").into_response();
    };
    let Some(rec) = s.store.get(&order_id).await.filter(|r| r.provider == provider) else {
        return (StatusCode::NOT_FOUND, Html(message_page("Ödeme bulunamadı.", "Payment not found."))).into_response();
    };
    let query = parse_pairs(query.as_deref().unwrap_or_default().as_bytes());

    if gw.completion() == Completion::ServerNotification {
        // The provider reports the result server-to-server; this is only the
        // shopper coming back, so it never changes the record.
        let shown = if rec.is_final() { rec.status } else { PaymentStatus::Pending };
        let target = if !rec.is_final() && query.get("result").map(String::as_str) == Some("fail") {
            PaymentStatus::Declined
        } else {
            shown
        };
        let url = rec.return_url_with(target).replace("status=declined", &format!("status={}", status_str(shown)));
        return Redirect::to(&url).into_response();
    }

    let mut fields: BTreeMap<String, String> = query.into_iter().collect();
    fields.extend(parse_pairs(&form));
    let cb = Callback::new(fields);

    // Refuse callbacks for another order *before* any money can move.
    let claims = gw.callback_claims(&cb);
    let order_matches = match claims.order_id.as_deref() {
        Some(claimed) => claimed == order_id,
        // Banks that don't echo the order id (PosNet, PayFlex) bind the callback
        // to the session state saved at start, which is keyed by this order:
        // a callback for another order fails inside complete_3ds_resumed.
        None => s.store.get_resume(&order_id).await.is_some(),
    };
    // Providers that echo their payment id (iyzico) must echo the one we got at start.
    // Without one, complete_3ds refuses the callback.
    let payment_matches = match (&rec.provider_payment_id, &claims.provider_payment_id) {
        (Some(expected), Some(got)) => ct_eq(expected, got),
        _ => true,
    };
    if !order_matches || !payment_matches {
        tracing::warn!(%order_id, %provider, claimed = ?claims.order_id, "callback does not belong to this order");
        return invalid_callback();
    }
    if rec.is_final() {
        return Redirect::to(&rec.return_url()).into_response();
    }

    // The capture runs on its own task and keeps the order lock until the
    // result is stored, even if the shopper closes the tab meanwhile.
    let state = s.clone();
    let oid = order_id.clone();
    let outcome = detached(async move {
        let Some(_lock) = state.store.try_lock(&oid) else { return CallbackOutcome::Busy };
        let Some(rec) = state.store.get(&oid).await else { return CallbackOutcome::Invalid };
        if rec.is_final() {
            return CallbackOutcome::Done(rec);
        }
        let resume = state.store.get_resume(&oid).await;
        match gw.complete_3ds_resumed(&cb, resume.as_ref()).await {
            Ok(payment) if payment.order_id != oid => {
                tracing::error!(order_id = %oid, callback_order = %payment.order_id, "provider result names another order");
                CallbackOutcome::Invalid
            }
            Ok(payment) => CallbackOutcome::Done(finish(&state, &oid, &payment).await.unwrap_or(rec)),
            Err(GatewayError::InvalidSignature(what)) => {
                tracing::warn!(order_id = %oid, provider = %rec.provider, what, "rejected a callback with a bad signature");
                CallbackOutcome::Invalid
            }
            Err(e) => {
                tracing::error!(order_id = %oid, provider = %rec.provider, error = %e, "could not complete 3D Secure");
                CallbackOutcome::Unconfirmed(rec)
            }
        }
    })
    .await;

    match outcome {
        Ok(CallbackOutcome::Done(rec)) => Redirect::to(&rec.return_url()).into_response(),
        // Left pending: the reconciler (or GET ?refresh=true) settles it.
        Ok(CallbackOutcome::Unconfirmed(rec)) => {
            let url = rec.return_url_with(PaymentStatus::Declined).replace("status=declined", "status=pending");
            Redirect::to(&url).into_response()
        }
        Ok(CallbackOutcome::Busy) => (
            StatusCode::CONFLICT,
            Html(message_page("Ödemeniz işleniyor, lütfen bekleyin.", "Your payment is being processed.")),
        )
            .into_response(),
        Ok(CallbackOutcome::Invalid) | Err(_) => invalid_callback(),
    }
}

/// Stores a final result once and queues the webhook in the same transaction.
/// A `Pending` result changes nothing.
async fn finish(s: &AppState, order_id: &str, payment: &Payment) -> Option<PaymentRecord> {
    finish_with(s, order_id, payment, false).await
}

/// `late_success`: a provider-signed success may replace an earlier decline.
/// Only for server notifications, where a hosted page (PayTR iFrame) can report
/// a failed attempt and then a successful retry for the same order.
async fn finish_with(s: &AppState, order_id: &str, payment: &Payment, late_success: bool) -> Option<PaymentRecord> {
    let (record, changed) = s
        .store
        .transition(order_id, |r| {
            let upgrade =
                late_success && r.status == PaymentStatus::Declined && payment.status == PaymentStatus::Approved;
            if (r.is_final() && !upgrade) || payment.status == PaymentStatus::Pending {
                return None;
            }
            r.apply(payment);
            event_for(r.status)
        })
        .await?;
    if changed {
        s.store.drop_page(order_id).await;
        tracing::info!(%order_id, status = status_str(record.status), "payment finished");
    }
    Some(record)
}

/// Server-to-server notification (PayTR "Bildirim URL"). Answers `OK` once the
/// result is verified and stored, including failed and duplicate notifications.
async fn notify(State(s): State<S>, Path(provider): Path<String>, RawForm(form): RawForm) -> Response {
    let Some(gw) = gateway(&s, &provider).ok().filter(|g| g.completion() == Completion::ServerNotification).cloned()
    else {
        return (StatusCode::NOT_FOUND, "no notification endpoint for this provider").into_response();
    };
    let cb = Callback::new(parse_pairs(&form).into_iter().collect());
    let state = s.clone();
    let result = detached(async move {
        let payment = gw.complete_3ds(&cb).await?;
        match state.store.get(&payment.order_id).await {
            Some(rec) if rec.provider == provider => {
                finish_with(&state, &payment.order_id, &payment, true).await;
                Ok::<_, GatewayError>(true)
            }
            _ => {
                // Not "OK": the provider keeps retrying, so nothing is lost while
                // someone looks at why this server doesn't know the order.
                tracing::error!(order_id = %payment.order_id, %provider, "verified notification for an unknown order");
                Ok(false)
            }
        }
    })
    .await;
    match result {
        Ok(Ok(true)) => ([(header::CONTENT_TYPE, "text/plain")], "OK").into_response(),
        Ok(Ok(false)) => (StatusCode::SERVICE_UNAVAILABLE, "unknown order").into_response(),
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "rejected a notification");
            (StatusCode::BAD_REQUEST, "bad hash").into_response()
        }
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "error").into_response(),
    }
}

pub(crate) fn message_page(tr: &str, en: &str) -> String {
    format!(
        "<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>tahsilat</title>\
         <style>body{{font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;background:#f4f4f5;color:#18181b}}p{{margin:4px 0}}.en{{color:#71717a;font-size:14px}}</style></head>\
         <body><div><p>{tr}</p><p class=\"en\">{en}</p></div></body></html>"
    )
}
