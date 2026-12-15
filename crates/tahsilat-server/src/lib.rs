//! `tahsilat-server`: one REST API and signed webhooks over every provider the
//! `tahsilat` crate supports. See the README for the API reference.

pub mod config;
mod demo;
pub mod store;
pub mod webhook;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::extract::{Path, Query, RawForm, RawQuery, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use tahsilat::crypto::{ct_eq, random_alphanumeric};
use tahsilat::{
    Amount, BasketItem, Callback, CancelRequest, Card, Completion, Currency, Customer, Error as GatewayError, Gateway,
    InstallmentQuery, Locale, Payment, PaymentRequest, PaymentStatus, RefundRequest, StatusRequest,
};

use crate::config::Config;
use crate::store::{now, status_str, PaymentRecord, Store};
use crate::webhook::Webhooks;

pub struct AppState {
    pub config: Config,
    pub gateways: BTreeMap<String, Arc<dyn Gateway>>,
    pub store: Store,
    pub webhooks: Webhooks,
}

impl AppState {
    pub fn new(mut config: Config) -> Result<Arc<AppState>, String> {
        let gateways = config.build_gateways()?;
        let webhooks = Webhooks::new(config.webhook.take());
        let state = Arc::new(AppState { config, gateways, store: Store::default(), webhooks });
        // Unopened 3D Secure pages (which can hold card fields) expire.
        if tokio::runtime::Handle::try_current().is_ok() {
            let weak = Arc::downgrade(&state);
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
                loop {
                    tick.tick().await;
                    let Some(state) = weak.upgrade() else { break };
                    state.store.sweep_pages().await;
                }
            });
        }
        Ok(state)
    }

    fn public_url(&self) -> &str {
        self.config.public_url.trim_end_matches('/')
    }
}

type S = Arc<AppState>;

pub fn router(state: S) -> Router {
    let mut router = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/providers", get(list_providers))
        .route("/v1/payments", post(create_payment))
        .route("/v1/payments/{order_id}", get(get_payment))
        .route("/v1/payments/{order_id}/refund", post(refund_payment))
        .route("/v1/payments/{order_id}/cancel", post(cancel_payment))
        .route("/v1/installments", get(installments))
        .route("/v1/3ds/{order_id}", get(three_ds_page))
        .route("/v1/callback/{provider}/{order_id}", get(callback).post(callback))
        .route("/v1/notify/{provider}", post(notify));
    if state.config.demo {
        router = router.route("/", get(demo::checkout)).route("/demo/result", get(demo::result));
    }
    router.with_state(state)
}

// ------------------------------------------------------------------ errors

pub struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        ApiError { status, code, message: message.into() }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": { "code": self.code, "message": self.message } }))).into_response()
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

type ApiResult<T> = Result<T, ApiError>;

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

fn event_for(status: PaymentStatus) -> &'static str {
    match status {
        PaymentStatus::Approved => "payment.approved",
        PaymentStatus::Declined => "payment.declined",
        PaymentStatus::Refunded | PaymentStatus::PartiallyRefunded => "payment.refunded",
        PaymentStatus::Cancelled => "payment.cancelled",
        PaymentStatus::Pending => "payment.pending",
    }
}

// ------------------------------------------------------------------ API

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
    card: Card,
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
}

fn one() -> u8 {
    1
}

async fn create_payment(
    State(s): State<S>,
    headers: HeaderMap,
    Json(body): Json<CreatePayment>,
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
            provider_payment_id: None,
            auth_code: None,
            host_reference: None,
            decline: None,
            success_url: body.success_url.clone(),
            failure_url,
            created_at: created,
            updated_at: created,
        })
        .await;
    if !reserved {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "duplicate_order",
            format!("order_id `{}` was already used", body.order_id),
        ));
    }

    let req = PaymentRequest {
        callback_url: format!("{}/v1/callback/{}/{}", s.public_url(), body.provider, body.order_id),
        order_id: body.order_id.clone(),
        amount: body.amount,
        currency: body.currency,
        installment: body.installment,
        card: body.card,
        customer: body.customer,
        basket: body.basket,
        locale: body.locale,
    };
    let session = match gw.start_3ds(&req).await {
        Ok(session) => session,
        Err(e) => {
            s.store.remove(&req.order_id).await;
            tracing::warn!(order_id = %req.order_id, provider = %body.provider, error = %e, "could not start 3D Secure");
            return Err(e.into());
        }
    };
    let token = random_alphanumeric(32);
    s.store.update(&req.order_id, |r| r.provider_payment_id = session.provider_payment_id.clone()).await;
    s.store.put_page(&req.order_id, token.clone(), session.next_action.to_html()).await;
    tracing::info!(order_id = %req.order_id, provider = %body.provider, amount = %req.amount, "3D Secure started");
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "order_id": req.order_id,
            "status": "pending",
            "redirect_url": format!("{}/v1/3ds/{}?t={token}", s.public_url(), req.order_id),
        })),
    ))
}

fn busy() -> ApiError {
    ApiError::new(StatusCode::CONFLICT, "operation_in_progress", "another operation on this payment is running; retry")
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
    Query(q): Query<GetQuery>,
) -> ApiResult<Json<PaymentRecord>> {
    authorize(&s, &headers)?;
    let rec = record(&s, &order_id).await?;
    // Refresh only settles payments whose result never arrived. Finished
    // payments are never rolled back by a provider's coarser status view.
    if q.refresh && !rec.is_final() {
        let _lock = s.store.try_lock(&order_id).ok_or_else(busy)?;
        let gw = gateway(&s, &rec.provider)?;
        let payment = gw
            .status(&StatusRequest { order_id: order_id.clone(), provider_payment_id: rec.provider_payment_id.clone() })
            .await?;
        if matches!(payment.status, PaymentStatus::Approved | PaymentStatus::Declined) {
            finish(&s, &order_id, &payment).await;
        }
    }
    Ok(Json(record(&s, &order_id).await?))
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
    body: Option<Json<RefundBody>>,
) -> ApiResult<Json<serde_json::Value>> {
    authorize(&s, &headers)?;
    let body = body.map(|Json(b)| b).unwrap_or_default();
    record(&s, &order_id).await?;
    let _lock = s.store.try_lock(&order_id).ok_or_else(busy)?;
    // Read again under the lock: nothing else can change it until we are done.
    let rec = record(&s, &order_id).await?;
    if !matches!(rec.status, PaymentStatus::Approved | PaymentStatus::PartiallyRefunded) {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "not_refundable",
            format!("payment is {}", status_str(rec.status)),
        ));
    }
    let remaining = Amount::from_minor(rec.amount.minor().saturating_sub(rec.refunded_amount.minor()));
    let amount = body.amount.unwrap_or(remaining);
    if amount == Amount::ZERO || amount > remaining {
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "validation_error",
            format!("refund amount must be between 0.01 and {remaining}"),
        ));
    }
    let gw = gateway(&s, &rec.provider)?;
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
        if let Some(u) = s
            .store
            .update(&order_id, |r| {
                r.refunded_amount = r.refunded_amount.checked_add(amount).unwrap_or(r.refunded_amount);
                r.status = if r.refunded_amount >= r.amount {
                    PaymentStatus::Refunded
                } else {
                    PaymentStatus::PartiallyRefunded
                };
                r.updated_at = now();
                r.clone()
            })
            .await
        {
            s.webhooks.send("payment.refunded", &u);
            payment = u;
        }
    }
    Ok(Json(json!({ "success": result.success, "amount": amount, "decline": result.decline, "payment": payment })))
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
    body: Option<Json<CancelBody>>,
) -> ApiResult<Json<serde_json::Value>> {
    authorize(&s, &headers)?;
    let body = body.map(|Json(b)| b).unwrap_or_default();
    record(&s, &order_id).await?;
    let _lock = s.store.try_lock(&order_id).ok_or_else(busy)?;
    let rec = record(&s, &order_id).await?;
    if rec.status != PaymentStatus::Approved {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "not_cancellable",
            format!("payment is {}", status_str(rec.status)),
        ));
    }
    let gw = gateway(&s, &rec.provider)?;
    let result = gw
        .cancel(&CancelRequest {
            order_id: order_id.clone(),
            provider_payment_id: rec.provider_payment_id.clone(),
            ip: body.ip,
        })
        .await?;
    let mut payment = rec;
    if result.success {
        if let Some(u) = s
            .store
            .update(&order_id, |r| {
                r.status = PaymentStatus::Cancelled;
                r.updated_at = now();
                r.clone()
            })
            .await
        {
            s.webhooks.send("payment.cancelled", &u);
            payment = u;
        }
    }
    Ok(Json(json!({ "success": result.success, "decline": result.decline, "payment": payment })))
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
    Query(q): Query<InstallmentParams>,
) -> ApiResult<Json<tahsilat::InstallmentInfo>> {
    authorize(&s, &headers)?;
    let gw = gateway(&s, &q.provider)?;
    Ok(Json(gw.installments(&InstallmentQuery { bin: q.bin, amount: q.amount }).await?))
}

// ------------------------------------------------------------------ browser + provider callbacks

#[derive(Deserialize)]
struct PageQuery {
    t: String,
}

async fn three_ds_page(State(s): State<S>, Path(order_id): Path<String>, Query(q): Query<PageQuery>) -> Response {
    match s.store.take_page(&order_id, &q.t).await {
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
    let order_matches = claims.order_id.as_deref() == Some(order_id.as_str());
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
    // Held until the result is stored, so a double submit can't capture twice.
    let Some(_lock) = s.store.try_lock(&order_id) else {
        return (
            StatusCode::CONFLICT,
            Html(message_page("Ödemeniz işleniyor, lütfen bekleyin.", "Your payment is being processed.")),
        )
            .into_response();
    };
    let Some(rec) = s.store.get(&order_id).await else {
        return invalid_callback();
    };
    if rec.is_final() {
        return Redirect::to(&rec.return_url()).into_response();
    }

    match gw.complete_3ds(&cb).await {
        Ok(payment) if payment.order_id != order_id => {
            tracing::error!(%order_id, callback_order = %payment.order_id, "provider result names another order");
            invalid_callback()
        }
        Ok(payment) => {
            let updated = finish(&s, &order_id, &payment).await.unwrap_or(rec);
            Redirect::to(&updated.return_url()).into_response()
        }
        Err(GatewayError::InvalidSignature(what)) => {
            tracing::warn!(%order_id, %provider, what, "rejected a callback with a bad signature");
            invalid_callback()
        }
        Err(e) => {
            // We could not confirm with the provider; the money may or may not have moved.
            // Leave it pending so GET /v1/payments/{id}?refresh=true can settle it.
            tracing::error!(%order_id, %provider, error = %e, "could not complete 3D Secure");
            let url = rec.return_url_with(PaymentStatus::Declined).replace("status=declined", "status=pending");
            Redirect::to(&url).into_response()
        }
    }
}

/// Stores a final result once and fires the webhook. A `Pending` result
/// changes nothing.
async fn finish(s: &AppState, order_id: &str, payment: &Payment) -> Option<PaymentRecord> {
    let (record, changed) = s
        .store
        .update(order_id, |r| {
            if r.is_final() || payment.status == PaymentStatus::Pending {
                (r.clone(), false)
            } else {
                r.apply(payment);
                (r.clone(), true)
            }
        })
        .await?;
    if changed {
        s.store.drop_page(order_id).await;
        tracing::info!(%order_id, status = status_str(record.status), "payment finished");
        s.webhooks.send(event_for(record.status), &record);
    }
    Some(record)
}

/// Server-to-server notification (PayTR "Bildirim URL"). Answers `OK` once the
/// data is verified, including for failed and duplicate notifications.
async fn notify(State(s): State<S>, Path(provider): Path<String>, RawForm(form): RawForm) -> Response {
    let Some(gw) = gateway(&s, &provider).ok().filter(|g| g.completion() == Completion::ServerNotification).cloned()
    else {
        return (StatusCode::NOT_FOUND, "no notification endpoint for this provider").into_response();
    };
    let cb = Callback::new(parse_pairs(&form).into_iter().collect());
    match gw.complete_3ds(&cb).await {
        Ok(payment) => {
            match s.store.get(&payment.order_id).await {
                Some(rec) if rec.provider == provider => {
                    finish(&s, &payment.order_id, &payment).await;
                }
                _ => {
                    tracing::warn!(order_id = %payment.order_id, %provider, "verified notification for an order this server does not know")
                }
            }
            ([(header::CONTENT_TYPE, "text/plain")], tahsilat::providers::paytr::CALLBACK_RESPONSE).into_response()
        }
        Err(e) => {
            tracing::warn!(%provider, error = %e, "rejected a notification");
            (StatusCode::BAD_REQUEST, "bad hash").into_response()
        }
    }
}

pub(crate) fn message_page(tr: &str, en: &str) -> String {
    format!(
        "<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>tahsilat</title>\
         <style>body{{font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;background:#f4f4f5;color:#18181b}}p{{margin:4px 0}}.en{{color:#71717a;font-size:14px}}</style></head>\
         <body><div><p>{tr}</p><p class=\"en\">{en}</p></div></body></html>"
    )
}
