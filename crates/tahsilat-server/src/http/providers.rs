use axum::extract::State;
use axum::Json;
use tahsilat::InstallmentInfo;

use super::dto::{InstallmentParams, ProviderInfo, ProvidersBody};
use super::error::ApiResult;
use super::extract::ApiQuery;
use super::S;

pub async fn list(State(s): State<S>) -> Json<ProvidersBody> {
    let providers = s
        .payments
        .gateways()
        .iter()
        .map(|(name, g)| ProviderInfo { name: name.clone(), kind: g.kind(), completion: g.completion() })
        .collect();
    Json(ProvidersBody { providers })
}

pub async fn installments(
    State(s): State<S>,
    ApiQuery(q): ApiQuery<InstallmentParams>,
) -> ApiResult<Json<InstallmentInfo>> {
    Ok(Json(s.payments.installments(&q.provider, q.bin, q.amount).await?))
}
