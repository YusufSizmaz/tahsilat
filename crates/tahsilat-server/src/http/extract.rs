//! Extractors whose rejections use the API's error shape.

use axum::extract::{FromRequest, FromRequestParts, OptionalFromRequest, Query, Request};
use axum::http::request::Parts;
use axum::Json;
use serde::de::DeserializeOwned;

use super::error::ApiError;

/// `Json` whose errors use the API's error shape.
pub struct ApiJson<T>(pub T);

impl<St: Send + Sync, T: DeserializeOwned> FromRequest<St> for ApiJson<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &St) -> Result<Self, ApiError> {
        Ok(ApiJson(<Json<T> as FromRequest<St>>::from_request(req, state).await?.0))
    }
}

/// A JSON body that may be left out entirely (no `Content-Type`), which then
/// means "all defaults". A body that is present must still be valid.
pub struct JsonOrDefault<T>(pub T);

impl<St: Send + Sync, T: DeserializeOwned + Default> FromRequest<St> for JsonOrDefault<T> {
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &St) -> Result<Self, ApiError> {
        let json = <Json<T> as OptionalFromRequest<St>>::from_request(req, state).await?;
        Ok(JsonOrDefault(json.map(|Json(v)| v).unwrap_or_default()))
    }
}

/// `Query` whose errors use the API's error shape.
pub struct ApiQuery<T>(pub T);

impl<St: Send + Sync, T: DeserializeOwned> FromRequestParts<St> for ApiQuery<T> {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &St) -> Result<Self, ApiError> {
        Ok(ApiQuery(<Query<T> as FromRequestParts<St>>::from_request_parts(parts, state).await?.0))
    }
}
