//! HTTP helpers shared by the presence routers.
use axum::{
    Json,
    body::Body,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use graphit_core::file_lock::Cancellation;
use headers::{Authorization, Header, authorization::Bearer};
use serde::Serialize;
use std::time::{Duration, Instant};

/// A request timeout is usable when it is positive and representable from now.
pub(crate) fn valid_timeout(timeout: Duration) -> bool {
    !timeout.is_zero() && Instant::now().checked_add(timeout).is_some()
}

/// The single bearer credential, if one was sent. Repeated or malformed
/// `Authorization` headers are rejected.
pub(crate) fn optional_bearer(headers: &HeaderMap) -> Result<Option<Authorization<Bearer>>, ()> {
    let values = headers.get_all(header::AUTHORIZATION);
    match values.iter().count() {
        0 => Ok(None),
        1 => Authorization::<Bearer>::decode(&mut values.iter())
            .map(Some)
            .map_err(|_| ()),
        _ => Err(()),
    }
}

/// Cancels a request's in-flight work when the handler future is dropped.
pub(crate) struct RequestCancellation(pub(crate) Cancellation);
impl Drop for RequestCancellation {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

/// Credential and token responses must never be cached.
pub(crate) fn no_store(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

/// Adds a `WWW-Authenticate` challenge.
pub(crate) fn challenge(mut response: Response, value: &'static str) -> Response {
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static(value));
    response
}

#[derive(Serialize)]
struct OAuthError {
    error: &'static str,
}
/// An OAuth `{"error": code}` response.
pub(crate) fn oauth_error(status: StatusCode, code: &'static str) -> Response {
    (status, Json(OAuthError { error: code })).into_response()
}

#[derive(Serialize)]
struct ModelErrorBody<'a> {
    error: ModelErrorFields,
    request_id: Option<&'a str>,
}
#[derive(Serialize)]
struct ModelErrorFields {
    code: &'static str,
    message: &'static str,
}
/// The `{"error":{"code","message"},"request_id"}` body of the model routes.
pub(crate) fn model_error(
    status: StatusCode,
    code: &'static str,
    message: &'static str,
    request_id: Option<&str>,
) -> Response {
    let body = serde_json::to_vec(&ModelErrorBody {
        error: ModelErrorFields { code, message },
        request_id,
    })
    .expect("static error envelope serializes");
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = status;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if status == StatusCode::UNAUTHORIZED {
        return challenge(response, "Bearer");
    }
    response
}
