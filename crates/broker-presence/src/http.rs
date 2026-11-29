//! HTTP helpers shared by the presence routers.
use axum::{
    Json,
    extract::{FromRequest, FromRequestParts, OptionalFromRequestParts, Request},
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use broker_control::{Accept, Control, Error, ErrorKind, Principal};
use headers::{Authorization, Header, authorization::Bearer};
use serde::Serialize;
use serde::de::DeserializeOwned;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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

/// Route state that authenticates callers through [`Authenticated`].
pub(crate) trait Ingress: Send + Sync {
    fn control(&self) -> &Control;
    fn accept(&self) -> &Accept;
}

/// The caller, authenticated from the single `Authorization: Bearer` header.
pub(crate) struct Authenticated(pub(crate) Principal);
impl<S: Ingress + 'static> FromRequestParts<Arc<S>> for Authenticated {
    type Rejection = Error;
    async fn from_request_parts(parts: &mut Parts, state: &Arc<S>) -> Result<Self, Error> {
        let bearer = optional_bearer(&parts.headers)
            .ok()
            .flatten()
            .ok_or_else(Error::unauthorized)?;
        state
            .control()
            .authenticate(bearer.token(), state.accept())
            .await
            .map(Self)
    }
}
/// No `Authorization` header, or a blank one, is an anonymous caller.
impl<S: Ingress + 'static> OptionalFromRequestParts<Arc<S>> for Authenticated {
    type Rejection = Error;
    async fn from_request_parts(parts: &mut Parts, state: &Arc<S>) -> Result<Option<Self>, Error> {
        let mut values = parts.headers.get_all(header::AUTHORIZATION).iter();
        match (values.next(), values.next()) {
            (None, _) => return Ok(None),
            (Some(value), None)
                if value
                    .to_str()
                    .map_err(|_| Error::unauthorized())?
                    .trim()
                    .is_empty() =>
            {
                return Ok(None);
            }
            _ => {}
        }
        <Self as FromRequestParts<Arc<S>>>::from_request_parts(parts, state)
            .await
            .map(Some)
    }
}

/// Admin routes bound each transaction by their request timeout and give the whole request
/// this much longer, so a transaction's own deadline reports whether its COMMIT was sent
/// (`deadline` before, `outcome_uncertain` after).
pub(crate) const COMMIT_GRACE: std::time::Duration = std::time::Duration::from_secs(1);

/// Runs `work` within `timeout`; running out is `deadline`.
pub(crate) async fn within<T>(
    timeout: std::time::Duration,
    work: impl Future<Output = Result<T, Error>>,
) -> Result<T, Error> {
    tokio::time::timeout(timeout, work)
        .await
        .unwrap_or_else(|_| Err(Error::deadline()))
}

/// A JSON body within the router's `DefaultBodyLimit`: beyond it 413 `body_too_large`,
/// otherwise any rejection is 400 `invalid_json`.
pub(crate) async fn json_body<T: DeserializeOwned>(request: Request) -> Result<T, Error> {
    match Json::<T>::from_request(request, &()).await {
        Ok(Json(value)) => Ok(value),
        Err(error) => Err(match error.status() {
            StatusCode::PAYLOAD_TOO_LARGE => {
                Error::invalid("body_too_large", "the request body is too large")
                    .with_status(StatusCode::PAYLOAD_TOO_LARGE)
            }
            _ => Error::invalid("invalid_json", "the request body is not valid"),
        }),
    }
}

/// JSON `404 not_found` and `405 method_not_allowed` for paths and methods no route serves.
pub(crate) fn finish(router: axum::Router) -> axum::Router {
    router
        .fallback(|| async { Error::not_found("not_found", "no such route") })
        .method_not_allowed_fallback(|| async {
            Error::invalid("method_not_allowed", "method not allowed")
                .with_status(StatusCode::METHOD_NOT_ALLOWED)
        })
}

/// A router layer that marks every response `Cache-Control: no-store`.
pub(crate) fn no_store_layer() -> tower_http::set_header::SetResponseHeaderLayer<HeaderValue> {
    tower_http::set_header::SetResponseHeaderLayer::overriding(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    )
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

/// The OAuth error response for `error`: a refusal keeps its code and status, a deadline is
/// 504 and a closed store or unknown commit 503 `temporarily_unavailable`, anything else is
/// 500 `server_error`. Never cached.
pub(crate) fn oauth_failure(error: &Error) -> Response {
    let (status, code) = match (error.kind, error.code) {
        (_, "deadline") => (StatusCode::GATEWAY_TIMEOUT, "temporarily_unavailable"),
        (_, "closed" | "outcome_uncertain") => {
            (StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable")
        }
        (ErrorKind::Unavailable | ErrorKind::Internal, _) => {
            (StatusCode::INTERNAL_SERVER_ERROR, "server_error")
        }
        (_, code) => (error.status(), code),
    };
    no_store(oauth_error(status, code))
}

#[derive(Serialize)]
struct OAuthError {
    error: &'static str,
}
/// An OAuth `{"error": code}` response.
pub(crate) fn oauth_error(status: StatusCode, code: &'static str) -> Response {
    (status, Json(OAuthError { error: code })).into_response()
}

/// A failure of the model routes (`/v1/embeddings`, `/v1/rerank`).
#[derive(Clone, Copy)]
pub(crate) enum ModelError {
    Disabled,
    Authentication,
    Forbidden,
    AuthorizationUnavailable,
    InvalidJson,
    InvalidRequest,
    /// The body exceeds the route's byte limit.
    BodyTooLarge,
    /// The inputs exceed the service's input limits.
    TooLarge,
    Upstream,
}
impl ModelError {
    /// A model admission failure as the caller sees it.
    pub(crate) fn admission(error: Error) -> Self {
        match (error.kind, error.code) {
            (_, "forbidden") => Self::Forbidden,
            (ErrorKind::Unauthenticated, _) | (_, "insufficient_scope") => Self::Authentication,
            _ => Self::AuthorizationUnavailable,
        }
    }
}
impl IntoResponse for ModelError {
    fn into_response(self) -> Response {
        match self {
            Self::Disabled => Error::not_found("capability_disabled", "the service is disabled"),
            Self::Authentication => Error::unauthorized(),
            Self::Forbidden => Error::denied(),
            Self::AuthorizationUnavailable => {
                Error::unavailable("authorization_unavailable", "authorization is unavailable")
            }
            Self::InvalidJson => Error::invalid("invalid_json", "the request body is not valid"),
            Self::InvalidRequest => Error::invalid("invalid_request", "invalid request"),
            Self::BodyTooLarge => Error::invalid("body_too_large", "the request body is too large")
                .with_status(StatusCode::PAYLOAD_TOO_LARGE),
            Self::TooLarge => {
                Error::invalid("request_too_large", "the inputs exceed the input limit")
            }
            Self::Upstream => Error::unavailable("upstream_failed", "the model provider failed"),
        }
        .into_response()
    }
}

/// HTTP dates end before the year 10000.
const HTTP_DATE_EXCLUSIVE_SECONDS: u64 = 253_402_300_800;

/// A sensitive `Set-Cookie` value with `Path=/`, `HttpOnly`, `SameSite=Lax`, optionally
/// `Secure`, and both `Max-Age` and `Expires`. None when the expiry is not an HTTP date.
pub(crate) fn private_cookie(
    name: &str,
    value: &str,
    expiry: SystemTime,
    max_age: u64,
    secure: bool,
) -> Option<HeaderValue> {
    use cookie::{Cookie, SameSite, time};
    let unix = expiry.duration_since(UNIX_EPOCH).ok()?.as_secs();
    if unix >= HTTP_DATE_EXCLUSIVE_SECONDS {
        return None;
    }
    let cookie = Cookie::build((name, value))
        .path("/")
        .http_only(true)
        .same_site(SameSite::Lax)
        .secure(secure)
        .max_age(time::Duration::seconds(i64::try_from(max_age).ok()?))
        .expires(time::OffsetDateTime::from_unix_timestamp(i64::try_from(unix).ok()?).ok()?)
        .build();
    let mut header = HeaderValue::from_str(&cookie.to_string()).ok()?;
    header.set_sensitive(true);
    Some(header)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_cookie_keeps_flags_and_the_http_date_bound() {
        let expiry = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let value = private_cookie("session", "raw", expiry, 60, true).unwrap();
        let text = value.to_str().unwrap();
        assert!(text.starts_with("session=raw; "), "{text}");
        for flag in [
            "; HttpOnly",
            "; SameSite=Lax",
            "; Secure",
            "; Path=/",
            "; Max-Age=60",
            "; Expires=Tue, 14 Nov 2023 22:13:20 GMT",
        ] {
            assert!(text.contains(flag), "{text}");
        }
        assert!(value.is_sensitive());
        let plain = private_cookie("session", "", UNIX_EPOCH + Duration::from_secs(1), 0, false);
        assert!(!plain.unwrap().to_str().unwrap().contains("Secure"));
        let limit = UNIX_EPOCH + Duration::from_secs(HTTP_DATE_EXCLUSIVE_SECONDS);
        assert!(private_cookie("session", "raw", limit, 60, true).is_none());
        assert!(
            private_cookie("session", "raw", limit - Duration::from_secs(1), 60, true).is_some()
        );
    }
}
