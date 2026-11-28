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

/// Cancels a request's in-flight work when the handler future is dropped.
pub(crate) struct RequestCancellation(pub(crate) Cancellation);
impl Drop for RequestCancellation {
    fn drop(&mut self) {
        self.0.cancel();
    }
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
