//! Public dynamic client registration backed by the selected committed SQL producer.
use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};
use broker_control::{Control, Error, OIDC_REGISTRATION_BODY_BYTES, OidcRegistrationError};
use std::{
    fmt,
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Clone, Copy)]
pub struct OidcRegistrationHttpConfig {
    request_timeout: Duration,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OidcRegistrationHttpConfigurationError;
impl fmt::Display for OidcRegistrationHttpConfigurationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid OIDC registration HTTP configuration")
    }
}
impl std::error::Error for OidcRegistrationHttpConfigurationError {}
impl OidcRegistrationHttpConfig {
    pub fn new(request_timeout: Duration) -> Result<Self, OidcRegistrationHttpConfigurationError> {
        if !crate::http::valid_timeout(request_timeout) {
            return Err(OidcRegistrationHttpConfigurationError);
        }
        Ok(Self { request_timeout })
    }
}
struct RegistrationState {
    control: Arc<Control>,
    config: OidcRegistrationHttpConfig,
}
/// `POST /oauth/register` when dynamic client registration is enabled.
pub fn oidc_registration_router(
    control: Arc<Control>,
    config: OidcRegistrationHttpConfig,
) -> Router {
    if !control.oidc_registration_enabled() {
        return Router::new();
    }
    Router::new()
        .route("/oauth/register", post(register))
        .with_state(Arc::new(RegistrationState {
            control: Arc::new(control.with_timeout(config.request_timeout)),
            config,
        }))
}
use crate::http::no_store;
fn failure(error: Error) -> Response {
    let response = crate::http::oauth_failure(&error);
    if response.status() == StatusCode::NOT_FOUND {
        return no_store(crate::http::oauth_error(StatusCode::NOT_FOUND, "not_found"));
    }
    response
}
async fn register(State(state): State<Arc<RegistrationState>>, request: Request) -> Response {
    let timeout = state.config.request_timeout;
    let end = Instant::now() + timeout;
    let body = match tokio::time::timeout_at(
        end.into(),
        to_bytes(request.into_body(), OIDC_REGISTRATION_BODY_BYTES),
    )
    .await
    {
        Err(_) => return failure(Error::deadline()),
        Ok(Err(_)) => return failure(OidcRegistrationError::InvalidMetadata.into()),
        Ok(Ok(body)) => body,
    };
    let registered = crate::http::within(
        timeout + crate::http::COMMIT_GRACE,
        state.control.register_oidc_client(&body),
    )
    .await;
    match registered {
        Ok(client) => no_store((StatusCode::CREATED, Json(client)).into_response()),
        Err(error) => failure(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::header;
    #[tokio::test]
    async fn registration_errors_are_finite_uncertainty_precedes_deadline_and_no_store() {
        for (error, status, code) in [
            (
                OidcRegistrationError::InvalidMetadata.into(),
                400,
                "invalid_client_metadata",
            ),
            (OidcRegistrationError::Disabled.into(), 404, "not_found"),
            (Error::deadline(), 504, "temporarily_unavailable"),
            (Error::closed(), 503, "temporarily_unavailable"),
            (Error::outcome_uncertain(), 503, "temporarily_unavailable"),
            (Error::storage(), 500, "server_error"),
            (OidcRegistrationError::Random.into(), 500, "server_error"),
        ] {
            let response = failure(error);
            assert_eq!(response.status().as_u16(), status);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(response.headers()[header::PRAGMA], "no-cache");
            let body = to_bytes(response.into_body(), 1024).await.unwrap();
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
                serde_json::json!({"error":code})
            );
        }
        assert!(OidcRegistrationHttpConfig::new(Duration::ZERO).is_err());
        assert!(OidcRegistrationHttpConfig::new(Duration::MAX).is_err());
        assert!(OidcRegistrationHttpConfig::new(Duration::from_secs(1)).is_ok());
    }
}
