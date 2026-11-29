//! Explicit RFC7009 route using the same native store and verifier as the server.
use crate::{
    http::no_store,
    oauth_token::{OidcTokenHttpConfigurationError, failure},
};
use axum::{
    Router,
    extract::{Request, State},
    http::StatusCode,
    middleware,
    response::{IntoResponse, Response},
    routing::post,
};
use broker_control::{Control, Error, OidcRevocationInput, oauth_error};
use std::{
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, Instant},
};

pub struct OidcRevocationHttpConfig {
    pub request_timeout: Duration,
    pub body_bytes: NonZeroUsize,
}
struct RevocationState {
    control: Arc<Control>,
    config: OidcRevocationHttpConfig,
}
/// `POST /oauth/revoke` (RFC 7009).
pub fn oidc_revocation_router(
    control: Arc<Control>,
    config: OidcRevocationHttpConfig,
) -> Result<Router, OidcTokenHttpConfigurationError> {
    if !crate::http::valid_timeout(config.request_timeout)
        || isize::try_from(config.body_bytes.get()).is_err()
        || control.oidc_parameter_bytes().is_none()
    {
        return Err(OidcTokenHttpConfigurationError);
    }
    Ok(Router::new()
        .route("/oauth/revoke", post(revoke))
        .with_state(Arc::new(RevocationState {
            control: Arc::new(control.with_timeout(config.request_timeout)),
            config,
        }))
        .layer(middleware::map_response(private_response)))
}
const PARAMETERS: &[&str] = &[
    "token",
    "token_type_hint",
    "client_id",
    "client_secret",
    "client_assertion",
    "client_assertion_type",
];
async fn revoke(State(state): State<Arc<RevocationState>>, request: Request) -> Response {
    let timeout = state.config.request_timeout + crate::http::COMMIT_GRACE;
    crate::http::within(timeout, revocation(&state, request))
        .await
        .unwrap_or_else(failure)
}
async fn revocation(state: &RevocationState, request: Request) -> Result<Response, Error> {
    let end = Instant::now() + state.config.request_timeout;
    let parsed =
        crate::oauth_form::read(request, PARAMETERS, end, state.config.body_bytes.get()).await?;
    if parsed.fields.contains_key("client_secret") {
        return Err(oauth_error("invalid_client"));
    }
    let get = |name: &str| parsed.fields.get(name).map(|v| v.as_str());
    state
        .control
        .revoke_oidc(OidcRevocationInput {
            token: get("token"),
            client_id: get("client_id"),
            token_type_hint: get("token_type_hint"),
            authorization: parsed
                .authorization
                .as_ref()
                .map(|(u, p)| (u.as_str(), p.as_bytes())),
        })
        .await?;
    Ok(no_store(StatusCode::OK.into_response()))
}

async fn private_response(response: Response) -> Response {
    no_store(response)
}
