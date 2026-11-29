//! RP-initiated disposal using a signed Broker ID hint; no redirect or alternate authority.
use crate::{
    http::no_store,
    oauth_token::{OidcTokenHttpConfigurationError, failure},
};
use axum::{
    Router,
    body::to_bytes,
    extract::{Request, State},
    http::{Method, StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::any,
};
use broker_control::{Control, Error, OidcEndSessionInput, oauth_error};
use std::{
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, Instant},
};

pub struct OidcEndSessionHttpConfig {
    pub request_timeout: Duration,
    pub body_bytes: NonZeroUsize,
}
struct EndSessionState {
    control: Arc<Control>,
    parameter_bytes: usize,
    config: OidcEndSessionHttpConfig,
}
/// `GET|POST /oauth/end-session`: RP-initiated logout with a signed ID token hint.
pub fn oidc_end_session_router(
    control: Arc<Control>,
    config: OidcEndSessionHttpConfig,
) -> Result<Router, OidcTokenHttpConfigurationError> {
    if !crate::http::valid_timeout(config.request_timeout)
        || isize::try_from(config.body_bytes.get()).is_err()
    {
        return Err(OidcTokenHttpConfigurationError);
    }
    let parameter_bytes = control
        .oidc_parameter_bytes()
        .ok_or(OidcTokenHttpConfigurationError)?;
    Ok(Router::new()
        .route("/oauth/end-session", any(end_session))
        .with_state(Arc::new(EndSessionState {
            control: Arc::new(control.with_timeout(config.request_timeout)),
            parameter_bytes,
            config,
        }))
        .layer(middleware::map_response(private_response)))
}
async fn private_response(response: Response) -> Response {
    no_store(response)
}
const PARAMETERS: &[&str] = &[
    "id_token_hint",
    "client_id",
    "post_logout_redirect_uri",
    "state",
    "ui_locales",
    "logout_hint",
];
async fn end_session(State(state): State<Arc<EndSessionState>>, mut request: Request) -> Response {
    if request.method() != Method::GET && request.method() != Method::POST {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "GET, POST")],
        )
            .into_response();
    }
    // These credentials never select or enlarge the signed disposal authority.
    request.headers_mut().remove(header::AUTHORIZATION);
    request.headers_mut().remove(header::COOKIE);
    let timeout = state.config.request_timeout + crate::http::COMMIT_GRACE;
    crate::http::within(timeout, logout(&state, request))
        .await
        .unwrap_or_else(failure)
}
async fn logout(state: &EndSessionState, request: Request) -> Result<Response, Error> {
    let end = Instant::now() + state.config.request_timeout;
    let invalid = || oauth_error("invalid_request");
    let query = request.uri().query().unwrap_or("");
    if query.len() > state.parameter_bytes {
        return Err(invalid());
    }
    let query_fields = crate::oauth_form::form(query.as_bytes(), PARAMETERS)?;
    let fields = if request.method() == Method::GET {
        let body = tokio::time::timeout_at(
            end.into(),
            to_bytes(request.into_body(), state.config.body_bytes.get()),
        )
        .await
        .map_err(|_| Error::deadline())?
        .map_err(|_| invalid())?;
        if !body.is_empty() {
            return Err(invalid());
        }
        query_fields
    } else {
        crate::oauth_form::read(request, PARAMETERS, end, state.config.body_bytes.get())
            .await?
            .fields
    };
    if fields.contains_key("post_logout_redirect_uri") {
        return Err(invalid());
    }
    let size = fields
        .values()
        .try_fold(0usize, |n, v| n.checked_add(v.len()))
        .ok_or_else(invalid)?;
    if size > state.parameter_bytes {
        return Err(invalid());
    }
    let get = |name: &str| fields.get(name).map(|v| v.as_str());
    state
        .control
        .end_oidc_session(OidcEndSessionInput {
            id_token_hint: get("id_token_hint"),
            client_id: get("client_id"),
        })
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
