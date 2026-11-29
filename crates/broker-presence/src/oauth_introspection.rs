//! RFC7662 inspection authorized by a Broker access Bearer, never a public client identifier.
use crate::{http::no_store, oauth_token::OidcTokenHttpConfigurationError};
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware,
    response::{IntoResponse, Response},
    routing::post,
};
use broker_control::{Control, Error};
use std::{
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub struct OidcIntrospectionHttpConfig {
    pub request_timeout: Duration,
    pub body_bytes: NonZeroUsize,
}
struct IntrospectionState {
    control: Arc<Control>,
    parameter_bytes: usize,
    config: OidcIntrospectionHttpConfig,
}
/// `POST /oauth/introspect`, authorized by a live Broker access token of the same client.
pub fn oidc_introspection_router(
    control: Arc<Control>,
    config: OidcIntrospectionHttpConfig,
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
        .route("/oauth/introspect", post(introspect))
        .with_state(Arc::new(IntrospectionState {
            control: Arc::new(control.with_timeout(config.request_timeout)),
            parameter_bytes,
            config,
        }))
        .layer(middleware::map_response(private_response)))
}
async fn private_response(response: Response) -> Response {
    no_store(response)
}
fn failure(error: Error) -> Response {
    let response = crate::http::oauth_failure(&error);
    if response.status() == StatusCode::UNAUTHORIZED {
        return crate::http::challenge(
            response,
            r#"Bearer realm="graphit-broker", error="invalid_token""#,
        );
    }
    response
}
fn invalid_request() -> Response {
    crate::http::oauth_error(StatusCode::BAD_REQUEST, "invalid_request")
}
fn authority(request: &mut Request) -> Result<Zeroizing<String>, Error> {
    for (name, value) in request.headers_mut().iter_mut() {
        if name == header::AUTHORIZATION {
            value.set_sensitive(true);
        }
    }
    let token = crate::http::optional_bearer(request.headers())
        .ok()
        .flatten()
        .ok_or_else(|| broker_control::oauth_error("invalid_token"))?;
    let token = Zeroizing::new(token.token().to_owned());
    // The shared form parser handles client credentials elsewhere; this route accepts only Bearer.
    request.headers_mut().remove(header::AUTHORIZATION);
    Ok(token)
}
async fn introspect(
    State(state): State<Arc<IntrospectionState>>,
    mut request: Request,
) -> Response {
    let end = Instant::now() + state.config.request_timeout;
    let authority = match authority(&mut request) {
        Ok(token) => token,
        Err(error) => return failure(error),
    };
    let parsed = match crate::oauth_form::read(
        request,
        &["token", "token_type_hint"],
        end,
        state.config.body_bytes.get(),
    )
    .await
    {
        Ok(parsed) => parsed,
        Err(error) if error.code == "deadline" => return failure(error),
        Err(_) => return invalid_request(),
    };
    if parsed
        .fields
        .values()
        .any(|value| value.len() > state.parameter_bytes)
    {
        return invalid_request();
    }
    let token = parsed.fields.get("token").map(|value| value.as_str());
    let timeout = state.config.request_timeout + crate::http::COMMIT_GRACE;
    match crate::http::within(timeout, state.control.introspect_oidc(&authority, token)).await {
        Ok(result) => Json(result).into_response(),
        Err(error) => failure(error),
    }
}
