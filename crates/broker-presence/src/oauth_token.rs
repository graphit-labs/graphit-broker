//! The token endpoint: authorization-code, refresh and device-code grants.
use crate::http::{no_store, oauth_failure};
use axum::{
    Json, Router,
    extract::{Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};
use broker_control::{Control, Error, OidcRefreshInput, OidcTokenExchangeInput, oauth_error};
use serde::Serialize;
use std::{fmt, num::NonZeroUsize, sync::Arc, time::Duration};

#[derive(Clone, Copy, Debug)]
pub struct OidcTokenHttpConfig {
    request_timeout: Duration,
    body_bytes: usize,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OidcTokenHttpConfigurationError;
impl fmt::Display for OidcTokenHttpConfigurationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid OIDC token HTTP configuration")
    }
}
impl std::error::Error for OidcTokenHttpConfigurationError {}
impl OidcTokenHttpConfig {
    pub fn new(
        request_timeout: Duration,
        body_bytes: NonZeroUsize,
    ) -> Result<Self, OidcTokenHttpConfigurationError> {
        if !crate::http::valid_timeout(request_timeout)
            || isize::try_from(body_bytes.get()).is_err()
        {
            return Err(OidcTokenHttpConfigurationError);
        }
        Ok(Self {
            request_timeout,
            body_bytes: body_bytes.get(),
        })
    }
}
struct TokenState {
    control: Arc<Control>,
    config: OidcTokenHttpConfig,
}
/// `POST /oauth/token` over a [`Control`] serving the OpenID Provider. The device grant is
/// served when its policy is configured.
pub fn oidc_token_router(control: Arc<Control>, config: OidcTokenHttpConfig) -> Router {
    Router::new()
        .route("/oauth/token", post(exchange))
        .with_state(Arc::new(TokenState {
            control: Arc::new(control.with_timeout(config.request_timeout)),
            config,
        }))
}
#[derive(Serialize)]
struct TokenWire<'a> {
    access_token: &'a str,
    id_token: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    refresh_token: Option<&'a str>,
    token_type: &'static str,
    expires_in: u64,
    scope: &'a str,
}
/// An RFC 6749 §5.2 error; `invalid_client` carries a Basic challenge.
pub(super) fn failure(error: Error) -> Response {
    let response = oauth_failure(&error);
    if response.status() == StatusCode::UNAUTHORIZED {
        return crate::http::challenge(response, "Basic realm=\"graphit-broker\"");
    }
    response
}
const PARAMETERS: &[&str] = &[
    "device_code",
    "grant_type",
    "client_id",
    "client_secret",
    "client_assertion",
    "client_assertion_type",
    "code",
    "redirect_uri",
    "code_verifier",
    "resource",
    "scope",
    "refresh_token",
];
async fn exchange(State(state): State<Arc<TokenState>>, request: Request) -> Response {
    let timeout = state.config.request_timeout;
    crate::http::within(timeout + crate::http::COMMIT_GRACE, grant(&state, request))
        .await
        .unwrap_or_else(failure)
}
async fn grant(state: &TokenState, request: Request) -> Result<Response, Error> {
    let body_bytes = state.config.body_bytes;
    if request.uri().query().is_some_and(|q| q.len() > body_bytes) {
        return Err(oauth_error("invalid_request"));
    }
    let end = std::time::Instant::now() + state.config.request_timeout;
    let parsed = crate::oauth_form::read(request, PARAMETERS, end, body_bytes).await?;
    let fields = parsed.fields;
    let header = parsed.authorization;
    let get = |key: &str| fields.get(key).map(|v| v.as_str());
    let authorization = header.as_ref().map(|(u, p)| (u.as_str(), p.as_bytes()));
    let control = &state.control;
    if get("grant_type") == Some(broker_control::DEVICE_GRANT_TYPE) {
        if get("scope").is_some_and(|s| !s.is_empty()) {
            return Err(oauth_error("invalid_scope"));
        }
        if authorization.is_some()
            || [
                "client_secret",
                "code",
                "redirect_uri",
                "code_verifier",
                "resource",
                "refresh_token",
            ]
            .iter()
            .any(|k| get(k).is_some())
        {
            return Err(oauth_error("invalid_request"));
        }
        let result = async {
            let tokens = control
                .poll_device(
                    get("client_id").unwrap_or(""),
                    get("device_code").unwrap_or(""),
                )
                .await?;
            #[derive(Serialize)]
            struct DeviceWire<'a> {
                access_token: &'a str,
                token_type: &'static str,
                expires_in: u64,
                scope: &'a str,
            }
            Ok(no_store(
                Json(DeviceWire {
                    access_token: tokens.access_token(),
                    token_type: "Bearer",
                    expires_in: tokens.expires_in()?,
                    scope: tokens.scope(),
                })
                .into_response(),
            ))
        }
        .await;
        return Ok(result.unwrap_or_else(crate::oauth_device::failure));
    }
    if get("device_code").is_some() {
        return Err(oauth_error("invalid_request"));
    }
    let tokens = if get("grant_type") == Some("refresh_token") {
        control
            .refresh_oidc(OidcRefreshInput {
                grant_type: get("grant_type"),
                client_id: get("client_id"),
                refresh_token: get("refresh_token"),
                scope: get("scope"),
                resource: get("resource"),
                authorization,
            })
            .await?
    } else {
        control
            .exchange_oidc_code(OidcTokenExchangeInput {
                grant_type: get("grant_type"),
                client_id: get("client_id"),
                code: get("code"),
                redirect_uri: get("redirect_uri"),
                code_verifier: get("code_verifier"),
                resource: get("resource"),
                authorization,
            })
            .await?
    };
    let expires_in = tokens.expires_in()?;
    Ok(no_store(
        Json(TokenWire {
            access_token: tokens.access_token(),
            id_token: tokens.id_token(),
            refresh_token: tokens.refresh_token(),
            token_type: "Bearer",
            expires_in,
            scope: tokens.scope(),
        })
        .into_response(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn form(
        raw: &[u8],
    ) -> Result<std::collections::BTreeMap<String, zeroize::Zeroizing<String>>, Error> {
        crate::oauth_form::form(raw, PARAMETERS)
    }
    #[test]
    fn known_scalar_duplicates_fail_and_unknown_extensions_are_ignored() {
        assert!(form(b"code=a&code=b").is_err());
        assert!(form(b"resource=a&resource=a").is_err());
        let f = form(b"extension=a&extension=b&code=literal%2Bcode").unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f["code"].as_str(), "literal+code");
        assert!(form(b"code=%FF").is_err());
    }
}
