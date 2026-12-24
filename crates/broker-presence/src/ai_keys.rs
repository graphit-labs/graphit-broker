//! `/v1/ai-keys`: people's own AI credentials (API keys, subscription tokens and login files),
//! kept for the Graphit Code server they sign in to. `Authorization` carries the server's service credential and [`USER_TOKEN`] the person's
//! access token; every route needs both (see `broker_control::ai_keys`). The secret itself leaves
//! the Broker only through `GET /v1/ai-key-secrets`.
use crate::http::{Authenticated, Ingress, finish, json_body, no_store_layer, within};
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, Request, State, rejection::PathRejection},
    http::{HeaderMap, HeaderName, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, put},
};
use broker_control::{AI_KEY_MAX_BYTES, Accept, AiKeyKind, AiKeyOwner, Control, Error, Principal};
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};
use zeroize::Zeroizing;

/// The header with the person's Broker access JWT, without a scheme.
pub const USER_TOKEN: HeaderName = HeaderName::from_static("x-graphit-user-token");

/// Service credentials (`gb_sc_`) of `audience` are accepted.
pub struct AiKeysHttpConfig {
    pub audience: String,
    pub request_timeout: Duration,
}

struct AiKeysState {
    control: Arc<Control>,
    accept: Accept,
    timeout: Duration,
}
impl Ingress for AiKeysState {
    fn control(&self) -> &Control {
        &self.control
    }
    fn accept(&self) -> &Accept {
        &self.accept
    }
}

pub fn ai_keys_router(control: Arc<Control>, config: AiKeysHttpConfig) -> Result<Router, Error> {
    if config.audience.trim().is_empty() || !crate::http::valid_timeout(config.request_timeout) {
        return Err(Error::configuration());
    }
    let state = Arc::new(AiKeysState {
        control,
        accept: Accept {
            local: Some(config.audience),
            ..Accept::default()
        },
        timeout: config.request_timeout,
    });
    Ok(finish(
        Router::new()
            .route("/v1/ai-keys", get(list))
            .route("/v1/ai-keys/{provider}", put(save).delete(remove))
            .route("/v1/ai-key-secrets", get(secrets))
            .layer(DefaultBodyLimit::max(AI_KEY_MAX_BYTES * 2))
            .with_state(state),
    )
    .layer(no_store_layer()))
}

/// The person named by the single [`USER_TOKEN`] header.
async fn owner(
    state: &AiKeysState,
    server: &Principal,
    headers: &HeaderMap,
) -> Result<AiKeyOwner, Error> {
    let mut values = headers.get_all(USER_TOKEN).iter();
    let token = match (values.next(), values.next()) {
        (Some(value), None) => value.to_str().unwrap_or_default(),
        _ => "",
    };
    state.control.ai_key_owner(server, token).await
}

fn provider(path: Result<Path<String>, PathRejection>) -> Result<String, Error> {
    path.map(|Path(provider)| provider)
        .map_err(|_| Error::invalid("invalid_provider", "invalid AI provider"))
}

#[derive(Serialize)]
struct KeyWire {
    provider: String,
    kind: &'static str,
    hint: String,
    updated_at: String,
}
#[derive(Serialize)]
struct SecretWire<'a> {
    provider: &'a str,
    kind: &'static str,
    key: &'a str,
}
/// Mirrored by graphit-code (`graphit-auth/src/broker/ai_keys.rs`).
#[derive(Serialize)]
struct KeysWire<T> {
    keys: Vec<T>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SaveWire {
    kind: String,
    key: String,
}

async fn list(
    State(state): State<Arc<AiKeysState>>,
    Authenticated(server): Authenticated,
    headers: HeaderMap,
) -> Result<Response, Error> {
    within(state.timeout, async {
        let owner = owner(&state, &server, &headers).await?;
        let keys = state.control.ai_keys(&owner).await?;
        let keys = keys
            .into_iter()
            .map(|key| KeyWire {
                provider: key.provider,
                kind: key.kind.as_str(),
                hint: key.hint,
                updated_at: key.updated_at,
            })
            .collect();
        Ok(Json(KeysWire { keys }).into_response())
    })
    .await
}
async fn secrets(
    State(state): State<Arc<AiKeysState>>,
    Authenticated(server): Authenticated,
    headers: HeaderMap,
) -> Result<Response, Error> {
    within(state.timeout, async {
        let owner = owner(&state, &server, &headers).await?;
        let keys = state.control.ai_key_secrets(&owner).await?;
        let keys = keys
            .iter()
            .map(|key| SecretWire {
                provider: &key.provider,
                kind: key.kind.as_str(),
                key: &key.key,
            })
            .collect();
        Ok(Json(KeysWire { keys }).into_response())
    })
    .await
}
async fn save(
    State(state): State<Arc<AiKeysState>>,
    path: Result<Path<String>, PathRejection>,
    Authenticated(server): Authenticated,
    request: Request,
) -> Result<StatusCode, Error> {
    let provider = provider(path)?;
    within(state.timeout, async {
        let owner = owner(&state, &server, request.headers()).await?;
        let body = json_body::<SaveWire>(request).await?;
        let key = Zeroizing::new(body.key);
        let kind = AiKeyKind::parse(&body.kind)?;
        state
            .control
            .set_ai_key(&owner, &provider, kind, &key)
            .await?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}
async fn remove(
    State(state): State<Arc<AiKeysState>>,
    path: Result<Path<String>, PathRejection>,
    Authenticated(server): Authenticated,
    headers: HeaderMap,
) -> Result<StatusCode, Error> {
    let provider = provider(path)?;
    within(state.timeout, async {
        let owner = owner(&state, &server, &headers).await?;
        state.control.delete_ai_key(&owner, &provider).await?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}
