//! `POST /v1/project/access/authorize`: may the caller use a project module?
use crate::http::{Authenticated, Ingress, finish, within};
use axum::{
    Json, Router,
    extract::{FromRequest, Request, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::post,
};
use broker_control::{Accept, Action, Capability, Control, Error, Module};
use serde::{Deserialize, Serialize};
use std::{fmt, num::NonZeroUsize, sync::Arc, time::Duration};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectAuthorizationHttpConfigurationError;
impl fmt::Display for ProjectAuthorizationHttpConfigurationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid project authorization HTTP configuration")
    }
}
impl std::error::Error for ProjectAuthorizationHttpConfigurationError {}

/// Broker JWTs carrying `required_scopes` are accepted.
pub struct BrokerProjectAuthorizationHttpConfig {
    pub required_scopes: Vec<String>,
    pub body_bytes: NonZeroUsize,
    pub request_timeout: Duration,
}
broker_security::redacted!(BrokerProjectAuthorizationHttpConfig);
fn valid_broker_config(config: &BrokerProjectAuthorizationHttpConfig) -> bool {
    !config
        .required_scopes
        .iter()
        .any(|s| s.trim().is_empty() || s.contains(' '))
        && crate::http::valid_timeout(config.request_timeout)
}
struct ProjectState {
    control: Arc<Control>,
    accept: Accept,
    config: BrokerProjectAuthorizationHttpConfig,
}
impl Ingress for ProjectState {
    fn control(&self) -> &Control {
        &self.control
    }
    fn accept(&self) -> &Accept {
        &self.accept
    }
}
pub fn broker_project_authorization_router(
    control: Arc<Control>,
    config: BrokerProjectAuthorizationHttpConfig,
) -> Result<Router, ProjectAuthorizationHttpConfigurationError> {
    if !valid_broker_config(&config) {
        return Err(ProjectAuthorizationHttpConfigurationError);
    }
    let state = ProjectState {
        control,
        accept: Accept {
            native: true,
            local: None,
            upstream: false,
            scopes: config.required_scopes.clone(),
        },
        config,
    };
    Ok(finish(
        Router::new()
            .route("/v1/project/access/authorize", post(authorize_project))
            .with_state(Arc::new(state)),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectRequestFields {
    project_id: String,
    #[serde(deserialize_with = "string_enum")]
    module: ModuleRequest,
    #[serde(deserialize_with = "string_enum")]
    action: ActionRequest,
}
struct ProjectRequest {
    project_id: String,
    module: ModuleRequest,
    action: ActionRequest,
}
impl<'de> Deserialize<'de> for ProjectRequest {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let fields: ProjectRequestFields = broker_now_wire::object(deserializer)?;
        Ok(ProjectRequest {
            project_id: fields.project_id,
            module: fields.module,
            action: fields.action,
        })
    }
}
fn string_enum<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    let value = String::deserialize(deserializer)?;
    T::deserialize(serde::de::value::StringDeserializer::<D::Error>::new(value))
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum ModuleRequest {
    Task,
    Memory,
    Knowledge,
    Ast,
    Hub,
}
impl From<ModuleRequest> for Module {
    fn from(value: ModuleRequest) -> Self {
        match value {
            ModuleRequest::Task => Self::Task,
            ModuleRequest::Memory => Self::Memory,
            ModuleRequest::Knowledge => Self::Knowledge,
            ModuleRequest::Ast => Self::Ast,
            ModuleRequest::Hub => Self::Hub,
        }
    }
}
#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum ActionRequest {
    Read,
    Write,
}
impl From<ActionRequest> for Action {
    fn from(value: ActionRequest) -> Self {
        match value {
            ActionRequest::Read => Self::Read,
            ActionRequest::Write => Self::Write,
        }
    }
}
#[derive(Serialize)]
struct SubjectResponse<'a> {
    issuer: &'a str,
    subject: &'a str,
}
#[derive(Serialize)]
struct ProjectResponse<'a> {
    subject: SubjectResponse<'a>,
    project_id: &'a str,
    module: &'static str,
    action: &'static str,
}
fn invalid_request() -> Error {
    Error::invalid("invalid_request", "invalid project access request")
}
async fn authorize_project(
    State(state): State<Arc<ProjectState>>,
    Authenticated(principal): Authenticated,
    mut request: Request,
) -> Result<Response, Error> {
    if request.uri().query().is_some_and(|query| !query.is_empty()) {
        return Err(invalid_request());
    }
    axum::extract::DefaultBodyLimit::max(state.config.body_bytes.get()).apply(&mut request);
    within(state.config.request_timeout, async {
        let Json(input) = Json::<ProjectRequest>::from_request(request, &())
            .await
            .map_err(|error| match error.status() {
                StatusCode::PAYLOAD_TOO_LARGE => {
                    Error::invalid("body_too_large", "the request body is too large")
                        .with_status(StatusCode::PAYLOAD_TOO_LARGE)
                }
                StatusCode::UNSUPPORTED_MEDIA_TYPE => Error::invalid(
                    "unsupported_media_type",
                    "the request body must be application/json",
                )
                .with_status(StatusCode::UNSUPPORTED_MEDIA_TYPE),
                _ => invalid_request(),
            })?;
        let (module, action): (Module, Action) = (input.module.into(), input.action.into());
        state
            .control
            .authorize(
                &principal,
                Some(&input.project_id),
                Capability::Project(module, action),
            )
            .await
            .map_err(|e| match e.code {
                "invalid_project" | "invalid_operation" => invalid_request(),
                _ => e,
            })?;
        Ok(Json(ProjectResponse {
            subject: SubjectResponse {
                issuer: principal.issuer(),
                subject: principal.subject(),
            },
            project_id: &input.project_id,
            module: module.as_str(),
            action: action.as_str(),
        })
        .into_response())
    })
    .await
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn project_request_rejects_unknown_duplicate_and_case_aliases() {
        for raw in [
            r#"["p","task","read"]"#,
            r#"{"project_id":"p","module":{"task":null},"action":"read"}"#,
            r#"{"project_id":"p","module":"task","action":{"read":null}}"#,
            r#"{"project_id":"p","module":[],"action":"read"}"#,
            r#"{"project_id":"p","module":"task","action":1}"#,
            r#"{"project_id":"p","module":"Task","action":"read"}"#,
            r#"{"project_id":"p","module":"task","action":"Read"}"#,
            r#"{"project_id":"p","module":"task","action":"read","subject":"forged"}"#,
            r#"{"project_id":"p","project_id":"q","module":"task","action":"read"}"#,
            r#"{"project_id":"p","module":"task","module":"ast","action":"read"}"#,
            r#"{"project_id":"p","module":"task","action":"read","action":"write"}"#,
            r#"{"project_id":"p","module":"task","action":"read"} {}"#,
            r#"{"project_id":"p","module":"task"}"#,
            r#"{"project_id":"p","module":"task","action":null}"#,
        ] {
            assert!(serde_json::from_str::<ProjectRequest>(raw).is_err());
        }
    }
    #[test]
    fn broker_configuration_is_validated() {
        let mut config = BrokerProjectAuthorizationHttpConfig {
            required_scopes: vec![],
            body_bytes: NonZeroUsize::new(1024).unwrap(),
            request_timeout: Duration::from_secs(2),
        };
        assert!(valid_broker_config(&config));
        for scope in ["", " ", "a b"] {
            config.required_scopes = vec![scope.into()];
            assert!(!valid_broker_config(&config));
        }
        config.required_scopes = vec!["project-api".into()];
        assert!(valid_broker_config(&config));
        config.request_timeout = Duration::ZERO;
        assert!(!valid_broker_config(&config));
        config.request_timeout = Duration::MAX;
        assert!(!valid_broker_config(&config));
        assert_eq!(
            format!("{config:?}"),
            "BrokerProjectAuthorizationHttpConfig([REDACTED])"
        );
    }
}
