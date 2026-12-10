//! `POST /v1/project/access/authorize`: may the caller use a project module?
use crate::http::{Authenticated, Ingress, finish, json_body, within};
use axum::{
    Router,
    extract::{DefaultBodyLimit, Request, State},
    http::StatusCode,
    routing::post,
};
use broker_control::{Accept, Action, Capability, Control, Error, Module};
use serde::Deserialize;
use std::{num::NonZeroUsize, sync::Arc, time::Duration};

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
) -> Result<Router, broker_control::Error> {
    if !valid_broker_config(&config) {
        return Err(broker_control::Error::configuration());
    }
    let limit = DefaultBodyLimit::max(config.body_bytes.get());
    let state = ProjectState {
        control,
        accept: Accept {
            native: true,
            local: None,
            upstream: false,
            scopes: config.required_scopes.clone(),
            indexing_job: false,
        },
        config,
    };
    Ok(finish(
        Router::new()
            .route("/v1/project/access/authorize", post(authorize_project))
            .with_state(Arc::new(state))
            .layer(limit),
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
    Answer,
    Mesh,
    Hub,
}
impl From<ModuleRequest> for Module {
    fn from(value: ModuleRequest) -> Self {
        match value {
            ModuleRequest::Task => Self::Task,
            ModuleRequest::Memory => Self::Memory,
            ModuleRequest::Knowledge => Self::Knowledge,
            ModuleRequest::Ast => Self::Ast,
            ModuleRequest::Answer => Self::Answer,
            ModuleRequest::Mesh => Self::Mesh,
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
fn invalid_request() -> Error {
    Error::invalid("invalid_request", "invalid project access request")
}
async fn authorize_project(
    State(state): State<Arc<ProjectState>>,
    Authenticated(principal): Authenticated,
    request: Request,
) -> Result<StatusCode, Error> {
    if request.uri().query().is_some_and(|query| !query.is_empty()) {
        return Err(invalid_request());
    }
    within(state.config.request_timeout, async {
        let input = json_body::<ProjectRequest>(request).await?;
        state
            .control
            .authorize(
                &principal,
                Some(&input.project_id),
                Capability::Project(input.module.into(), input.action.into()),
            )
            .await
            .map_err(|e| match e.code {
                "invalid_project" | "invalid_operation" => invalid_request(),
                _ => e,
            })?;
        Ok(StatusCode::NO_CONTENT)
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
    fn project_request_names_every_module() {
        for module in [
            Module::Task,
            Module::Memory,
            Module::Knowledge,
            Module::Ast,
            Module::Answer,
            Module::Mesh,
            Module::Hub,
        ] {
            let raw = format!(
                r#"{{"project_id":"p","module":"{}","action":"read"}}"#,
                module.as_str()
            );
            let request = serde_json::from_str::<ProjectRequest>(&raw).unwrap();
            assert_eq!(Module::from(request.module), module);
        }
        let raw = r#"{"project_id":"p","module":"Answer","action":"read"}"#;
        assert!(serde_json::from_str::<ProjectRequest>(raw).is_err());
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
