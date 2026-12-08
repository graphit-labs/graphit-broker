//! `POST /v1/s3/credentials`: short-lived storage credentials for a granted scope.
use crate::http::{Authenticated, Ingress, finish as routes, json_body, within};
use axum::{
    Router,
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, Request, State},
    http::header,
    response::{IntoResponse, Response},
    routing::{any, post},
};
use broker_control::{Accept, Control, Error, Module, StorageGrant, StorageScope};
use broker_now_wire::MapOnly;
use broker_storage::{IssuedStorageCredentials, StorageCredentialsService, StorageIssueError};
use serde::{Deserialize, Serialize};
use std::{num::NonZeroUsize, sync::Arc, time::Duration};
use zeroize::Zeroizing;

/// Broker JWTs and local bearers of `audience`, each carrying `required_scopes`.
pub struct StorageCredentialsHttpConfig {
    pub required_scopes: Vec<String>,
    pub audience: String,
    pub default_route: String,
    pub body_bytes: NonZeroUsize,
    pub request_timeout: Duration,
    pub enabled: bool,
}
broker_security::redacted!(StorageCredentialsHttpConfig);

struct CredentialsState {
    control: Arc<Control>,
    accept: Accept,
    issuer: Arc<StorageCredentialsService>,
    config: StorageCredentialsHttpConfig,
}
impl Ingress for CredentialsState {
    fn control(&self) -> &Control {
        &self.control
    }
    fn accept(&self) -> &Accept {
        &self.accept
    }
}
fn finish(router: Router) -> Router {
    routes(router).layer(crate::http::no_store_layer())
}
pub fn storage_credentials_router(
    control: Arc<Control>,
    issuer: Option<Arc<StorageCredentialsService>>,
    config: StorageCredentialsHttpConfig,
) -> Result<Router, broker_control::Error> {
    if !crate::http::valid_timeout(config.request_timeout)
        || config.required_scopes.iter().any(|s| s.trim().is_empty())
    {
        return Err(broker_control::Error::configuration());
    }
    if !config.enabled {
        return Ok(finish(Router::new().route(
            "/v1/s3/credentials",
            any(|| async { Error::not_found("capability_disabled", "storage is disabled") }),
        )));
    }
    if config.default_route.trim().is_empty() || config.audience.trim().is_empty() {
        return Err(broker_control::Error::configuration());
    }
    let state = CredentialsState {
        control,
        accept: Accept {
            native: true,
            local: Some(config.audience.clone()),
            upstream: false,
            scopes: config.required_scopes.clone(),
            indexing_job: true,
        },
        issuer: issuer.ok_or_else(broker_control::Error::configuration)?,
        config,
    };
    let limit = DefaultBodyLimit::max(state.config.body_bytes.get());
    Ok(finish(
        Router::new()
            .route(
                "/v1/s3/credentials",
                post(issue).with_state(Arc::new(state)),
            )
            .layer(limit),
    ))
}

async fn issue(
    State(state): State<Arc<CredentialsState>>,
    Authenticated(principal): Authenticated,
    request: Request,
) -> Result<Response, Error> {
    within(state.config.request_timeout, async {
        let body = json_body::<MapOnly<CredentialsRequest>>(request).await;
        // A bearer that expired while the body arrived no longer authenticates.
        if std::time::SystemTime::now() >= principal.expires_at() {
            return Err(Error::unauthorized());
        }
        let MapOnly(body) = body?;
        let scope = body.into_scope()?;
        let grant = state
            .control
            .storage_grant(&principal, &scope, state.config.default_route.trim())
            .await?;
        response(&state.issuer, &grant).await
    })
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CredentialsRequest {
    scope: String,
    module: String,
    #[serde(default, deserialize_with = "present_string")]
    project_id: Option<String>,
    #[serde(default, deserialize_with = "present_string")]
    installation_id: Option<String>,
}
// Absence is DATA; an explicitly present null or non-string is invalid JSON.
fn present_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}
impl CredentialsRequest {
    fn into_scope(self) -> Result<StorageScope, Error> {
        let invalid = || Error::invalid("invalid_scope", "invalid storage scope");
        let invalid_json = || Error::invalid("invalid_json", "the request body is not valid");
        match self.scope.as_str() {
            "project" => {
                if self.installation_id.is_some() {
                    return Err(invalid_json());
                }
                let project = self.project_id.as_deref().ok_or_else(invalid_json)?;
                let module = match self.module.as_str() {
                    "hub" => Module::Hub,
                    "task" => Module::Task,
                    "memory" => Module::Memory,
                    "knowledge" => Module::Knowledge,
                    "ast" => Module::Ast,
                    "answer" => Module::Answer,
                    _ => return Err(invalid()),
                };
                StorageScope::project(project, module).map_err(|_| invalid())
            }
            "user" if self.project_id.is_none() => {
                let module = match self.module.as_str() {
                    "memory" => Module::Memory,
                    "answer" => Module::Answer,
                    _ => return Err(invalid()),
                };
                let installation = self.installation_id.as_deref().ok_or_else(invalid)?;
                StorageScope::user_corpus(installation, module).map_err(|_| invalid())
            }
            "hub"
                if self.module == "hub"
                    && self.project_id.is_none()
                    && self.installation_id.is_none() =>
            {
                Ok(StorageScope::GlobalHub)
            }
            _ => Err(invalid()),
        }
    }
}
#[derive(Serialize)]
struct CredentialsResponse<'a> {
    access_key_id: &'a str,
    secret_access_key: &'a str,
    session_token: &'a str,
    expires_at: &'a str,
    bucket: &'a str,
    region: &'a str,
    endpoint: Option<&'a str>,
    prefix: &'a str,
    conditional_delete: bool,
    /// Whether the store refuses an overwriting copy itself; otherwise copy by multipart upload.
    copy_if_not_exists: bool,
    revision: u64,
}
struct SecretBody(Zeroizing<Vec<u8>>);
impl AsRef<[u8]> for SecretBody {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}
fn encode(keys: &IssuedStorageCredentials) -> Result<SecretBody, Error> {
    let revision = u64::try_from(keys.authorization_revision())
        .ok()
        .filter(|v| *v > 0)
        .ok_or_else(|| provider_failed("invalid_credentials"))?;
    let wire = CredentialsResponse {
        access_key_id: keys.access_key_id(),
        secret_access_key: keys.secret_access_key(),
        session_token: keys.session_token(),
        expires_at: keys.expires_at(),
        bucket: keys.bucket(),
        region: keys.region(),
        endpoint: keys.endpoint(),
        prefix: keys.base_prefix(),
        conditional_delete: keys.supports_conditional_delete(),
        copy_if_not_exists: false,
        revision,
    };
    let mut buffer = Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *buffer, &wire).map_err(|_| {
        Error::unavailable("response_unavailable", "the response could not be encoded")
    })?;
    Ok(SecretBody(buffer))
}
async fn response(
    issuer: &StorageCredentialsService,
    grant: &StorageGrant,
) -> Result<Response, Error> {
    let keys = issuer.issue(grant).await.map_err(issue_failure)?;
    grant.check()?;
    let bytes = Bytes::from_owner(encode(&keys)?);
    let mut result = Body::from(bytes).into_response();
    result.headers_mut().insert(
        header::CONTENT_TYPE,
        headers::HeaderValue::from_static("application/json"),
    );
    Ok(result)
}
fn provider_failed(code: &'static str) -> Error {
    Error::unavailable(code, "the storage provider failed")
}
fn issue_failure(error: StorageIssueError) -> Error {
    let unavailable = |code| Error::unavailable(code, "storage credentials are unavailable");
    match error {
        StorageIssueError::Admission(error) => error,
        StorageIssueError::InvalidConfiguration => unavailable("configuration_unavailable"),
        StorageIssueError::RouteUnavailable => unavailable("route_unavailable"),
        StorageIssueError::PolicyTooLarge => unavailable("policy_too_large"),
        StorageIssueError::Deadline => Error::deadline(),
        StorageIssueError::Forbidden => provider_failed("storage_credentials_refused"),
        StorageIssueError::Provider => provider_failed("credential_provider_unavailable"),
        StorageIssueError::Sdk => provider_failed("storage_credentials_unavailable"),
        StorageIssueError::InvalidResponse => provider_failed("invalid_credentials"),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;
    #[test]
    fn request_is_exact_object_and_scope_data() {
        let good =
            r#"{"scope":"project","project_id":"01D39ZY06FGSCTVN4T2V9PKHFZ","module":"hub"}"#;
        for module in ["hub", "task", "memory", "knowledge", "ast", "answer"] {
            let data = good.replace("hub", module);
            let MapOnly(v) = serde_json::from_str::<MapOnly<CredentialsRequest>>(&data).unwrap();
            let scope = v.into_scope().unwrap();
            assert_eq!(scope.project_id(), Some("01D39ZY06FGSCTVN4T2V9PKHFZ"));
            assert_eq!(scope.module().as_str(), module);
        }
        for bad in [
            r#"["project","01D39ZY06FGSCTVN4T2V9PKHFZ","hub"]"#,
            r#"{"scope":"project","project_id":"01D39ZY06FGSCTVN4T2V9PKHFZ","module":"hub","route":"injected"}"#,
            r#"{"scope":"project","scope":"project","project_id":"01D39ZY06FGSCTVN4T2V9PKHFZ","module":"hub"}"#,
            r#"{"scope":"project","project_id":"01D39ZY06FGSCTVN4T2V9PKHFZ"}"#,
            r#"{"scope":{"project":null},"project_id":"01D39ZY06FGSCTVN4T2V9PKHFZ","module":"hub"}"#,
        ] {
            assert!(serde_json::from_str::<MapOnly<CredentialsRequest>>(bad).is_err());
        }
        for (scope, module, id) in [
            ("user", "hub", "01D39ZY06FGSCTVN4T2V9PKHFZ"),
            ("project", "fs", "01D39ZY06FGSCTVN4T2V9PKHFZ"),
            ("project", "hub", "00000000000000000000000000"),
        ] {
            assert!(
                CredentialsRequest {
                    scope: scope.into(),
                    module: module.into(),
                    project_id: Some(id.into()),
                    installation_id: None
                }
                .into_scope()
                .is_err()
            );
        }
    }
    #[test]
    fn project_required_and_unknown_id_errors_are_preserved() {
        for input in [
            r#"{"scope":"project","module":"memory"}"#,
            r#"{"scope":"project","module":"memory","project_id":"01D39ZY06FGSCTVN4T2V9PKHFZ","installation_id":"a"}"#,
        ] {
            let MapOnly(v) = serde_json::from_str::<MapOnly<CredentialsRequest>>(input).unwrap();
            let failure = v.into_scope().unwrap_err();
            assert_eq!(failure.status(), StatusCode::BAD_REQUEST);
            assert_eq!(failure.code, "invalid_json");
        }
    }
    #[test]
    fn user_request_has_exact_canonical_data_and_rejects_null_incompatible_ids() {
        for (name, module) in [("memory", Module::Memory), ("answer", Module::Answer)] {
            for installation in ["a", "Install-A", "Install.B_2", &"A".repeat(128)] {
                let data = serde_json::json!({"scope":"user","module":name,"installation_id":installation});
                let MapOnly(v) =
                    serde_json::from_value::<MapOnly<CredentialsRequest>>(data).unwrap();
                let scope = v.into_scope().unwrap();
                assert_eq!(scope.project_id(), None);
                assert_eq!(scope.installation_id(), Some(installation));
                assert_eq!(scope.module(), module);
            }
        }
        for bad in [
            r#"{"scope":"user","module":"memory","installation_id":null}"#,
            r#"{"scope":"user","module":"memory","installation_id":"a","project_id":null}"#,
            r#"{"scope":"project","module":"memory","project_id":"01D39ZY06FGSCTVN4T2V9PKHFZ","installation_id":null}"#,
            r#"{"scope":"user","module":"memory","installation_id":"a","installation_id":"b"}"#,
            r#"{"scope":"user","module":"memory","installation_id":"a","issuer":"injected"}"#,
            r#"["user","memory","a"]"#,
            r#"{"scope":"user","module":"memory","installation_id":"a"}{}"#,
        ] {
            assert!(serde_json::from_str::<MapOnly<CredentialsRequest>>(bad).is_err());
        }
        for data in [
            serde_json::json!({"scope":"user","module":"memory"}),
            serde_json::json!({"scope":"user","module":"memory","installation_id":"a","project_id":"01D39ZY06FGSCTVN4T2V9PKHFZ"}),
            serde_json::json!({"scope":"project","module":"memory","project_id":"01D39ZY06FGSCTVN4T2V9PKHFZ","installation_id":"a"}),
            serde_json::json!({"scope":"user","module":"hub","installation_id":"a"}),
            serde_json::json!({"scope":"user","module":"task","installation_id":"a"}),
            serde_json::json!({"scope":"user","module":"knowledge","installation_id":"a"}),
            serde_json::json!({"scope":"user","module":"ast","installation_id":"a"}),
            serde_json::json!({"scope":"user","module":"Answer","installation_id":"a"}),
            serde_json::json!({"scope":"user","module":"answer"}),
            serde_json::json!({"scope":"user","module":"answer","installation_id":"a","project_id":"01D39ZY06FGSCTVN4T2V9PKHFZ"}),
            serde_json::json!({"scope":"user","module":"answer","installation_id":"a/escape"}),
            serde_json::json!({"scope":"USER","module":"memory","installation_id":"a"}),
            serde_json::json!({"scope":"hub","module":"memory"}),
            serde_json::json!({"scope":"user","module":"memory","installation_id":" a"}),
            serde_json::json!({"scope":"user","module":"memory","installation_id":"a/escape"}),
        ] {
            let MapOnly(v) = serde_json::from_value::<MapOnly<CredentialsRequest>>(data).unwrap();
            assert!(v.into_scope().is_err());
        }
    }
    #[test]
    fn global_hub_body_is_scope_data_without_owner_or_project() {
        let MapOnly(v) = serde_json::from_str::<MapOnly<CredentialsRequest>>(
            r#"{"scope":"hub","module":"hub"}"#,
        )
        .unwrap();
        let scope = v.into_scope().unwrap();
        assert_eq!(scope.project_id(), None);
        assert_eq!(scope.installation_id(), None);
        assert_eq!(scope.module(), Module::Hub);
        for field in ["project_id", "installation_id"] {
            let data = format!(r#"{{"scope":"hub","module":"hub","{field}":null}}"#);
            assert!(serde_json::from_str::<MapOnly<CredentialsRequest>>(&data).is_err());
            let data = format!(r#"{{"scope":"hub","module":"hub","{field}":"a"}}"#);
            let MapOnly(v) = serde_json::from_str::<MapOnly<CredentialsRequest>>(&data).unwrap();
            assert!(v.into_scope().is_err());
        }
    }
    #[test]
    fn issue_failures_are_unavailable() {
        for failure in [StorageIssueError::Forbidden, StorageIssueError::Deadline] {
            assert_eq!(
                issue_failure(failure).status(),
                StatusCode::SERVICE_UNAVAILABLE
            );
        }
        let response = issue_failure(StorageIssueError::Admission(Error::forbidden(
            "insufficient_scope",
            "",
        )))
        .into_response();
        assert_eq!(
            response.headers()[header::WWW_AUTHENTICATE],
            "Bearer error=\"insufficient_scope\""
        );
    }
}
