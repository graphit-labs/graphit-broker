//! The administrative API: session, reads, roles, grants, local users and logout.
//!
//! Every request resolves its admin cookie or bearer to the caller's current roles, checks
//! one permission, and (for cookie writes) the CSRF token. Responses are JSON with
//! `Cache-Control: no-store` and the request's `X-Request-Id`; errors are
//! `{"error":{"code","message"}}`.
use crate::http::within;
use axum::{
    Json, Router,
    body::Body,
    extract::{FromRequest, Path, Request, State, rejection::PathRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
    routing::{delete, get, post, put},
};
use broker_control::{
    AdminAccess, AdminCookie, AdminCredential, AdminGrantInput, AdminGrantRequest,
    AdminGrantRoutes, AdminReadKind, AdminReadRequest, AdminServiceCredentialInput, AdminSession,
    AdminUserInput, Control, Error, ErrorKind, LocalPasswordEngine, SystemAction, SystemPermission,
    admin_errors as users, grants_document, new_admin_request_id,
};
use headers::{Cookie, Header};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    num::NonZeroUsize,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

mod indexing;
mod mesh;
pub use mesh::AdminMesh;
mod platform;
mod usage;
pub use platform::{AdminCatalog, AdminPlatform};

/// Admin cookie sessions: how long a session lasts and whether the cookie is `Secure`.
#[derive(Clone, Copy, Debug)]
pub struct AdminCookieHttpConfig {
    pub ttl: Duration,
    pub secure: bool,
}
pub struct AdminHttpConfig {
    pub request_timeout: Duration,
    pub body_bytes: NonZeroUsize,
    pub response_json_bytes: NonZeroUsize,
    /// Local opaque bearers for this audience, with these scopes, may administer.
    pub local_audience: Option<String>,
    pub local_scopes: Vec<String>,
    pub cookie: Option<AdminCookieHttpConfig>,
    pub provider_command: String,
    pub configuration_yaml: String,
    pub routes: Arc<AdminGrantRoutes>,
    pub service_credential_audience: String,
    pub service_credential_max_ttl: Duration,
    /// What the platform status page reports and where project names come from.
    pub platform: AdminPlatform,
    /// Repository indexing; without it the repository routes are not served.
    pub indexing: Option<Arc<broker_control::Indexing>>,
    /// The service mesh; without it the mesh routes answer `capability_disabled`.
    pub mesh: Option<AdminMesh>,
}
broker_security::redacted!(AdminHttpConfig);
impl AdminHttpConfig {
    pub(crate) fn access(&self) -> AdminAccess {
        AdminAccess {
            cookies: self.cookie.is_some(),
            local_audience: self.local_audience.clone(),
            local_scopes: self.local_scopes.clone(),
        }
    }
}

struct AdminState {
    control: Arc<Control>,
    engine: Arc<LocalPasswordEngine>,
    access: AdminAccess,
    config: AdminHttpConfig,
    caches: platform::Caches,
}

pub fn admin_router(
    control: Arc<Control>,
    engine: Arc<LocalPasswordEngine>,
    config: AdminHttpConfig,
) -> Result<Router, Error> {
    let audience = &config.service_credential_audience;
    let valid = crate::http::valid_timeout(config.request_timeout)
        && !audience.is_empty()
        && audience.trim() == audience
        && audience.len() <= 128
        && (Duration::from_secs(3600)..=Duration::from_secs(5 * 365 * 86400))
            .contains(&config.service_credential_max_ttl)
        && config
            .local_audience
            .as_deref()
            .is_none_or(|audience| !audience.trim().is_empty())
        && config
            .cookie
            .is_none_or(|cookie| valid_cookie_ttl(cookie.ttl));
    if !valid {
        return Err(Error::invalid(
            "configuration",
            "invalid administration settings",
        ));
    }
    let mut router = Router::new()
        .route("/admin/api/v1/session", get(session))
        .route("/admin/api/v1/projects", get(read_projects))
        .route("/admin/api/v1/roles", get(read_roles))
        .route(
            "/admin/api/v1/roles/{name}",
            put(set_role).delete(delete_role),
        )
        .route(
            "/admin/api/v1/role-assignments",
            get(read_assignments).post(assign).delete(unassign),
        )
        .route("/admin/api/v1/config", get(read_configuration))
        .route("/admin/api/v1/grants", get(read_grants).post(create_grant))
        .route(
            "/admin/api/v1/grants/{id}",
            put(update_grant).delete(delete_grant),
        )
        .route("/admin/api/v1/grants/{id}/impact", get(platform::impact))
        .route("/admin/api/v1/access", get(platform::access))
        .route("/admin/api/v1/status", get(platform::status))
        .route(
            "/admin/api/v1/local-users",
            get(read_users).post(create_user),
        )
        .route(
            "/admin/api/v1/local-users/{username}",
            put(update_user).delete(delete_user),
        )
        .route(
            "/admin/api/v1/local-users/{username}/mfa/reset",
            post(reset_mfa),
        )
        .route(
            "/admin/api/v1/local-users/{username}/credentials",
            get(credentials).post(issue_credential),
        )
        .route(
            "/admin/api/v1/local-users/{username}/credentials/{id}",
            delete(revoke_credential),
        );
    if config.cookie.is_some() {
        router = router.route("/admin/auth/logout", post(logout));
    }
    if config.indexing.is_some() {
        router = indexing::routes(router);
    }
    router = mesh::routes(router);
    router = usage::routes(router);
    let limit = axum::extract::DefaultBodyLimit::max(config.body_bytes.get());
    Ok(router.layer(limit).with_state(Arc::new(AdminState {
        control: Arc::new(control.with_timeout(config.request_timeout)),
        engine,
        access: config.access(),
        config,
        caches: platform::Caches::default(),
    })))
}
pub(crate) fn valid_cookie_ttl(ttl: Duration) -> bool {
    (Duration::from_secs(300)..=broker_control::ADMIN_COOKIE_MAX_LIFETIME).contains(&ttl)
}

/// The caller's correlation ID when it is short and printable, else a fresh one.
pub(crate) fn request_id(headers: &HeaderMap) -> Result<String, Error> {
    match headers
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.len() <= 128)
    {
        Some(value) => Ok(value.to_owned()),
        None => new_admin_request_id(),
    }
}
/// A JSON administrative response that is never cached.
pub(crate) fn response(status: StatusCode, bytes: Vec<u8>, id: &str) -> Response {
    let mut response = Response::new(Body::from(bytes));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    if let Ok(value) = HeaderValue::from_str(id) {
        headers.insert("x-request-id", value);
    }
    response
}
pub(crate) fn error_body(status: StatusCode, code: &str, message: &str, id: &str) -> Response {
    let value = serde_json::json!({"error":{"code":code,"message":message}});
    let response = response(status, value.to_string().into_bytes(), id);
    if status == StatusCode::UNAUTHORIZED {
        return crate::http::challenge(response, "Bearer");
    }
    response
}
/// Generic failures keep the administrative codes; feature errors keep their own.
pub(crate) fn failure(error: &Error, id: &str) -> Response {
    let (status, code, message) = match (error.kind, error.code) {
        (_, "deadline") => (
            StatusCode::SERVICE_UNAVAILABLE,
            "administration_unavailable",
            "Administrative request deadline exceeded",
        ),
        (ErrorKind::Unauthenticated, _) => (
            StatusCode::UNAUTHORIZED,
            "admin_unauthorized",
            "Administrative authentication required",
        ),
        (_, "forbidden" | "insufficient_scope") => (
            StatusCode::FORBIDDEN,
            "admin_forbidden",
            "Administrative access denied",
        ),
        (
            _,
            "closed"
            | "outcome_uncertain"
            | "entropy"
            | "authentication_unavailable"
            | "authorization_unavailable",
        ) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "administration_unavailable",
            "Administration unavailable",
        ),
        (
            _,
            "storage" | "corrupt_row" | "clock" | "connection" | "configuration" | "mfa"
            | "password_hashing" | "duplicate",
        ) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "authorization_failed",
            "Administrative authorization failed",
        ),
        _ => {
            let value = serde_json::json!({ "error": error.detail() });
            return response(error.status(), value.to_string().into_bytes(), id);
        }
    };
    error_body(status, code, message, id)
}
/// Runs `work` within the request timeout and renders its result or failure.
async fn respond(
    state: &AdminState,
    headers: &HeaderMap,
    work: impl Future<Output = Result<Response, Error>>,
) -> Response {
    let id = match request_id(headers) {
        Ok(id) => id,
        Err(error) => return failure(&error, ""),
    };
    let limit = state.config.request_timeout + crate::http::COMMIT_GRACE;
    // Boxed so large handler futures (storage reads) live on the heap, not the worker stack.
    let mut response = match within(limit, Box::pin(work)).await {
        Ok(response) => response,
        Err(error) => return failure(&error, &id),
    };
    if let Ok(value) = HeaderValue::from_str(&id) {
        response.headers_mut().insert("x-request-id", value);
    }
    response
}
fn ok(status: StatusCode, bytes: Vec<u8>) -> Response {
    response(status, bytes, "")
}

/// The single `graphit_admin_session` cookie, if any; ambiguous cookies are refused.
pub(crate) fn cookie_credential(headers: &HeaderMap) -> Result<Option<Zeroizing<String>>, Error> {
    let values = headers.get_all(header::COOKIE);
    match values.iter().count() {
        0 => return Ok(None),
        1 => {}
        _ => return Err(Error::unauthorized()),
    }
    let cookies = Cookie::decode(&mut values.iter()).map_err(|_| Error::unauthorized())?;
    let mut known = cookies
        .iter()
        .filter(|(name, _)| *name == "graphit_admin_session");
    match (known.next(), known.next()) {
        (None, _) => Ok(None),
        (Some(_), Some(_)) => Err(Error::unauthorized()),
        (Some((_, raw)), None) if raw.is_empty() || raw == "\"\"" => Ok(None),
        (Some((_, raw)), None) => Ok(Some(Zeroizing::new(raw.to_owned()))),
    }
}
/// The single `X-CSRF-Token` value, if exactly one was sent.
pub(crate) fn csrf_header(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all("x-csrf-token").iter();
    let value = values.next().and_then(|v| v.to_str().ok());
    if values.next().is_none() { value } else { None }
}
/// The caller of an administrative request, from its cookie or else its bearer.
pub(crate) async fn caller(
    control: &Control,
    access: &AdminAccess,
    headers: &HeaderMap,
) -> Result<AdminSession, Error> {
    if let Some(raw) = cookie_credential(headers)? {
        return control
            .admin_session(AdminCredential::Cookie(&raw), access)
            .await;
    }
    let bearer = crate::http::optional_bearer(headers)
        .ok()
        .flatten()
        .ok_or_else(Error::unauthorized)?;
    control
        .admin_session(AdminCredential::Bearer(bearer.token()), access)
        .await
}
impl AdminState {
    /// The caller, holding `action`.
    async fn allowed(
        &self,
        headers: &HeaderMap,
        action: SystemAction,
    ) -> Result<AdminSession, Error> {
        let session = caller(&self.control, &self.access, headers).await?;
        self.control
            .authorize_admin(&session, SystemPermission::Action(action))?;
        Ok(session)
    }
    /// The caller, holding `action`, with a matching CSRF token for cookie sessions.
    async fn writer(
        &self,
        headers: &HeaderMap,
        action: SystemAction,
    ) -> Result<AdminSession, Error> {
        let session = self.allowed(headers, action).await?;
        session.check_csrf(csrf_header(headers))?;
        Ok(session)
    }
    fn encode(&self, value: &impl Serialize, error: fn() -> Error) -> Result<Vec<u8>, Error> {
        let bytes = serde_json::to_vec(value).map_err(|_| error())?;
        if bytes.len() > self.config.response_json_bytes.get() {
            return Err(error());
        }
        Ok(bytes)
    }
}
/// A JSON body within the router's body limit; anything else is `invalid`.
async fn body<T: DeserializeOwned>(request: Request, invalid: fn() -> Error) -> Result<T, Error> {
    Json::<T>::from_request(request, &())
        .await
        .map(|Json(value)| value)
        .map_err(|_| invalid())
}
fn path<T>(path: Result<Path<T>, PathRejection>, invalid: fn() -> Error) -> Result<T, Error> {
    path.map(|Path(value)| value).map_err(|_| invalid())
}

#[derive(Serialize)]
struct SessionWire<'a> {
    subject: &'a str,
    name: &'a str,
    email: &'a str,
    username: &'a str,
    organization: &'a str,
    teams: &'a [String],
    roles: &'a [String],
    role_source: &'static str,
    permissions: Vec<&'static str>,
    csrf_token: &'a str,
}
async fn session(State(state): State<Arc<AdminState>>, headers: HeaderMap) -> Response {
    respond(&state, &headers, async {
        let s = state.allowed(&headers, SystemAction::SessionRead).await?;
        let bytes = serde_json::to_vec(&SessionWire {
            subject: &s.subject,
            name: &s.name,
            email: &s.email,
            username: &s.username,
            organization: &s.organization,
            teams: &s.teams,
            roles: &s.roles,
            role_source: s.role_source,
            permissions: s.permissions.iter().map(|p| p.as_str()).collect(),
            csrf_token: s.csrf.as_deref().map_or("", String::as_str),
        })
        .map_err(|_| Error::internal("corrupt_row", "session unavailable"))?;
        Ok(ok(StatusCode::OK, bytes))
    })
    .await
}

async fn read(state: &AdminState, headers: &HeaderMap, kind: AdminReadKind) -> Response {
    let request = match kind {
        AdminReadKind::Projects => AdminReadRequest::Projects {
            provider_command: &state.config.provider_command,
        },
        AdminReadKind::Roles => AdminReadRequest::Roles,
        AdminReadKind::Assignments => AdminReadRequest::Assignments,
        AdminReadKind::Users => AdminReadRequest::Users,
        AdminReadKind::Grants => AdminReadRequest::Grants,
        AdminReadKind::Configuration => AdminReadRequest::Configuration {
            yaml: &state.config.configuration_yaml,
        },
    };
    respond(state, headers, async {
        let session = caller(&state.control, &state.access, headers).await?;
        state.control.authorize_admin(&session, kind.permission())?;
        let document = state
            .control
            .admin_read(request, &session, state.config.response_json_bytes.get())
            .await?;
        let body = match kind {
            AdminReadKind::Projects => {
                platform::name_projects(state, &session, document.body).await?
            }
            AdminReadKind::Grants => {
                platform::grants_directory(document.body, &state.names().await)
            }
            _ => Some(document.body),
        };
        let body = body
            .filter(|b| b.len() <= state.config.response_json_bytes.get())
            .ok_or_else(|| kind.failed())?;
        Ok(ok(StatusCode::OK, body))
    })
    .await
}
macro_rules! reads {
    ($($name:ident => $kind:ident),+ $(,)?) => {$(
        async fn $name(State(state): State<Arc<AdminState>>, headers: HeaderMap) -> Response {
            read(&state, &headers, AdminReadKind::$kind).await
        }
    )+};
}
reads! {
    read_projects => Projects,
    read_roles => Roles,
    read_assignments => Assignments,
    read_users => Users,
    read_grants => Grants,
    read_configuration => Configuration,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleInput {
    #[serde(default)]
    permissions: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssignmentInput {
    subject: String,
    role: String,
}
fn invalid_role() -> Error {
    Error::invalid("invalid_role", "Invalid system role definition")
}
fn role_delete_failed() -> Error {
    Error::invalid("role_delete_failed", "Could not delete system role")
}
fn assignment_failed() -> Error {
    Error::invalid("assignment_failed", "System role assignment failed")
}
fn no_content() -> Response {
    ok(StatusCode::NO_CONTENT, Vec::new())
}
async fn set_role(
    State(state): State<Arc<AdminState>>,
    name: Result<Path<String>, PathRejection>,
    request: Request,
) -> Response {
    let headers = request.headers().clone();
    respond(&state, &headers, async {
        let name = path(name, invalid_role)?;
        state.writer(&headers, SystemAction::RolesWrite).await?;
        let input: RoleInput = body(request, invalid_role).await?;
        state.control.set_role(&name, &input.permissions).await?;
        Ok(no_content())
    })
    .await
}
async fn delete_role(
    State(state): State<Arc<AdminState>>,
    name: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    respond(&state, &headers, async {
        let name = path(name, role_delete_failed)?;
        state.writer(&headers, SystemAction::RolesWrite).await?;
        state.control.delete_role(&name).await?;
        Ok(no_content())
    })
    .await
}
async fn assign(State(state): State<Arc<AdminState>>, request: Request) -> Response {
    let headers = request.headers().clone();
    respond(&state, &headers, async {
        state.writer(&headers, SystemAction::RolesWrite).await?;
        let input: AssignmentInput = body(request, assignment_failed).await?;
        state
            .control
            .assign_role(&input.subject, &input.role)
            .await?;
        Ok(no_content())
    })
    .await
}
async fn unassign(State(state): State<Arc<AdminState>>, request: Request) -> Response {
    let headers = request.headers().clone();
    respond(&state, &headers, async {
        state.writer(&headers, SystemAction::RolesWrite).await?;
        let input: AssignmentInput = body(request, assignment_failed).await?;
        state
            .control
            .revoke_role(&input.subject, &input.role)
            .await?;
        Ok(no_content())
    })
    .await
}

fn invalid_grant() -> Error {
    Error::invalid("invalid_grant", "Invalid resource grant")
}
/// One grant write, last write wins; the response is the resulting grants document.
async fn grant_write(
    state: &AdminState,
    headers: &HeaderMap,
    status: StatusCode,
    write: impl Future<Output = Result<AdminGrantRequestOwned, Error>>,
) -> Response {
    respond(state, headers, async {
        state.writer(headers, SystemAction::GrantsWrite).await?;
        let owned = write.await?;
        let request = match &owned {
            AdminGrantRequestOwned::Create(grant) => AdminGrantRequest::Create(grant),
            AdminGrantRequestOwned::Update(id, grant) => AdminGrantRequest::Update { id, grant },
            AdminGrantRequestOwned::Delete(id) => AdminGrantRequest::Delete { id },
        };
        let snapshot = state
            .control
            .write_grant(request, &state.config.routes)
            .await?;
        let document = grants_document(&snapshot, state.config.response_json_bytes.get())?;
        let body = platform::grants_directory(document.body, &state.names().await)
            .filter(|b| b.len() <= state.config.response_json_bytes.get())
            .ok_or_else(|| AdminReadKind::Grants.failed())?;
        Ok(ok(status, body))
    })
    .await
}
enum AdminGrantRequestOwned {
    Create(AdminGrantInput),
    Update(String, AdminGrantInput),
    Delete(String),
}
async fn create_grant(State(state): State<Arc<AdminState>>, request: Request) -> Response {
    let headers = request.headers().clone();
    let write = async {
        Ok(AdminGrantRequestOwned::Create(
            body(request, invalid_grant).await?,
        ))
    };
    grant_write(&state, &headers, StatusCode::CREATED, write).await
}
async fn update_grant(
    State(state): State<Arc<AdminState>>,
    id: Result<Path<String>, PathRejection>,
    request: Request,
) -> Response {
    let headers = request.headers().clone();
    let write = async {
        let id = path(id, invalid_grant)?;
        Ok(AdminGrantRequestOwned::Update(
            id,
            body(request, invalid_grant).await?,
        ))
    };
    grant_write(&state, &headers, StatusCode::OK, write).await
}
async fn delete_grant(
    State(state): State<Arc<AdminState>>,
    id: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    let write = async { Ok(AdminGrantRequestOwned::Delete(path(id, invalid_grant)?)) };
    grant_write(&state, &headers, StatusCode::OK, write).await
}

impl AdminState {
    /// The hash of a new password, if the input sets one.
    async fn password_hash(
        &self,
        input: &AdminUserInput,
        error: fn() -> Error,
    ) -> Result<Option<Zeroizing<String>>, Error> {
        if input.password.is_empty() {
            return Ok(None);
        }
        let deadline = std::time::Instant::now() + self.config.request_timeout;
        match self.engine.hash(&input.password, deadline).await {
            Ok(hash) => Ok(Some(hash)),
            Err(e) if e.code == "invalid_password" => Err(error()),
            Err(e) => Err(e),
        }
    }
}
async fn create_user(State(state): State<Arc<AdminState>>, request: Request) -> Response {
    let headers = request.headers().clone();
    respond(&state, &headers, async {
        state.writer(&headers, SystemAction::UsersWrite).await?;
        let input: AdminUserInput = body(request, users::user_create_failed).await?;
        state.control.check_local_user_write(None, &input).await?;
        let hash = state
            .password_hash(&input, users::user_create_failed)
            .await?;
        state
            .control
            .create_local_user(&input, hash.as_deref().map(String::as_str))
            .await?;
        Ok(ok(StatusCode::CREATED, Vec::new()))
    })
    .await
}
async fn update_user(
    State(state): State<Arc<AdminState>>,
    username: Result<Path<String>, PathRejection>,
    request: Request,
) -> Response {
    let headers = request.headers().clone();
    respond(&state, &headers, async {
        let username = path(username, users::user_update_failed)?;
        state.writer(&headers, SystemAction::UsersWrite).await?;
        let input: AdminUserInput = body(request, users::user_update_failed).await?;
        state
            .control
            .check_local_user_write(Some(&username), &input)
            .await?;
        let hash = state
            .password_hash(&input, users::user_update_failed)
            .await?;
        state
            .control
            .update_local_user(&username, &input, hash.as_deref().map(String::as_str))
            .await?;
        Ok(no_content())
    })
    .await
}
async fn delete_user(
    State(state): State<Arc<AdminState>>,
    username: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    respond(&state, &headers, async {
        let username = path(username, users::user_delete_failed)?;
        state.writer(&headers, SystemAction::UsersWrite).await?;
        state.control.delete_local_user(&username).await?;
        Ok(no_content())
    })
    .await
}
async fn reset_mfa(
    State(state): State<Arc<AdminState>>,
    username: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    respond(&state, &headers, async {
        let username = path(username, users::mfa_reset_failed)?;
        state.writer(&headers, SystemAction::UsersWrite).await?;
        state.control.reset_local_mfa(&username).await?;
        Ok(no_content())
    })
    .await
}
async fn credentials(
    State(state): State<Arc<AdminState>>,
    username: Result<Path<String>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    respond(&state, &headers, async {
        let username = path(username, users::credentials_read_failed)?;
        state.allowed(&headers, SystemAction::UsersRead).await?;
        let credentials = state.control.service_credentials(&username).await?;
        let bytes = state.encode(
            &serde_json::json!({ "credentials": credentials }),
            users::credentials_read_failed,
        )?;
        Ok(ok(StatusCode::OK, bytes))
    })
    .await
}
async fn issue_credential(
    State(state): State<Arc<AdminState>>,
    username: Result<Path<String>, PathRejection>,
    request: Request,
) -> Response {
    let headers = request.headers().clone();
    respond(&state, &headers, async {
        let username = path(username, users::invalid_credential)?;
        state.writer(&headers, SystemAction::UsersWrite).await?;
        let input: AdminServiceCredentialInput = body(request, users::invalid_credential).await?;
        let issued = state
            .control
            .issue_service_credential(
                &username,
                &input,
                &state.config.service_credential_audience,
                state.config.service_credential_max_ttl,
            )
            .await?;
        let bytes = Zeroizing::new(state.encode(&issued, users::credential_create_failed)?);
        Ok(ok(StatusCode::CREATED, bytes.to_vec()))
    })
    .await
}
async fn revoke_credential(
    State(state): State<Arc<AdminState>>,
    ids: Result<Path<(String, String)>, PathRejection>,
    headers: HeaderMap,
) -> Response {
    respond(&state, &headers, async {
        let (username, id) = path(ids, users::credential_revoke_failed)?;
        state.writer(&headers, SystemAction::UsersWrite).await?;
        state
            .control
            .revoke_service_credential(&username, &id)
            .await?;
        Ok(no_content())
    })
    .await
}

/// HTTP dates end before the year 10000.
pub fn admin_cookie_header(cookie: &AdminCookie, secure: bool) -> Result<HeaderValue, Error> {
    let remaining = cookie
        .expires_at
        .duration_since(SystemTime::now())
        .map_err(|_| Error::unauthorized())?
        .as_secs();
    crate::http::private_cookie(
        "graphit_admin_session",
        &cookie.secret,
        cookie.expires_at,
        remaining,
        secure,
    )
    .ok_or_else(|| Error::internal("clock", "invalid system clock"))
}
fn clear_cookie_header(secure: bool) -> Result<HeaderValue, Error> {
    crate::http::private_cookie(
        "graphit_admin_session",
        "",
        UNIX_EPOCH + Duration::from_secs(1),
        0,
        secure,
    )
    .ok_or_else(|| Error::internal("clock", "invalid system clock"))
}
async fn logout(State(state): State<Arc<AdminState>>, headers: HeaderMap) -> Response {
    respond(&state, &headers, async {
        let secure = state.config.cookie.is_some_and(|cookie| cookie.secure);
        // A malformed or ambiguous cookie only needs clearing.
        if let Ok(Some(raw)) = cookie_credential(&headers) {
            state
                .control
                .admin_logout(&raw, csrf_header(&headers))
                .await?;
        }
        let mut response = no_content();
        response
            .headers_mut()
            .insert(header::SET_COOKIE, clear_cookie_header(secure)?);
        Ok(response)
    })
    .await
}
