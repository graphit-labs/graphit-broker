//! Broker-wide instruction drafts and the authenticated sync projection.
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, FromRequest, Request, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
};
use broker_control::{
    Accept, AdminAccess, AdminCredential, AdminSession, Control, Error, ErrorKind, SystemAction,
    SystemPermission,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

const MAX_BYTES: usize = 512 * 1024;

/// A `{"error":{"code"}}` failure of these routes.
struct HttpFailure {
    status: StatusCode,
    code: &'static str,
}
impl HttpFailure {
    const fn new(status: StatusCode, code: &'static str) -> Self {
        Self { status, code }
    }
    const fn unauthenticated() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "unauthenticated")
    }
}
impl IntoResponse for HttpFailure {
    fn into_response(self) -> Response {
        let message = match self.status {
            StatusCode::UNAUTHORIZED => "authentication required",
            StatusCode::FORBIDDEN => "access denied",
            _ => "the instructions are unavailable",
        };
        let mut error = Error::new(ErrorKind::Invalid, self.code, message);
        error.status = Some(self.status);
        error.into_response()
    }
}
/// Generic authentication failures as these routes report them.
fn failed(error: Error) -> HttpFailure {
    match (error.kind, error.code) {
        (_, "deadline") => HttpFailure::new(StatusCode::GATEWAY_TIMEOUT, "deadline"),
        (ErrorKind::Unauthenticated, _) => HttpFailure::unauthenticated(),
        (_, "insufficient_scope") => HttpFailure::new(StatusCode::FORBIDDEN, "insufficient_scope"),
        (_, "forbidden") => HttpFailure::new(StatusCode::FORBIDDEN, "instructions_forbidden"),
        (_, "csrf_failed") => HttpFailure::new(StatusCode::FORBIDDEN, "csrf_failed"),
        _ => unavailable(),
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    revision: u64,
    templates: BTreeMap<String, Draft>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    markdown: String,
    enabled: bool,
}

fn valid_name(name: &str) -> bool {
    name.ends_with(".md")
        && !name.starts_with("defaults/")
        && !name.contains(['\\', ':'])
        && !name.chars().any(char::is_control)
        && name.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

fn validate(document: &Document) -> Result<(), HttpFailure> {
    let mut syntax = minijinja::Environment::new();
    for (name, draft) in &document.templates {
        if !valid_name(name) || draft.markdown.contains('\0') {
            return Err(HttpFailure::new(
                StatusCode::BAD_REQUEST,
                "invalid_instruction_template",
            ));
        }
        if draft.enabled && syntax.add_template(name, &draft.markdown).is_err() {
            return Err(HttpFailure::new(
                StatusCode::BAD_REQUEST,
                "invalid_instruction_syntax",
            ));
        }
    }
    Ok(())
}

fn deadline(timeout: std::time::Duration) -> Result<std::time::Instant, HttpFailure> {
    std::time::Instant::now()
        .checked_add(timeout)
        .ok_or_else(unavailable)
}
/// Writes a sibling temporary file, syncs it and renames it over `path`.
fn replace(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}
fn unavailable() -> HttpFailure {
    HttpFailure::new(StatusCode::SERVICE_UNAVAILABLE, "instructions_unavailable")
}

fn load(path: &Path) -> Result<Document, HttpFailure> {
    use std::io::Read;
    let document = match std::fs::File::open(path) {
        Ok(file) => {
            let mut bytes = Vec::new();
            file.take(MAX_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| unavailable())?;
            if bytes.len() > MAX_BYTES {
                return Err(unavailable());
            }
            serde_json::from_slice(&bytes).map_err(|_| unavailable())?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Document::default(),
        Err(_) => return Err(unavailable()),
    };
    validate(&document).map_err(|_| unavailable())?;
    Ok(document)
}

/// Writes the whole document atomically; the last write wins and bumps the revision.
fn save(path: &Path, mut next: Document) -> Result<Document, HttpFailure> {
    validate(&next)?;
    next.revision = load(path)?
        .revision
        .checked_add(1)
        .ok_or_else(unavailable)?;
    let bytes = serde_json::to_vec(&next).map_err(|_| unavailable())?;
    if bytes.len() > MAX_BYTES {
        return Err(HttpFailure::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "instruction_document_too_large",
        ));
    }
    replace(path, &bytes).map_err(|_| unavailable())?;
    Ok(next)
}

pub struct InstructionHttpConfig {
    pub file: PathBuf,
    pub timeout: Duration,
    /// Local opaque bearers for this audience may read the enabled templates.
    pub audience: String,
}
struct Shared {
    control: Arc<Control>,
    config: InstructionHttpConfig,
}

/// `/v1/agent-instructions` for clients; the admin read/write routes take admin cookies.
pub fn instruction_overrides_router(
    control: Arc<Control>,
    config: InstructionHttpConfig,
) -> Router {
    Router::new()
        .route("/v1/agent-instructions", get(sync))
        .route(
            "/admin/api/v1/agent-instructions",
            get(admin_read).put(admin_write),
        )
        .layer(DefaultBodyLimit::max(MAX_BYTES))
        .layer(crate::http::no_store_layer())
        .with_state(Arc::new(Shared { control, config }))
}

async fn read_document(state: &Shared, end: std::time::Instant) -> Result<Document, HttpFailure> {
    let file = state.config.file.clone();
    tokio::time::timeout_at(end.into(), tokio::task::spawn_blocking(move || load(&file)))
        .await
        .map_err(|_| HttpFailure::new(StatusCode::GATEWAY_TIMEOUT, "deadline"))?
        .map_err(|_| unavailable())?
}

async fn sync(
    State(state): State<Arc<Shared>>,
    headers: HeaderMap,
) -> Result<Response, HttpFailure> {
    let bearer = crate::http::optional_bearer(&headers)
        .ok()
        .flatten()
        .ok_or_else(HttpFailure::unauthenticated)?;
    let end = deadline(state.config.timeout)?;
    let accept = Accept {
        native: true,
        local: Some(state.config.audience.clone()),
        ..Accept::default()
    };
    crate::http::within(
        state.config.timeout,
        state.control.authenticate(bearer.token(), &accept),
    )
    .await
    .map_err(failed)?;
    let document = read_document(&state, end).await?;
    let templates = document
        .templates
        .into_iter()
        .filter_map(|(name, draft)| draft.enabled.then_some((name, draft.markdown)))
        .collect::<BTreeMap<_, _>>();
    Ok(Json(serde_json::json!({"version":1,"templates":templates})).into_response())
}

async fn admin_session(
    state: &Shared,
    headers: &HeaderMap,
    write: bool,
) -> Result<(AdminSession, std::time::Instant), HttpFailure> {
    let raw = crate::admin::cookie_credential(headers)
        .map_err(|_| HttpFailure::unauthenticated())?
        .ok_or_else(HttpFailure::unauthenticated)?;
    let end = deadline(state.config.timeout)?;
    let access = AdminAccess {
        cookies: true,
        ..AdminAccess::default()
    };
    let session = crate::http::within(
        state.config.timeout,
        state
            .control
            .admin_session(AdminCredential::Cookie(&raw), &access),
    )
    .await
    .map_err(failed)?;
    let admin = session.permissions.contains(&SystemPermission::All)
        || session.roles.iter().any(|role| role == "admin");
    let allowed = admin
        || (!write && session.allows(SystemPermission::Action(SystemAction::ConfigurationRead)));
    if !allowed {
        return Err(HttpFailure::new(
            StatusCode::FORBIDDEN,
            "instructions_forbidden",
        ));
    }
    if write {
        session
            .check_csrf(crate::admin::csrf_header(headers))
            .map_err(failed)?;
    }
    Ok((session, end))
}

async fn admin_read(
    State(state): State<Arc<Shared>>,
    headers: HeaderMap,
) -> Result<Json<Document>, HttpFailure> {
    let (_, end) = admin_session(&state, &headers, false).await?;
    Ok(Json(read_document(&state, end).await?))
}
async fn admin_write(
    State(state): State<Arc<Shared>>,
    mut request: Request,
) -> Result<Json<Document>, HttpFailure> {
    let (_, end) = admin_session(&state, request.headers(), true).await?;
    DefaultBodyLimit::max(MAX_BYTES).apply(&mut request);
    let Json(input) =
        tokio::time::timeout_at(end.into(), Json::<Document>::from_request(request, &state))
            .await
            .map_err(|_| HttpFailure::new(StatusCode::GATEWAY_TIMEOUT, "deadline"))?
            .map_err(|error| HttpFailure::new(error.status(), "invalid_instruction_document"))?;
    let file = state.config.file.clone();
    tokio::task::spawn_blocking(move || {
        if std::time::Instant::now() >= end {
            return Err(HttpFailure::new(StatusCode::GATEWAY_TIMEOUT, "deadline"));
        }
        save(&file, input).map(Json)
    })
    .await
    .map_err(|_| unavailable())?
}
