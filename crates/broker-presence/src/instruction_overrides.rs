//! Broker-wide instruction drafts and the authenticated sync projection.
use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    routing::get,
};
use broker_control::{
    Accept, AdminAccess, AdminCredential, AdminSession, Control, Error, SystemAction,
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

fn unavailable() -> Error {
    Error::unavailable(
        "instructions_unavailable",
        "the instructions are unavailable",
    )
}
fn forbidden() -> Error {
    Error::forbidden("instructions_forbidden", "access denied")
}

/// The stored drafts. Unknown members, such as the `revision` older Brokers wrote, are ignored.
#[derive(Default, Serialize, Deserialize)]
struct Document {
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

fn validate(document: &Document) -> Result<(), Error> {
    let mut syntax = minijinja::Environment::new();
    for (name, draft) in &document.templates {
        if !valid_name(name) || draft.markdown.contains('\0') {
            return Err(Error::invalid(
                "invalid_instruction_template",
                "invalid instruction template path",
            ));
        }
        if draft.enabled && syntax.add_template(name, &draft.markdown).is_err() {
            return Err(Error::invalid(
                "invalid_instruction_syntax",
                "invalid instruction template syntax",
            ));
        }
    }
    Ok(())
}

fn deadline(timeout: std::time::Duration) -> Result<std::time::Instant, Error> {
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
fn load(path: &Path) -> Result<Document, Error> {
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

/// Writes the whole document atomically; the last write wins.
fn save(path: &Path, next: Document) -> Result<Document, Error> {
    validate(&next)?;
    let bytes = serde_json::to_vec(&next).map_err(|_| unavailable())?;
    if bytes.len() > MAX_BYTES {
        return Err(Error::invalid(
            "instruction_document_too_large",
            "the instruction document is too large",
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

async fn read_document(state: &Shared, end: std::time::Instant) -> Result<Document, Error> {
    let file = state.config.file.clone();
    tokio::time::timeout_at(end.into(), tokio::task::spawn_blocking(move || load(&file)))
        .await
        .map_err(|_| Error::deadline())?
        .map_err(|_| unavailable())?
}

async fn sync(State(state): State<Arc<Shared>>, headers: HeaderMap) -> Result<Response, Error> {
    let bearer = crate::http::optional_bearer(&headers)
        .ok()
        .flatten()
        .ok_or_else(Error::unauthorized)?;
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
    .await?;
    let document = read_document(&state, end).await?;
    Ok(Json(sync_document(document)).into_response())
}

/// The sync projection: `{"templates":{name: markdown}}` for the enabled drafts.
fn sync_document(document: Document) -> serde_json::Value {
    let templates = document
        .templates
        .into_iter()
        .filter_map(|(name, draft)| draft.enabled.then_some((name, draft.markdown)))
        .collect::<BTreeMap<_, _>>();
    serde_json::json!({"templates":templates})
}

async fn admin_session(
    state: &Shared,
    headers: &HeaderMap,
    write: bool,
) -> Result<(AdminSession, std::time::Instant), Error> {
    let raw = crate::admin::cookie_credential(headers)?.ok_or_else(Error::unauthorized)?;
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
    .map_err(|error| match error.code {
        "forbidden" => forbidden(),
        _ => error,
    })?;
    let admin = session.permissions.contains(&SystemPermission::All)
        || session.roles.iter().any(|role| role == "admin");
    let allowed = admin
        || (!write && session.allows(SystemPermission::Action(SystemAction::ConfigurationRead)));
    if !allowed {
        return Err(forbidden());
    }
    if write {
        session.check_csrf(crate::admin::csrf_header(headers))?;
    }
    Ok((session, end))
}

async fn admin_read(
    State(state): State<Arc<Shared>>,
    headers: HeaderMap,
) -> Result<Json<Document>, Error> {
    let (_, end) = admin_session(&state, &headers, false).await?;
    Ok(Json(read_document(&state, end).await?))
}
async fn admin_write(
    State(state): State<Arc<Shared>>,
    request: Request,
) -> Result<Json<Document>, Error> {
    let (_, end) = admin_session(&state, request.headers(), true).await?;
    let input = tokio::time::timeout_at(end.into(), crate::http::json_body::<Document>(request))
        .await
        .map_err(|_| Error::deadline())??;
    let file = state.config.file.clone();
    tokio::task::spawn_blocking(move || {
        if std::time::Instant::now() >= end {
            return Err(Error::deadline());
        }
        save(&file, input).map(Json)
    })
    .await
    .map_err(|_| unavailable())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_returns_the_enabled_templates_and_old_files_still_load() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            file.path(),
            r#"{"revision":3,"templates":{"a.md":{"markdown":"A","enabled":true},"b.md":{"markdown":"B","enabled":false}}}"#,
        )
        .unwrap();
        let document = load(file.path()).unwrap();
        assert_eq!(
            serde_json::to_value(&document).unwrap(),
            serde_json::json!({"templates":{"a.md":{"markdown":"A","enabled":true},"b.md":{"markdown":"B","enabled":false}}})
        );
        assert_eq!(
            sync_document(document),
            serde_json::json!({"templates":{"a.md":"A"}})
        );
    }
}
