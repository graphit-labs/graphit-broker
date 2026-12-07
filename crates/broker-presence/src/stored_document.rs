//! Broker-wide JSON documents the console edits (agent instructions, required Hub
//! artifacts): one file each, replaced atomically, read and written with admin cookies, and
//! projected for any authenticated client.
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
use serde::{Serialize, de::DeserializeOwned};
use std::{
    marker::PhantomData,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

/// The largest stored document and request body.
pub(crate) const MAX_BYTES: usize = 512 * 1024;

/// One document kind: its error codes, validation and client projection.
pub(crate) trait StoredDocument:
    Default + Serialize + DeserializeOwned + Send + Sync + 'static
{
    /// Code and message when the file cannot be read or written.
    const UNAVAILABLE: (&'static str, &'static str);
    /// Code when the admin session may not read or write the document.
    const FORBIDDEN: &'static str;
    /// Code and message when the serialized document exceeds [`MAX_BYTES`].
    const TOO_LARGE: (&'static str, &'static str);
    /// Rejects a document the Broker must not store or serve, with a clear message.
    fn validate(&self) -> Result<(), Error>;
    /// What clients receive from the sync route.
    fn projection(self) -> serde_json::Value;
}

fn unavailable<D: StoredDocument>() -> Error {
    Error::unavailable(D::UNAVAILABLE.0, D::UNAVAILABLE.1)
}

/// Where a document lives and how its routes authenticate.
pub struct DocumentHttpConfig {
    pub file: PathBuf,
    pub timeout: Duration,
    /// Local opaque bearers for this audience may read the client projection.
    pub audience: String,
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

/// The stored document, or the default one when the file does not exist yet.
pub(crate) fn load<D: StoredDocument>(path: &Path) -> Result<D, Error> {
    use std::io::Read;
    let document = match std::fs::File::open(path) {
        Ok(file) => {
            let mut bytes = Vec::new();
            file.take(MAX_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
                .map_err(|_| unavailable::<D>())?;
            if bytes.len() > MAX_BYTES {
                return Err(unavailable::<D>());
            }
            serde_json::from_slice(&bytes).map_err(|_| unavailable::<D>())?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => D::default(),
        Err(_) => return Err(unavailable::<D>()),
    };
    D::validate(&document).map_err(|_| unavailable::<D>())?;
    Ok(document)
}

/// Writes the whole document atomically; the last write wins.
pub(crate) fn save<D: StoredDocument>(path: &Path, next: D) -> Result<D, Error> {
    next.validate()?;
    let bytes = serde_json::to_vec(&next).map_err(|_| unavailable::<D>())?;
    if bytes.len() > MAX_BYTES {
        return Err(Error::invalid(D::TOO_LARGE.0, D::TOO_LARGE.1));
    }
    replace(path, &bytes).map_err(|_| unavailable::<D>())?;
    Ok(next)
}

struct Shared<D> {
    control: Arc<Control>,
    config: DocumentHttpConfig,
    kind: PhantomData<fn() -> D>,
}

/// `client` serves the projection to any authenticated bearer; `admin` reads with
/// `configuration.read` and replaces the document with the `admin` role and CSRF.
pub(crate) fn router<D: StoredDocument>(
    control: Arc<Control>,
    config: DocumentHttpConfig,
    client: &str,
    admin: &str,
) -> Router {
    Router::new()
        .route(client, get(sync::<D>))
        .route(admin, get(admin_read::<D>).put(admin_write::<D>))
        .layer(DefaultBodyLimit::max(MAX_BYTES))
        .layer(crate::http::no_store_layer())
        .with_state(Arc::new(Shared {
            control,
            config,
            kind: PhantomData::<fn() -> D>,
        }))
}

fn deadline<D: StoredDocument>(timeout: Duration) -> Result<Instant, Error> {
    Instant::now()
        .checked_add(timeout)
        .ok_or_else(unavailable::<D>)
}

async fn read_document<D: StoredDocument>(state: &Shared<D>, end: Instant) -> Result<D, Error> {
    let file = state.config.file.clone();
    tokio::time::timeout_at(
        end.into(),
        tokio::task::spawn_blocking(move || load::<D>(&file)),
    )
    .await
    .map_err(|_| Error::deadline())?
    .map_err(|_| unavailable::<D>())?
}

async fn sync<D: StoredDocument>(
    State(state): State<Arc<Shared<D>>>,
    headers: HeaderMap,
) -> Result<Response, Error> {
    let bearer = crate::http::optional_bearer(&headers)
        .ok()
        .flatten()
        .ok_or_else(Error::unauthorized)?;
    let end = deadline::<D>(state.config.timeout)?;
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
    Ok(Json(document.projection()).into_response())
}

async fn admin_session<D: StoredDocument>(
    state: &Shared<D>,
    headers: &HeaderMap,
    write: bool,
) -> Result<(AdminSession, Instant), Error> {
    let forbidden = || Error::forbidden(D::FORBIDDEN, "access denied");
    let raw = crate::admin::cookie_credential(headers)?.ok_or_else(Error::unauthorized)?;
    let end = deadline::<D>(state.config.timeout)?;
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

async fn admin_read<D: StoredDocument>(
    State(state): State<Arc<Shared<D>>>,
    headers: HeaderMap,
) -> Result<Json<D>, Error> {
    let (_, end) = admin_session(&state, &headers, false).await?;
    Ok(Json(read_document(&state, end).await?))
}

async fn admin_write<D: StoredDocument>(
    State(state): State<Arc<Shared<D>>>,
    request: Request,
) -> Result<Json<D>, Error> {
    let (_, end) = admin_session(&state, request.headers(), true).await?;
    let input = tokio::time::timeout_at(end.into(), crate::http::json_body::<D>(request))
        .await
        .map_err(|_| Error::deadline())??;
    let file = state.config.file.clone();
    tokio::task::spawn_blocking(move || {
        if Instant::now() >= end {
            return Err(Error::deadline());
        }
        save(&file, input).map(Json)
    })
    .await
    .map_err(|_| unavailable::<D>())?
}
