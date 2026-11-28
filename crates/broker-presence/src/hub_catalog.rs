//! `GET /v1/hub/catalog/projects`: the Hub projects a caller may discover.
use crate::http::{Authenticated, Ingress, finish, within};
use axum::{
    Json, Router,
    extract::{Request, State},
    response::{IntoResponse, Response},
    routing::get,
};
use broker_control::{Accept, Control, Error};
use broker_storage::{HubCatalogError, HubCatalogQuery, HubCatalogReader};
use std::{fmt, num::NonZeroUsize, sync::Arc, time::Duration};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HubAccessHttpConfigurationError;
impl fmt::Display for HubAccessHttpConfigurationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid Hub access HTTP configuration")
    }
}
impl std::error::Error for HubAccessHttpConfigurationError {}

/// Anonymous callers, Broker JWTs and local bearers of `audience` are accepted.
pub struct HubCatalogHttpConfig {
    pub audience: String,
    pub default_route: String,
    pub query_bytes: NonZeroUsize,
    pub request_timeout: Duration,
}
struct CatalogState {
    control: Arc<Control>,
    accept: Accept,
    reader: Arc<HubCatalogReader>,
    config: HubCatalogHttpConfig,
}
impl Ingress for CatalogState {
    fn control(&self) -> &Control {
        &self.control
    }
    fn accept(&self) -> &Accept {
        &self.accept
    }
}
pub fn hub_catalog_router(
    control: Arc<Control>,
    reader: Arc<HubCatalogReader>,
    config: HubCatalogHttpConfig,
) -> Result<Router, HubAccessHttpConfigurationError> {
    if config.default_route.is_empty()
        || config.audience.trim().is_empty()
        || !crate::http::valid_timeout(config.request_timeout)
    {
        return Err(HubAccessHttpConfigurationError);
    }
    let state = CatalogState {
        control,
        accept: Accept {
            native: true,
            local: Some(config.audience.clone()),
            upstream: false,
            scopes: Vec::new(),
        },
        reader,
        config,
    };
    Ok(finish(Router::new().route(
        "/v1/hub/catalog/projects",
        get(projects).with_state(Arc::new(state)),
    )))
}
fn failure(error: HubCatalogError) -> Error {
    match error {
        HubCatalogError::InvalidQuery => Error::invalid("invalid_query", "invalid catalog query"),
        HubCatalogError::InvalidCursor => {
            Error::invalid("invalid_cursor", "invalid catalog cursor")
        }
        HubCatalogError::RestartRequired => Error::conflict(
            "catalog_restart_required",
            "the catalog changed; restart without a cursor",
        ),
        HubCatalogError::ConflictingRoutes => Error::forbidden(
            "conflicting_routes",
            "grants select more than one storage route",
        ),
        HubCatalogError::Authorization => Error::unauthorized(),
        HubCatalogError::Access(error) => error,
        HubCatalogError::Deadline => Error::deadline(),
        HubCatalogError::InvalidMetadata => Error::unavailable(
            "invalid_project_metadata",
            "stored project metadata is invalid",
        )
        .with_status(axum::http::StatusCode::BAD_GATEWAY),
        HubCatalogError::Storage => {
            Error::unavailable("catalog_unavailable", "the catalog is unavailable")
        }
    }
}
async fn projects(
    State(state): State<Arc<CatalogState>>,
    caller: Option<Authenticated>,
    request: Request,
) -> Result<Response, Error> {
    let query = request.uri().query().unwrap_or("");
    if query.len() > state.config.query_bytes.get() {
        return Err(failure(HubCatalogError::InvalidQuery));
    }
    let mut id = None;
    let mut name_prefix = None;
    let mut limit = None;
    let mut cursor = None;
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        let slot = match key.as_ref() {
            "id" => &mut id,
            "name_prefix" => &mut name_prefix,
            "limit" => &mut limit,
            "cursor" => &mut cursor,
            _ => return Err(failure(HubCatalogError::InvalidQuery)),
        };
        if slot.replace(value.into_owned()).is_some() {
            return Err(failure(HubCatalogError::InvalidQuery));
        }
    }
    let query = HubCatalogQuery {
        id,
        name_prefix,
        limit: match limit {
            Some(l) => l
                .parse()
                .map_err(|_| failure(HubCatalogError::InvalidQuery))?,
            None => 100,
        },
        cursor,
    };
    within(state.config.request_timeout, async {
        let principal = caller.map(|Authenticated(p)| p);
        let access = state.control.hub_access(principal.as_ref()).await?;
        let page = state
            .reader
            .page(&access, &state.config.default_route, query)
            .await
            .map_err(failure)?;
        access.check()?;
        Ok(crate::http::no_store(Json(page).into_response()))
    })
    .await
}
