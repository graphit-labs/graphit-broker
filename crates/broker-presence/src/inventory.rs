//! Installation inventories: `PUT`/`GET /v1/instances/{id}/inventory` and `GET /v1/instances`.
use crate::http::{Authenticated, Ingress, finish, json_body, within};
use axum::{
    Json, Router,
    extract::{Path, Request, State, rejection::PathRejection},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use broker_control::{
    Accept, Control, Error, InstanceInventory, InstanceList, InstanceListQuery,
    InstanceProjectVersions, RegistrationChange,
};
use broker_now_wire::MapOnly;
use serde::{Deserialize, Serialize};
use std::{fmt, num::NonZeroUsize, sync::Arc, time::Duration};

pub struct InventoryPublishConfig {
    pub required_scopes: Vec<String>,
    pub body_bytes: NonZeroUsize,
    pub request_timeout: Duration,
}
pub struct InventoryReadConfig {
    pub required_scopes: Vec<String>,
    pub request_timeout: Duration,
}
pub struct InventoryListConfig {
    pub required_scopes: Vec<String>,
    pub query_bytes: NonZeroUsize,
    pub request_timeout: Duration,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InventoryHttpConfigurationError;
impl fmt::Display for InventoryHttpConfigurationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid instance inventory HTTP configuration")
    }
}
impl std::error::Error for InventoryHttpConfigurationError {}

struct Route<C> {
    control: Arc<Control>,
    accept: Accept,
    config: C,
}
impl<C: Send + Sync> Ingress for Route<C> {
    fn control(&self) -> &Control {
        &self.control
    }
    fn accept(&self) -> &Accept {
        &self.accept
    }
}
fn route<C>(
    control: &Arc<Control>,
    local_audience: &Option<String>,
    scopes: Vec<String>,
    config: C,
) -> Arc<Route<C>> {
    Arc::new(Route {
        control: control.clone(),
        accept: Accept {
            native: local_audience.is_none(),
            local: local_audience.clone(),
            upstream: false,
            scopes,
        },
        config,
    })
}

/// Publish and own-read, plus the listing when `list` is set. Callers present Broker JWTs,
/// or local bearers of `local_audience` when it is set.
pub fn inventory_router(
    control: Arc<Control>,
    local_audience: Option<String>,
    publish: InventoryPublishConfig,
    read: InventoryReadConfig,
    list: Option<InventoryListConfig>,
) -> Result<Router, InventoryHttpConfigurationError> {
    let valid = |scopes: &[String], timeout| {
        crate::http::valid_timeout(timeout) && !scopes.iter().any(|s| s.trim().is_empty())
    };
    if !valid(&publish.required_scopes, publish.request_timeout)
        || !valid(&read.required_scopes, read.request_timeout)
        || list
            .as_ref()
            .is_some_and(|l| !valid(&l.required_scopes, l.request_timeout))
        || local_audience
            .as_deref()
            .is_some_and(|a| a.trim().is_empty())
    {
        return Err(InventoryHttpConfigurationError);
    }
    let publish = route(
        &control,
        &local_audience,
        publish.required_scopes.clone(),
        publish,
    );
    let read = route(
        &control,
        &local_audience,
        read.required_scopes.clone(),
        read,
    );
    let mut router = Router::new().route(
        "/v1/instances/{id}/inventory",
        get(read_inventory)
            .with_state(read)
            .merge(axum::routing::put(publish_inventory).with_state(publish)),
    );
    if let Some(list) = list {
        let list = route(
            &control,
            &local_audience,
            list.required_scopes.clone(),
            list,
        );
        router = router.route("/v1/instances", get(list_inventory).with_state(list));
    }
    Ok(finish(router).layer(crate::http::no_store_layer()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InventoryRequest {
    projects: Vec<MapOnly<ProjectRequest>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectRequest {
    project_id: String,
    versions: Vec<String>,
}
impl InventoryRequest {
    fn into_inventory(self, id: String) -> Result<InstanceInventory, Error> {
        let projects = self
            .projects
            .into_iter()
            .map(|MapOnly(p)| InstanceProjectVersions::new(p.project_id, p.versions))
            .collect::<Result<Vec<_>, _>>()?;
        InstanceInventory::new(id, projects)
    }
}
#[derive(Serialize)]
struct RegistrationResponse<'a> {
    instance_id: &'a str,
    change: &'static str,
    created_at: i64,
    updated_at: i64,
}
#[derive(Serialize)]
struct ProjectResponse<'a> {
    project_id: &'a str,
    versions: &'a [String],
}
#[derive(Serialize)]
struct InventoryResponse<'a> {
    instance_id: &'a str,
    projects: Vec<ProjectResponse<'a>>,
    created_at: i64,
    updated_at: i64,
}
impl<'a> InventoryResponse<'a> {
    fn new(inventory: &'a InstanceInventory, created_at: i64, updated_at: i64) -> Self {
        Self {
            instance_id: inventory.instance_id(),
            projects: inventory
                .projects()
                .iter()
                .map(|p| ProjectResponse {
                    project_id: p.project_id(),
                    versions: p.versions(),
                })
                .collect(),
            created_at,
            updated_at,
        }
    }
}
fn invalid_inventory() -> Error {
    Error::invalid("invalid_inventory", "invalid installation inventory")
}

async fn publish_inventory(
    State(state): State<Arc<Route<InventoryPublishConfig>>>,
    path: Result<Path<String>, PathRejection>,
    Authenticated(principal): Authenticated,
    request: Request,
) -> Result<Response, Error> {
    let Path(id) = path.map_err(|_| invalid_inventory())?;
    within(state.config.request_timeout, async {
        let MapOnly(input) =
            json_body::<MapOnly<InventoryRequest>>(request, state.config.body_bytes.get()).await?;
        let inventory = input.into_inventory(id)?;
        let result = state
            .control
            .register_instance(&principal, &inventory)
            .await?;
        let (status, change) = match result.change {
            RegistrationChange::Created => (StatusCode::CREATED, "created"),
            RegistrationChange::Updated => (StatusCode::OK, "updated"),
            RegistrationChange::Unchanged => (StatusCode::OK, "unchanged"),
        };
        Ok((
            status,
            Json(RegistrationResponse {
                instance_id: &result.instance_id,
                change,
                created_at: result.created_at,
                updated_at: result.updated_at,
            }),
        )
            .into_response())
    })
    .await
}

async fn read_inventory(
    State(state): State<Arc<Route<InventoryReadConfig>>>,
    path: Result<Path<String>, PathRejection>,
    Authenticated(principal): Authenticated,
) -> Result<Response, Error> {
    let Path(id) = path.map_err(|_| invalid_inventory())?;
    within(state.config.request_timeout, async {
        let stored = state.control.instance_inventory(&principal, &id).await?;
        Ok(Json(InventoryResponse::new(
            &stored.inventory,
            stored.created_at,
            stored.updated_at,
        ))
        .into_response())
    })
    .await
}

fn invalid_query() -> Error {
    Error::invalid("INVALID_QUERY", "invalid list query")
}
fn parse_query(raw: Option<&str>, cap: NonZeroUsize) -> Result<InstanceListQuery, Error> {
    let raw = raw.unwrap_or("");
    if raw.len() > cap.get() {
        return Err(Error::invalid("QUERY_TOO_LARGE", "the query is too large")
            .with_status(StatusCode::PAYLOAD_TOO_LARGE));
    }
    // The form decoder accepts malformed escapes and lossy UTF-8; reject both first.
    let bytes = raw.as_bytes();
    let mut position = 0;
    while position < bytes.len() {
        if bytes[position] == b'%' {
            if position + 2 >= bytes.len()
                || !bytes[position + 1].is_ascii_hexdigit()
                || !bytes[position + 2].is_ascii_hexdigit()
            {
                return Err(invalid_query());
            }
            position += 3;
        } else {
            position += 1;
        }
    }
    percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| invalid_query())?;
    let mut limit = None;
    let mut fields: [Option<String>; 4] = Default::default();
    for (name, value) in form_urlencoded::parse(bytes) {
        let slot = match name.as_ref() {
            "limit" => {
                if limit.is_some()
                    || value.is_empty()
                    || !value.bytes().all(|byte| byte.is_ascii_digit())
                {
                    return Err(invalid_query());
                }
                limit = Some(value.parse::<usize>().map_err(|_| invalid_query())?);
                continue;
            }
            "after" => &mut fields[0],
            "instance_id" => &mut fields[1],
            "project_id" => &mut fields[2],
            "version" => &mut fields[3],
            _ => return Err(invalid_query()),
        };
        if slot.replace(value.into_owned()).is_some() {
            return Err(invalid_query());
        }
    }
    let [after, instance, project, version] = fields;
    InstanceListQuery::new(
        NonZeroUsize::new(limit.unwrap_or(50)).ok_or_else(invalid_query)?,
        after,
        instance,
        project,
        version,
    )
}
#[derive(Serialize)]
struct ListResponse<'a> {
    items: Vec<InventoryResponse<'a>>,
    next_after: Option<&'a str>,
}
impl<'a> ListResponse<'a> {
    fn new(list: &'a InstanceList) -> Self {
        Self {
            items: list
                .items
                .iter()
                .map(|item| {
                    InventoryResponse::new(&item.inventory, item.created_at, item.updated_at)
                })
                .collect(),
            next_after: list.next_after.as_deref(),
        }
    }
}
async fn list_inventory(
    State(state): State<Arc<Route<InventoryListConfig>>>,
    Authenticated(principal): Authenticated,
    request: Request,
) -> Result<Response, Error> {
    let query = parse_query(request.uri().query(), state.config.query_bytes)?;
    within(state.config.request_timeout, async {
        let list = state.control.list_instances(&principal, &query).await?;
        Ok(Json(ListResponse::new(&list)).into_response())
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    fn n(v: usize) -> NonZeroUsize {
        NonZeroUsize::new(v).unwrap()
    }
    #[test]
    fn strict_wire_and_inventory_validation_reject_supplied_authority() {
        for raw in [
            "{}",
            "[[]]",
            r#"{"projects":null}"#,
            r#"{"projects":[],"owner":"forged"}"#,
            r#"{"projects":[],"created_at":0}"#,
            r#"{"projects":[],"projects":[]}"#,
            r#"{"projects":[["01D39ZY06FGSCTVN4T2V9PKHFZ",["main"]]]}"#,
            r#"{"projects":[{"project_id":"01D39ZY06FGSCTVN4T2V9PKHFZ","versions":["main"],"subject":"forged"}]}"#,
            r#"{"projects":[{"project_id":"01D39ZY06FGSCTVN4T2V9PKHFZ","project_id":"01D39ZY06FGSCTVN4T2V9PKHFZ","versions":["main"]}]}"#,
            r#"{"projects":[{"project_id":"01D39ZY06FGSCTVN4T2V9PKHFZ"}]}"#,
            r#"{"projects":[]} trailing"#,
        ] {
            assert!(
                serde_json::from_str::<MapOnly<InventoryRequest>>(raw).is_err(),
                "{raw}"
            );
        }
        for raw in [
            r#"{"projects":[{"project_id":"friendly","versions":["main"]}]}"#,
            r#"{"projects":[{"project_id":"01D39ZY06FGSCTVN4T2V9PKHFZ","versions":["main","main"]}]}"#,
            r#"{"projects":[{"project_id":"01D39ZY06FGSCTVN4T2V9PKHFZ","versions":[" main"]}]}"#,
            r#"{"projects":[{"project_id":"01D39ZY06FGSCTVN4T2V9PKHFZ","versions":["main"]},{"project_id":"01D39ZY06FGSCTVN4T2V9PKHFZ","versions":["release"]}]}"#,
        ] {
            let MapOnly(input) = serde_json::from_str::<MapOnly<InventoryRequest>>(raw).unwrap();
            assert_eq!(
                input.into_inventory("station".into()).unwrap_err().code,
                "invalid_inventory"
            );
        }
        let MapOnly(input) = serde_json::from_str::<MapOnly<InventoryRequest>>(
            r#"{"projects":[{"project_id":"01D39ZY06FGSCTVN4T2V9PKHFZ","versions":["main","branch/ação"]}]}"#,
        )
        .unwrap();
        let inventory = input.into_inventory("station".into()).unwrap();
        assert_eq!(inventory.projects()[0].versions(), ["branch/ação", "main"]);
    }
    #[test]
    fn list_query_is_strict() {
        assert_eq!(parse_query(None, n(64)).unwrap().limit.get(), 50);
        let q = parse_query(
            Some("limit=2&after=a&project_id=01D39ZY06FGSCTVN4T2V9PKHFZ"),
            n(256),
        )
        .unwrap();
        assert_eq!((q.limit.get(), q.after.as_deref()), (2, Some("a")));
        for bad in [
            "limit=",
            "limit=-1",
            "limit=0",
            "limit=101",
            "limit=1&limit=1",
            "after=a&after=b",
            "other=1",
            "after=%zz",
            "after=%ff",
            "after=a%2",
        ] {
            assert_eq!(
                parse_query(Some(bad), n(256)).unwrap_err().code,
                "INVALID_QUERY",
                "{bad}"
            );
        }
        let too_large = parse_query(Some("after=abcdef"), n(4)).unwrap_err();
        assert_eq!(
            (too_large.code, too_large.status()),
            ("QUERY_TOO_LARGE", StatusCode::PAYLOAD_TOO_LARGE)
        );
    }
}
