//! `PUT /v1/instances/{id}/inventory`: an installation registers the projects it serves.
use crate::http::{Authenticated, Ingress, finish, json_body, within};
use axum::{
    Router,
    extract::{DefaultBodyLimit, Path, Request, State, rejection::PathRejection},
    http::StatusCode,
    routing::put,
};
use broker_control::{Accept, Control, Error, InstanceInventory, InstanceProjectVersions};
use broker_now_wire::MapOnly;
use serde::Deserialize;
use std::{num::NonZeroUsize, sync::Arc, time::Duration};

pub struct InventoryPublishConfig {
    pub required_scopes: Vec<String>,
    pub body_bytes: NonZeroUsize,
    pub request_timeout: Duration,
}

struct Route {
    control: Arc<Control>,
    accept: Accept,
    config: InventoryPublishConfig,
}
impl Ingress for Route {
    fn control(&self) -> &Control {
        &self.control
    }
    fn accept(&self) -> &Accept {
        &self.accept
    }
}

/// The inventory route. Callers present Broker JWTs when `native`, and local bearers of
/// `local_audience` when it is set.
pub fn inventory_router(
    control: Arc<Control>,
    native: bool,
    local_audience: Option<String>,
    config: InventoryPublishConfig,
) -> Result<Router, broker_control::Error> {
    if (!native && local_audience.is_none())
        || !crate::http::valid_timeout(config.request_timeout)
        || config.required_scopes.iter().any(|s| s.trim().is_empty())
        || local_audience
            .as_deref()
            .is_some_and(|a| a.trim().is_empty())
    {
        return Err(broker_control::Error::configuration());
    }
    let route = Arc::new(Route {
        control,
        accept: Accept {
            native,
            local: local_audience,
            upstream: false,
            scopes: config.required_scopes.clone(),
            indexing_job: false,
        },
        config,
    });
    let limit = DefaultBodyLimit::max(route.config.body_bytes.get());
    let router = Router::new()
        .route(
            "/v1/instances/{id}/inventory",
            put(publish_inventory).with_state(route),
        )
        .layer(limit);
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

async fn publish_inventory(
    State(state): State<Arc<Route>>,
    path: Result<Path<String>, PathRejection>,
    Authenticated(principal): Authenticated,
    request: Request,
) -> Result<StatusCode, Error> {
    let Path(id) =
        path.map_err(|_| Error::invalid("invalid_inventory", "invalid installation inventory"))?;
    within(state.config.request_timeout, async {
        let MapOnly(input) = json_body::<MapOnly<InventoryRequest>>(request).await?;
        let inventory = input.into_inventory(id)?;
        state
            .control
            .register_instance(&principal, &inventory)
            .await?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
