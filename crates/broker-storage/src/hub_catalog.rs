//! Metadata-only discovery. No caller-selected storage route or issued S3 grant.
use crate::{
    StorageCredentialsService, StorageIssueError,
    fault::{FaultKind, FaultLog, FaultStage, StorageFault},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use broker_control::{Error, HubAccess};
use futures_util::StreamExt;
use object_store::{
    ObjectStore, ObjectStoreExt,
    list::{PaginatedListOptions, PaginatedListStore},
    path::Path,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fmt, num::NonZeroUsize, sync::Arc};

#[derive(Debug)]
pub enum HubCatalogError {
    InvalidQuery,
    InvalidCursor,
    RestartRequired,
    InvalidMetadata,
    Authorization,
    Access(Error),
    ConflictingRoutes,
    /// The route's storage failed to answer; the fault says why.
    Storage(StorageFault),
    Deadline,
}
impl fmt::Display for HubCatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hub catalog unavailable: {self:?}")
    }
}
impl std::error::Error for HubCatalogError {}
pub struct HubCatalogQuery {
    pub id: Option<String>,
    pub name_prefix: Option<String>,
    pub limit: usize,
    pub cursor: Option<String>,
}
#[derive(Clone, Debug, Serialize)]
pub struct HubCatalogProject {
    pub id: String,
    pub name: String,
}
#[derive(Serialize)]
pub struct HubCatalogPage {
    pub projects: Vec<HubCatalogProject>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    v: u8,
    project: Project,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Project {
    id: String,
    name: String,
    status: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    binding: String,
    after: String,
}
fn project_id(id: &str) -> bool {
    id.len() == 26
        && id != "00000000000000000000000000"
        && id.as_bytes()[0] <= b'7'
        && id
            .bytes()
            .all(|b| b"0123456789ABCDEFGHJKMNPQRSTVWXYZ".contains(&b))
}
fn key(prefix: &str, id: &str) -> String {
    format!("{prefix}/v1/projects/{id}/hub/metadata/project.json")
}
fn checked(resolved: &HubAccess) -> Result<(), HubCatalogError> {
    resolved.check().map_err(HubCatalogError::Access)
}
fn route_error(e: Error) -> HubCatalogError {
    if e.code == "conflicting_routes" {
        HubCatalogError::ConflictingRoutes
    } else {
        HubCatalogError::Authorization
    }
}
/// Retains configured services; never exposes a generic object-store handle.
pub struct HubCatalogReader {
    service: Arc<StorageCredentialsService>,
    metadata_bytes: NonZeroUsize,
    log: FaultLog,
}
impl HubCatalogReader {
    pub fn new(service: Arc<StorageCredentialsService>, metadata_bytes: NonZeroUsize) -> Self {
        Self {
            service,
            metadata_bytes,
            log: FaultLog::default(),
        }
    }
    /// A storage failure on `route`, logged at warn once per category and interval.
    fn failed(&self, route: &str, fault: StorageFault) -> HubCatalogError {
        self.log.record(route, &fault);
        HubCatalogError::Storage(fault)
    }
    fn read_failed(&self, route: &str, error: &object_store::Error) -> HubCatalogError {
        self.failed(route, StorageFault::read(error))
    }
    /// The route's catalog store and base prefix.
    async fn store(
        &self,
        route: &str,
    ) -> Result<(&object_store::aws::AmazonS3, &str), HubCatalogError> {
        let configuration = || StorageFault::new(FaultKind::Configuration, FaultStage::AssumeRole);
        let issuer = self
            .service
            .issuer(route)
            .ok_or_else(|| self.failed(route, configuration()))?;
        issuer.catalog(route).await.map_err(|e| {
            self.failed(
                route,
                match e {
                    StorageIssueError::Provider => {
                        StorageFault::new(FaultKind::Credentials, FaultStage::AssumeRole)
                    }
                    _ => configuration(),
                },
            )
        })
    }
    pub async fn page(
        &self,
        resolved: &HubAccess,
        default: &str,
        q: HubCatalogQuery,
    ) -> Result<HubCatalogPage, HubCatalogError> {
        checked(resolved)?;
        if !(1..=1000).contains(&q.limit)
            || q.id.as_deref().is_some_and(|id| !project_id(id))
            || q.id.is_some() && q.name_prefix.is_some()
            || q.name_prefix
                .as_ref()
                .is_some_and(|p| p.is_empty() || p.len() > 1024 || p.chars().any(char::is_control))
        {
            return Err(HubCatalogError::InvalidQuery);
        }
        let routes = resolved.catalog_routes(default);
        let binding = Sha256::digest(
            serde_json::to_vec(&(
                q.id.as_deref(),
                q.name_prefix.as_deref(),
                q.limit,
                resolved.subject(),
                &resolved.authorization_revision(),
                &routes,
            ))
            .map_err(|_| HubCatalogError::InvalidQuery)?,
        )
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
        let cursor = if let Some(raw) = &q.cursor {
            if raw.len() > 1024 {
                return Err(HubCatalogError::InvalidCursor);
            }
            let c: Cursor = serde_json::from_slice(
                &URL_SAFE_NO_PAD
                    .decode(raw)
                    .map_err(|_| HubCatalogError::InvalidCursor)?,
            )
            .map_err(|_| HubCatalogError::InvalidCursor)?;
            if c.binding != binding {
                return Err(HubCatalogError::RestartRequired);
            }
            if !project_id(&c.after) {
                return Err(HubCatalogError::InvalidCursor);
            }
            let route = resolved
                .catalog_route(&c.after, default)
                .map_err(route_error)?;
            let index = routes
                .iter()
                .position(|candidate| Some(candidate.as_str()) == route)
                .ok_or(HubCatalogError::InvalidCursor)?;
            Some((index, c.after))
        } else {
            None
        };
        let mut projects = Vec::new();
        let mut last = None;
        for (index, route) in routes
            .iter()
            .enumerate()
            .skip(cursor.as_ref().map_or(0, |(index, _)| *index))
        {
            let mut after = cursor
                .as_ref()
                .filter(|(start, _)| *start == index)
                .map_or_else(String::new, |(_, after)| after.clone());
            let all = resolved.catalog_route_all(route, default) && q.id.is_none();
            loop {
                checked(resolved)?;
                let (ids, more) = if all {
                    self.candidates(route, &after, q.limit.min(999) + 1).await?
                } else {
                    let mut ids = BTreeSet::new();
                    if let Some(id) = q.id.as_ref() {
                        ids.insert(id.clone());
                    } else {
                        for s in resolved.selectors() {
                            if let Some(id) = s.id() {
                                ids.insert(id.into());
                            }
                        }
                    }
                    let mut remaining = ids.into_iter().filter(|id| id > &after);
                    let ids = remaining
                        .by_ref()
                        .take(q.limit.min(999) + 1)
                        .collect::<Vec<_>>();
                    let more = remaining.next().is_some();
                    (ids, more)
                };
                if ids.is_empty() {
                    break;
                }
                for id in &ids {
                    checked(resolved)?;
                    after = id.clone();
                    if resolved.catalog_route(id, default).map_err(route_error)?
                        != Some(route.as_str())
                    {
                        continue;
                    }
                    let Some(project) = self.project(route, id).await? else {
                        continue;
                    };
                    checked(resolved)?;
                    if q.name_prefix
                        .as_ref()
                        .is_some_and(|prefix| !project.name.starts_with(prefix))
                    {
                        continue;
                    }
                    if projects.len() == q.limit {
                        let cursor = last.map(|after| Cursor {
                            binding: binding.clone(),
                            after,
                        });
                        return Ok(HubCatalogPage {
                            projects,
                            next_cursor: cursor.map(|c| {
                                URL_SAFE_NO_PAD.encode(
                                    serde_json::to_vec(&c).expect("cursor fields serialize"),
                                )
                            }),
                        });
                    }
                    last = Some(id.clone());
                    projects.push(project);
                }
                if !more {
                    break;
                }
            }
        }
        checked(resolved)?;
        Ok(HubCatalogPage {
            projects,
            next_cursor: None,
        })
    }
    /// Every project with Hub metadata on `routes`, by name, at most `limit` of them. For the
    /// administration console, which names projects regardless of the caller's own grants.
    pub async fn directory(
        &self,
        routes: &[String],
        limit: usize,
    ) -> Result<Vec<HubCatalogProject>, HubCatalogError> {
        let mut projects = Vec::new();
        for route in routes {
            let mut after = String::new();
            loop {
                let (ids, more) = self.candidates(route, &after, 1000).await?;
                for id in &ids {
                    if projects.len() >= limit {
                        return Ok(projects);
                    }
                    if let Some(project) = self.project(route, id).await? {
                        projects.push(project);
                    }
                }
                match ids.last() {
                    Some(last) if more => after = last.clone(),
                    _ => break,
                }
            }
        }
        projects.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));
        Ok(projects)
    }
    /// The Hub name of project `id` on `route`, if it has metadata.
    pub async fn name(&self, route: &str, id: &str) -> Result<Option<String>, HubCatalogError> {
        if !project_id(id) {
            return Ok(None);
        }
        Ok(self.project(route, id).await?.map(|p| p.name))
    }
    /// How many artifact objects the projects on `route` hold, counting at most `cap`.
    pub async fn count_artifacts(
        &self,
        route: &str,
        ids: &[String],
        cap: usize,
    ) -> Result<usize, HubCatalogError> {
        let (store, base) = self.store(route).await?;
        let mut count = 0;
        for id in ids.iter().filter(|id| project_id(id)) {
            let prefix = Path::from(format!("{base}/v1/projects/{id}/artifacts"));
            let mut listing = store.list(Some(&prefix));
            while let Some(item) = listing.next().await {
                item.map_err(|e| self.read_failed(route, &e))?;
                count += 1;
                if count >= cap {
                    return Ok(count);
                }
            }
        }
        Ok(count)
    }
    async fn candidates(
        &self,
        route: &str,
        after: &str,
        limit: usize,
    ) -> Result<(Vec<String>, bool), HubCatalogError> {
        let (store, base) = self.store(route).await?;
        let prefix = format!("{base}/v1/projects/");
        let result = store
            .list_paginated(
                Some(&prefix),
                PaginatedListOptions {
                    delimiter: Some("/".into()),
                    offset: (!after.is_empty()).then(|| format!("{prefix}{after}/")),
                    max_keys: Some(limit.min(1000)),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| self.read_failed(route, &e))?;
        if !result.result.objects.is_empty() {
            return Err(HubCatalogError::InvalidMetadata);
        }
        let more = result.page_token.is_some();
        let mut ids = Vec::new();
        for common in result.result.common_prefixes {
            let id = common
                .as_ref()
                .strip_prefix(&prefix)
                .map(|s| s.trim_end_matches('/'))
                .unwrap_or("");
            if !project_id(id) || id <= after {
                return Err(HubCatalogError::InvalidMetadata);
            }
            ids.push(id.into());
        }
        ids.sort();
        ids.dedup();
        if ids.is_empty() && more {
            return Err(self.failed(
                route,
                StorageFault::new(FaultKind::Unavailable, FaultStage::Read),
            ));
        }
        Ok((ids, more))
    }
    /// The Hub name of project `id` on `route` when its metadata marks it `active`; `None`
    /// when it has no metadata or another status.
    pub async fn active(&self, route: &str, id: &str) -> Result<Option<String>, HubCatalogError> {
        if !project_id(id) {
            return Ok(None);
        }
        Ok(self
            .document(route, id)
            .await?
            .filter(|doc| doc.project.status == "active")
            .map(|doc| doc.project.name))
    }
    async fn project(
        &self,
        route: &str,
        id: &str,
    ) -> Result<Option<HubCatalogProject>, HubCatalogError> {
        let Some(doc) = self.document(route, id).await? else {
            return Ok(None);
        };
        if doc.project.status != "active" {
            return Err(HubCatalogError::InvalidMetadata);
        }
        Ok(Some(HubCatalogProject {
            id: doc.project.id,
            name: doc.project.name,
        }))
    }
    /// The project's `project.json`, checked for its version, id and name.
    async fn document(&self, route: &str, id: &str) -> Result<Option<Document>, HubCatalogError> {
        let bytes = {
            let (store, base) = self.store(route).await?;
            let got = match store.get(&Path::from(key(base, id))).await {
                Ok(v) => v,
                Err(object_store::Error::NotFound { .. }) => return Ok(None),
                Err(e) => return Err(self.read_failed(route, &e)),
            };
            if got.meta.size > self.metadata_bytes.get() as u64 {
                return Err(HubCatalogError::InvalidMetadata);
            }
            let mut bytes = Vec::new();
            let mut stream = got.into_stream();
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|e| self.read_failed(route, &e))?;
                if chunk.len() > self.metadata_bytes.get() - bytes.len() {
                    return Err(HubCatalogError::InvalidMetadata);
                }
                bytes.extend_from_slice(&chunk);
            }
            bytes
        };
        if bytes.len() > self.metadata_bytes.get() {
            return Err(HubCatalogError::InvalidMetadata);
        }
        let doc: Document =
            serde_json::from_slice(&bytes).map_err(|_| HubCatalogError::InvalidMetadata)?;
        if doc.v != 1
            || doc.project.id != id
            || doc.project.name.is_empty()
            || doc.project.name.trim() != doc.project.name
            || doc.project.name.chars().any(char::is_control)
        {
            return Err(HubCatalogError::InvalidMetadata);
        }
        Ok(Some(doc))
    }
}
