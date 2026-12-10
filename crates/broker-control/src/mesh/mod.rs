//! The service mesh: what each Hub project provides and consumes per version, and the
//! consumer -> provider edges between them.
//!
//! Agents and people keep each system's mesh in its repository's `.graphit/mesh.yaml`; the
//! indexing worker holding a branch's index job ([`Mesh::leased`]) pushes the
//! `graphit.mesh/v2` document Graphit Code builds from that committed file. The Broker resolves
//! only the documents of projects active in its Hub catalogue ([`MeshCatalog`]), resolves every
//! document of every listed project together ([`resolve::resolve`]) and stores the result in
//! `mesh_systems`, `mesh_system_resources` (the resources each system owns),
//! `mesh_system_details` (each system's description, outside systems, target names and the
//! projects it points at that have no document) and `mesh_edges`, so reads never resolve. A
//! document lives as long as its branch is indexed: [`Mesh::reconcile`] drops the documents of
//! branches that were deleted, retired or excluded and of repositories being deleted. Each push
//! and reconciliation recomputes the whole mesh in one transaction that first locks the
//! `mesh_state` row, so concurrent writers (on any replica) take turns and the stored
//! resolution always matches the stored documents.
pub mod identity;
pub mod resolve;
pub mod validate;
pub mod view;
pub mod wire;

use crate::{
    Control,
    db::{Sql, Tx},
    error::Error,
    flow::now_micros,
};
use futures_util::future::BoxFuture;
use resolve::{Hint, SystemInput, SystemSummary, VersionInput};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::Arc,
    time::{Duration, Instant},
};
use view::Snapshot;
use wire::{Edge, External, MeshDocument};

/// Which projects are active in the Hub catalogue.
pub trait MeshCatalog: Send + Sync {
    /// The projects among `ids` that are active in the Hub catalogue, with their Hub names.
    fn listed<'a>(
        &'a self,
        ids: &'a [String],
    ) -> BoxFuture<'a, Result<BTreeMap<String, String>, Error>>;
}

/// The catalogue's answer for the projects it was asked about. A project it was not asked
/// about (a push that raced the question) keeps its last state.
#[derive(Clone, Debug, Default)]
pub struct Listing {
    pub checked: BTreeSet<String>,
    pub listed: BTreeMap<String, String>,
}
impl Listing {
    /// Asks `catalog` about `ids`.
    pub async fn of(catalog: &dyn MeshCatalog, ids: Vec<String>) -> Result<Self, Error> {
        let listed = catalog.listed(&ids).await?;
        Ok(Self {
            checked: ids.into_iter().collect(),
            listed,
        })
    }
    /// The Hub name of `id` when it takes part in resolution.
    fn name<'a>(&'a self, id: &str, previous: Option<&'a str>) -> Option<&'a str> {
        if self.checked.contains(id) {
            self.listed.get(id).map(String::as_str)
        } else {
            previous
        }
    }
    /// Whether the catalogue's answer for `id` differs from `stored` (its Hub name, or `None`
    /// when not listed). A project it was not asked about has not changed.
    fn differs(&self, id: &str, stored: Option<&str>) -> bool {
        self.checked.contains(id) && self.listed.get(id).map(String::as_str) != stored
    }
}

static LOCK: Sql = Sql::new("SELECT revision FROM mesh_state WHERE id=1 FOR UPDATE");
static BUMP: Sql = Sql::new("UPDATE mesh_state SET revision=revision+1,updated_at=$1 WHERE id=1");
static PROJECTS: Sql =
    Sql::new("SELECT DISTINCT project_id FROM mesh_documents ORDER BY project_id");
/// The projects resolved edges point at, so the catalogue is asked about unmapped ones too.
static TARGETS: Sql = Sql::new(
    "SELECT DISTINCT to_project FROM mesh_edges WHERE to_project IS NOT NULL ORDER BY to_project",
);
static DOCUMENTS: Sql =
    Sql::new("SELECT project_id,version,document FROM mesh_documents ORDER BY project_id,version");
static DOCUMENT: Sql =
    Sql::new("SELECT document FROM mesh_documents WHERE project_id=$1 AND version=$2");
static UPSERT_DOCUMENT: Sql = Sql::with_mysql(
    "INSERT INTO mesh_documents(project_id,version,commit_sha,digest,document,updated_at) \
     VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(project_id,version) DO UPDATE SET \
     commit_sha=excluded.commit_sha,digest=excluded.digest,document=excluded.document,\
     updated_at=excluded.updated_at",
    "INSERT INTO mesh_documents(project_id,version,commit_sha,digest,document,updated_at) \
     VALUES($1,$2,$3,$4,$5,$6) ON DUPLICATE KEY UPDATE commit_sha=VALUES(commit_sha),\
     digest=VALUES(digest),document=VALUES(document),updated_at=VALUES(updated_at)",
);
/// A live index job for the branch, leased by a worker the caller owns, in the repository
/// pinned to the project.
static LEASED: Sql = Sql::new(
    "SELECT j.id FROM indexing_jobs j JOIN indexing_repositories r ON r.id=j.repository_id \
     JOIN indexing_workers w ON w.worker_id=j.lease_owner WHERE r.project_id=$1 \
     AND r.deleting_at IS NULL AND j.kind='index' AND j.state='leased' AND j.branch=$2 \
     AND j.lease_expires_at>$4 AND w.owner_subject=$3",
);
/// Documents whose branch is no longer indexed: the repository pinned to the project is gone
/// or being deleted, or the branch was deleted, retired or excluded.
static ORPHANS: Sql = Sql::new(
    "SELECT d.project_id,d.version FROM mesh_documents d WHERE NOT EXISTS (SELECT 1 FROM \
     indexing_repositories r JOIN indexing_branches b ON b.repository_id=r.id \
     WHERE r.project_id=d.project_id AND r.deleting_at IS NULL AND b.branch=d.version \
     AND b.status IN ('pending','indexed')) ORDER BY d.project_id,d.version",
);
static DELETE_DOCUMENT: Sql =
    Sql::new("DELETE FROM mesh_documents WHERE project_id=$1 AND version=$2");
static SYSTEMS: Sql = Sql::new(
    "SELECT s.project_id,s.name,s.default_version,s.versions_json,s.aliases_json,s.interfaces,\
     s.dependencies,s.generated_stamp,r.resources_json,d.details_json FROM mesh_systems s \
     LEFT JOIN mesh_system_resources r ON r.project_id=s.project_id \
     LEFT JOIN mesh_system_details d ON d.project_id=s.project_id ORDER BY s.project_id",
);
static INSERT_SYSTEM: Sql = Sql::new(
    "INSERT INTO mesh_systems(project_id,name,default_version,versions_json,aliases_json,\
     interfaces,dependencies,generated_stamp) VALUES($1,$2,$3,$4,$5,$6,$7,$8)",
);
static DELETE_SYSTEM: Sql = Sql::new("DELETE FROM mesh_systems WHERE project_id=$1");
static INSERT_RESOURCES: Sql =
    Sql::new("INSERT INTO mesh_system_resources(project_id,resources_json) VALUES($1,$2)");
static DELETE_RESOURCES: Sql = Sql::new("DELETE FROM mesh_system_resources WHERE project_id=$1");
static INSERT_DETAILS: Sql =
    Sql::new("INSERT INTO mesh_system_details(project_id,details_json) VALUES($1,$2)");
static DELETE_DETAILS: Sql = Sql::new("DELETE FROM mesh_system_details WHERE project_id=$1");

/// A system's `mesh_system_details` row: what the graph's description, outside system names and
/// unmapped project nodes come from.
#[derive(Default, Serialize, Deserialize)]
struct Details {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    externals: Vec<External>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    hints: Vec<Hint>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    unmapped: BTreeMap<String, Option<String>>,
}
static EDGES: Sql = Sql::new("SELECT edge_id,edge FROM mesh_edges ORDER BY edge_id");
static INSERT_EDGE: Sql = Sql::new(
    "INSERT INTO mesh_edges(edge_id,from_project,from_version,to_project,kind,status,edge) \
     VALUES($1,$2,$3,$4,$5,$6,$7)",
);
static UPDATE_EDGE: Sql =
    Sql::new("UPDATE mesh_edges SET to_project=$2,status=$3,edge=$4 WHERE edge_id=$1");
static DELETE_EDGE: Sql = Sql::new("DELETE FROM mesh_edges WHERE edge_id=$1");

fn corrupt<E>(_: E) -> Error {
    crate::db::corrupt(())
}
fn clock() -> Result<i64, Error> {
    now_micros().map_err(|_| Error::clock())
}

/// The mesh store over one [`Control`]'s database. Cheap to share in an `Arc`.
pub struct Mesh {
    control: Arc<Control>,
    /// Bounds each transaction; a recompute reads and writes the whole mesh.
    timeout: Duration,
}

impl Mesh {
    pub fn new(control: Arc<Control>, timeout: Duration) -> Self {
        Self { control, timeout }
    }
    pub fn control(&self) -> &Arc<Control> {
        &self.control
    }
    fn deadline(&self) -> Instant {
        Instant::now() + self.timeout
    }

    /// Every project with at least one stored document.
    pub async fn document_projects(&self) -> Result<Vec<String>, Error> {
        let mut tx = self.control.db().read(self.deadline()).await?;
        let rows = tx.all(&PROJECTS, &[]).await?;
        tx.commit().await?;
        rows.into_iter().map(|mut row| row.take_text(0)).collect()
    }

    /// The catalogue's answer for every stored project, every project a resolved edge points
    /// at, and the project of `pushed` with every project it targets.
    pub async fn listing(
        &self,
        catalog: &dyn MeshCatalog,
        pushed: Option<&MeshDocument>,
    ) -> Result<Listing, Error> {
        let mut tx = self.control.db().read(self.deadline()).await?;
        let mut ids: BTreeSet<String> = BTreeSet::new();
        for statement in [&PROJECTS, &TARGETS] {
            for mut row in tx.all(statement, &[]).await? {
                ids.insert(row.take_text(0)?);
            }
        }
        tx.commit().await?;
        if let Some(document) = pushed {
            ids.insert(document.project.id.clone());
            ids.extend(
                document
                    .dependencies
                    .iter()
                    .filter_map(|d| d.target.as_ref()?.project.clone()),
            );
        }
        Listing::of(catalog, ids.into_iter().collect()).await
    }

    /// Stores `document` and recomputes the mesh. False when the stored document was the
    /// same and the catalogue had not changed. A new `generated_at` alone counts: it can move
    /// the default version and dates the system.
    pub async fn put(&self, document: &MeshDocument, listing: &Listing) -> Result<bool, Error> {
        let text = serde_json::to_string(document).map_err(corrupt)?;
        let mut tx = self.control.db().write(self.deadline()).await?;
        tx.one(&LOCK, &[])
            .await?
            .ok_or_else(|| crate::db::corrupt(()))?;
        let previous = tx
            .one(
                &DOCUMENT,
                &[
                    document.project.id.as_str().into(),
                    document.version.as_str().into(),
                ],
            )
            .await?;
        let same = match previous {
            Some(row) => {
                let stored: MeshDocument = serde_json::from_str(row.text(0)?).map_err(corrupt)?;
                stored == *document
            }
            None => false,
        };
        if same && !self.listing_changed(&mut tx, listing).await? {
            tx.commit().await?;
            return Ok(false);
        }
        let now = clock()?;
        if !same {
            tx.exec(
                &UPSERT_DOCUMENT,
                &[
                    document.project.id.as_str().into(),
                    document.version.as_str().into(),
                    document.commit.as_deref().into(),
                    document.digest.as_str().into(),
                    text.into(),
                    now.into(),
                ],
            )
            .await?;
        }
        recompute(&mut tx, listing, now).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Drops the documents of branches that are no longer indexed and recomputes when it
    /// dropped one or when a project joined or left the catalogue or was renamed there. True
    /// when it recomputed.
    pub async fn reconcile(&self, catalog: &dyn MeshCatalog) -> Result<bool, Error> {
        let listing = self.listing(catalog, None).await?;
        let mut tx = self.control.db().write(self.deadline()).await?;
        tx.one(&LOCK, &[])
            .await?
            .ok_or_else(|| crate::db::corrupt(()))?;
        let orphans = tx.all(&ORPHANS, &[]).await?;
        for row in &orphans {
            tx.exec(
                &DELETE_DOCUMENT,
                &[row.text(0)?.into(), row.text(1)?.into()],
            )
            .await?;
        }
        if orphans.is_empty() && !self.listing_changed(&mut tx, &listing).await? {
            tx.commit().await?;
            return Ok(false);
        }
        recompute(&mut tx, &listing, clock()?).await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Whether the systems in resolution differ from what `listing` says.
    async fn listing_changed(&self, tx: &mut Tx, listing: &Listing) -> Result<bool, Error> {
        let systems = read_systems(tx).await?;
        let stored: BTreeMap<&str, &str> = systems
            .iter()
            .map(|s| (s.id.as_str(), s.name.as_str()))
            .collect();
        let projects = tx.all(&PROJECTS, &[]).await?;
        let mut wanted = BTreeMap::new();
        for row in &projects {
            let id = row.text(0)?;
            if let Some(name) = listing.name(id, stored.get(id).copied()) {
                wanted.insert(id, name);
            }
        }
        if wanted != stored {
            return Ok(true);
        }
        // A project only others point at that joined or left the catalogue, or was renamed.
        Ok(systems.iter().any(|system| {
            system
                .unmapped
                .iter()
                .any(|(id, name)| listing.differs(id, name.as_deref()))
        }))
    }

    /// Whether a worker owned by `subject` (a principal's canonical subject) holds a live
    /// index job for `version` in the repository pinned to `project`, which is not being
    /// deleted. A worker pushes a branch's document right after publishing the branch.
    pub async fn leased(&self, project: &str, version: &str, subject: &str) -> Result<bool, Error> {
        let mut tx = self.control.db().read(self.deadline()).await?;
        let row = tx
            .one(
                &LEASED,
                &[
                    project.into(),
                    version.into(),
                    subject.into(),
                    clock()?.into(),
                ],
            )
            .await?;
        tx.commit().await?;
        Ok(row.is_some())
    }

    /// The stored resolution.
    pub async fn snapshot(&self) -> Result<Snapshot, Error> {
        let mut tx = self.control.db().read(self.deadline()).await?;
        let systems = read_systems(&mut tx).await?;
        let rows = tx.all(&EDGES, &[]).await?;
        tx.commit().await?;
        let edges = rows
            .iter()
            .map(|row| serde_json::from_str::<Edge>(row.text(1)?).map_err(corrupt))
            .collect::<Result<_, _>>()?;
        Ok(Snapshot { systems, edges })
    }

    /// One stored document.
    pub async fn document(
        &self,
        project: &str,
        version: &str,
    ) -> Result<Option<MeshDocument>, Error> {
        let mut tx = self.control.db().read(self.deadline()).await?;
        let row = tx.one(&DOCUMENT, &[project.into(), version.into()]).await?;
        tx.commit().await?;
        row.map(|row| serde_json::from_str(row.text(0)?).map_err(corrupt))
            .transpose()
    }
}

async fn read_systems(tx: &mut Tx) -> Result<Vec<SystemSummary>, Error> {
    let rows = tx.all(&SYSTEMS, &[]).await?;
    rows.into_iter()
        .map(|mut row| {
            Ok(SystemSummary {
                id: row.take_text(0)?,
                name: row.take_text(1)?,
                default_version: row.take_text(2)?,
                versions: serde_json::from_str(row.text(3)?).map_err(corrupt)?,
                aliases: serde_json::from_str(row.text(4)?).map_err(corrupt)?,
                interfaces: usize::try_from(row.int(5)?).map_err(corrupt)?,
                dependencies: usize::try_from(row.int(6)?).map_err(corrupt)?,
                generated_at: row.take_text(7)?,
                owns: match row.opt_text(8)? {
                    Some(json) => serde_json::from_str(json).map_err(corrupt)?,
                    None => Vec::new(),
                },
                ..details(row.opt_text(9)?)?
            })
        })
        .collect()
}

/// The details of a `mesh_system_details` row, on an otherwise empty summary.
fn details(json: Option<&str>) -> Result<SystemSummary, Error> {
    let details: Details = match json {
        Some(json) => serde_json::from_str(json).map_err(corrupt)?,
        None => Details::default(),
    };
    Ok(SystemSummary {
        id: String::new(),
        name: String::new(),
        default_version: String::new(),
        versions: Vec::new(),
        aliases: Vec::new(),
        interfaces: 0,
        dependencies: 0,
        generated_at: String::new(),
        owns: Vec::new(),
        description: details.description,
        externals: details.externals,
        hints: details.hints,
        unmapped: details.unmapped,
    })
}

/// Resolves every stored document of the listed projects and writes what changed.
async fn recompute(tx: &mut Tx, listing: &Listing, now: i64) -> Result<(), Error> {
    let previous = read_systems(tx).await?;
    let previous_names: HashMap<&str, &str> = previous
        .iter()
        .map(|s| (s.id.as_str(), s.name.as_str()))
        .collect();
    let rows = tx.all(&DOCUMENTS, &[]).await?;
    let mut inputs: Vec<SystemInput> = Vec::new();
    for mut row in rows {
        let id = row.take_text(0)?;
        let Some(name) = listing.name(&id, previous_names.get(id.as_str()).copied()) else {
            continue;
        };
        let version = VersionInput {
            version: row.take_text(1)?,
            document: serde_json::from_str(row.text(2)?).map_err(corrupt)?,
        };
        match inputs.last_mut() {
            Some(last) if last.id == id => last.versions.push(version),
            _ => inputs.push(SystemInput {
                name: name.to_owned(),
                id,
                versions: vec![version],
            }),
        }
    }
    let mut resolution = resolve::resolve(&inputs);
    // What the catalogue says of each project only others point at: its last answer when it
    // was not asked.
    let known: HashMap<&str, &Option<String>> = previous
        .iter()
        .flat_map(|s| s.unmapped.iter().map(|(id, name)| (id.as_str(), name)))
        .collect();
    resolution.mark_unmapped(|id| {
        if listing.checked.contains(id) {
            listing.listed.get(id).cloned()
        } else {
            known.get(id).and_then(|name| (*name).clone())
        }
    });
    let old: HashMap<&str, &SystemSummary> = previous.iter().map(|s| (s.id.as_str(), s)).collect();
    let new: BTreeSet<&str> = resolution.systems.iter().map(|s| s.id.as_str()).collect();
    for system in &previous {
        if !new.contains(system.id.as_str()) {
            tx.exec(&DELETE_SYSTEM, &[system.id.as_str().into()])
                .await?;
            tx.exec(&DELETE_RESOURCES, &[system.id.as_str().into()])
                .await?;
            tx.exec(&DELETE_DETAILS, &[system.id.as_str().into()])
                .await?;
        }
    }
    for system in &resolution.systems {
        if old.get(system.id.as_str()) == Some(&system) {
            continue;
        }
        tx.exec(&DELETE_SYSTEM, &[system.id.as_str().into()])
            .await?;
        tx.exec(&DELETE_RESOURCES, &[system.id.as_str().into()])
            .await?;
        tx.exec(&DELETE_DETAILS, &[system.id.as_str().into()])
            .await?;
        let details = Details {
            description: system.description.clone(),
            externals: system.externals.clone(),
            hints: system.hints.clone(),
            unmapped: system.unmapped.clone(),
        };
        tx.exec(
            &INSERT_DETAILS,
            &[
                system.id.as_str().into(),
                serde_json::to_string(&details).map_err(corrupt)?.into(),
            ],
        )
        .await?;
        if !system.owns.is_empty() {
            tx.exec(
                &INSERT_RESOURCES,
                &[
                    system.id.as_str().into(),
                    serde_json::to_string(&system.owns).map_err(corrupt)?.into(),
                ],
            )
            .await?;
        }
        tx.exec(
            &INSERT_SYSTEM,
            &[
                system.id.as_str().into(),
                system.name.as_str().into(),
                system.default_version.as_str().into(),
                serde_json::to_string(&system.versions)
                    .map_err(corrupt)?
                    .into(),
                serde_json::to_string(&system.aliases)
                    .map_err(corrupt)?
                    .into(),
                i64::try_from(system.interfaces).map_err(corrupt)?.into(),
                i64::try_from(system.dependencies).map_err(corrupt)?.into(),
                system.generated_at.as_str().into(),
            ],
        )
        .await?;
    }
    let stored: HashMap<String, String> = tx
        .all(&EDGES, &[])
        .await?
        .into_iter()
        .map(|mut row| Ok((row.take_text(0)?, row.take_text(1)?)))
        .collect::<Result<_, Error>>()?;
    let mut kept = BTreeSet::new();
    for edge in &resolution.edges {
        let text = serde_json::to_string(edge).map_err(corrupt)?;
        kept.insert(edge.id.as_str());
        // Only a project provider fills `to_project`; resource and outside nodes stay in the
        // edge's JSON.
        let to = edge
            .to
            .as_ref()
            .map(|to| to.system.as_str())
            .filter(|id| resolve::is_project_node(id));
        match stored.get(&edge.id) {
            Some(existing) if *existing == text => {}
            Some(_) => {
                tx.exec(
                    &UPDATE_EDGE,
                    &[
                        edge.id.as_str().into(),
                        to.into(),
                        edge.status.as_str().into(),
                        text.into(),
                    ],
                )
                .await?;
            }
            None => {
                tx.exec(
                    &INSERT_EDGE,
                    &[
                        edge.id.as_str().into(),
                        edge.from.system.as_str().into(),
                        edge.from.version.as_str().into(),
                        to.into(),
                        edge.kind.as_str().into(),
                        edge.status.as_str().into(),
                        text.into(),
                    ],
                )
                .await?;
            }
        }
    }
    for id in stored.keys() {
        if !kept.contains(id.as_str()) {
            tx.exec(&DELETE_EDGE, &[id.as_str().into()]).await?;
        }
    }
    tx.exec(&BUMP, &[now.into()]).await?;
    Ok(())
}

#[cfg(test)]
mod tests;
