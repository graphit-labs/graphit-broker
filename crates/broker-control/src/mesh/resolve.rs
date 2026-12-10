//! Cross-system resolution: every dependency of every system version becomes an edge to the
//! system it names, or an edge that says why that system is not here. Each dependency names its
//! target, so nothing is guessed. Graphit Code resolves its local partial mesh with the same
//! rules (its `graphit-mesh` crate, mirrored here, not shared):
//!
//! 1. A `resource` dependency always reaches its resource node, `resolved`, at version `""`
//!    (see [`resource_node`]). An identity that is not `engine://host[/name]` produces no edge.
//! 2. A dependency without a target is `unresolved`, with no `to`.
//! 3. A target that is the consumer's own project produces no edge.
//! 4. An outside target (`external: <id>`) is `external`, to the node `external:<id>` at
//!    version `""`.
//! 5. A project target binds the provider document of `target.version` when that version is
//!    pushed, else the project's default version (`main`, else `master`, else the latest
//!    `generated_at`). The edge is `resolved` when that document lists an interface matching
//!    the dependency (per kind, see [`super::identity::matches`]), else `drift`. A project
//!    without a document here is `unresolved`, with `to` the project at the pinned version (or
//!    `""`): an unmapped project node.
//! 6. Items of one document that land on the same edge id merge their origins and evidence
//!    (at most 8); the first keeps its status and provider, and gives its version and note
//!    unless it has none.
use super::{
    identity::{LOCAL_HOST, Provided, resource_parts},
    wire::{Edge, EdgeStatus, Endpoint, External, Item, Kind, MAX_EVIDENCE, MeshDocument, Role},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Graph node ids of resources and of systems outside Graphit start with these.
pub const RESOURCE_PREFIX: &str = "resource:";
pub const EXTERNAL_PREFIX: &str = "external:";

/// The node a resource dependency reaches: its server (`resource:postgres://orders-db`), shared
/// by every system naming it, or, when the host is local or a placeholder, the resource as that
/// system names it (`resource:postgres://local/orders@<system>`), since nothing shows that two
/// systems mean the same one.
pub fn resource_node(system: &str, identity: &str) -> Option<String> {
    let (engine, host, _) = resource_parts(identity)?;
    Some(if host == LOCAL_HOST {
        format!("{RESOURCE_PREFIX}{identity}@{system}")
    } else {
        format!("{RESOURCE_PREFIX}{engine}://{host}")
    })
}

/// Whether a node id names a project rather than a resource or an outside system.
pub fn is_project_node(id: &str) -> bool {
    !id.starts_with(RESOURCE_PREFIX) && !id.starts_with(EXTERNAL_PREFIX)
}

/// One stored document of a system.
pub struct VersionInput {
    pub version: String,
    pub document: MeshDocument,
}
/// A system: a project active in the Hub catalogue, with every pushed version.
pub struct SystemInput {
    pub id: String,
    pub name: String,
    pub versions: Vec<VersionInput>,
}
/// The name a consumer wrote for a project it targets (`target.name`), in one of its versions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hint {
    pub version: String,
    pub project: String,
    pub name: String,
}

/// What the graph shows of a system, kept with the edges.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemSummary {
    pub id: String,
    pub name: String,
    pub default_version: String,
    /// Every pushed version, by name.
    pub versions: Vec<String>,
    /// The default version's aliases.
    pub aliases: Vec<String>,
    pub interfaces: usize,
    pub dependencies: usize,
    /// The default version's `generated_at`.
    pub generated_at: String,
    /// The resources the default version owns (`owns` interfaces of kind `resource`), in
    /// identity order, once each.
    pub owns: Vec<String>,
    /// The default version's description.
    pub description: Option<String>,
    /// The outside systems the default version registers.
    pub externals: Vec<External>,
    /// The project names every version wrote in its targets, by version, then in document
    /// order, the first per project and version.
    pub hints: Vec<Hint>,
    /// The projects this system's edges point at that have no document in the resolution,
    /// with their Hub name when the catalogue lists them (`None`: the Broker does not know
    /// the project). The store fills it; [`resolve`] leaves it empty.
    pub unmapped: BTreeMap<String, Option<String>>,
}
pub struct Resolution {
    /// By id.
    pub systems: Vec<SystemSummary>,
    /// By id.
    pub edges: Vec<Edge>,
}

/// The default version: `main` when pushed, else `master`, else the one generated last (the
/// last such in version order on a tie). `versions` are `(name, generated_at)` in name order.
pub fn default_version<'a>(versions: &[(&'a str, &str)]) -> Option<&'a str> {
    ["main", "master"]
        .into_iter()
        .find_map(|name| versions.iter().find(|(v, _)| *v == name).map(|(v, _)| *v))
        .or_else(|| versions.iter().max_by(|a, b| a.1.cmp(b.1)).map(|(v, _)| *v))
}

/// The stable id of an edge: the first 16 bytes of SHA-256 over the consumer system and
/// version, the kind, the identity and the provider system (empty when none), each followed
/// by a NUL byte, in lower-case hex.
pub fn edge_id(
    from_system: &str,
    from_version: &str,
    kind: Kind,
    identity: &str,
    to_system: Option<&str>,
) -> String {
    let mut digest = Sha256::new();
    for part in [
        from_system,
        from_version,
        kind.as_str(),
        identity,
        to_system.unwrap_or(""),
    ] {
        digest.update(part.as_bytes());
        digest.update([0]);
    }
    hex::encode(&digest.finalize()[..16])
}

struct Version<'a> {
    name: &'a str,
    document: &'a MeshDocument,
    provided: Provided<'a>,
}
struct System<'a> {
    id: &'a str,
    name: &'a str,
    /// By name.
    versions: Vec<Version<'a>>,
    default: usize,
}
impl System<'_> {
    fn version(&self, name: &str) -> Option<usize> {
        self.versions.iter().position(|v| v.name == name)
    }
    fn offers(&self, version: usize, dependency: &Item) -> bool {
        self.versions[version]
            .provided
            .provides(dependency.kind, &dependency.identity)
    }
}

/// Resolves every dependency of every system version.
pub fn resolve(inputs: &[SystemInput]) -> Resolution {
    let mut systems: Vec<System> = inputs
        .iter()
        .filter(|input| !input.versions.is_empty())
        .map(|input| {
            let mut versions: Vec<Version> = input
                .versions
                .iter()
                .map(|v| Version {
                    name: &v.version,
                    document: &v.document,
                    provided: Provided::new(&v.document.interfaces),
                })
                .collect();
            versions.sort_by(|a, b| a.name.cmp(b.name));
            let stamps: Vec<(&str, &str)> = versions
                .iter()
                .map(|v| (v.name, v.document.generated_at.as_str()))
                .collect();
            let default = default_version(&stamps)
                .and_then(|name| versions.iter().position(|v| v.name == name))
                .unwrap_or(0);
            System {
                id: &input.id,
                name: &input.name,
                versions,
                default,
            }
        })
        .collect();
    systems.sort_by(|a, b| a.id.cmp(b.id));
    let by_id: HashMap<&str, usize> = systems
        .iter()
        .enumerate()
        .map(|(index, system)| (system.id, index))
        .collect();
    let mut edges: Vec<Edge> = Vec::new();
    for system in &systems {
        for version in &system.versions {
            let mut own: Vec<Edge> = Vec::new();
            for dependency in &version.document.dependencies {
                let Some((status, to)) = decide(&systems, &by_id, system.id, dependency) else {
                    continue;
                };
                let edge = Edge {
                    id: edge_id(
                        system.id,
                        version.name,
                        dependency.kind,
                        &dependency.identity,
                        to.as_ref().map(|to| to.system.as_str()),
                    ),
                    kind: dependency.kind,
                    identity: dependency.identity.clone(),
                    from: Endpoint {
                        system: system.id.to_owned(),
                        version: version.name.to_owned(),
                    },
                    to,
                    status,
                    origins: vec![dependency.origin],
                    version: dependency.version.clone(),
                    evidence: dependency.evidence.clone(),
                    note: dependency.note.clone(),
                };
                match own.iter_mut().find(|e| e.id == edge.id) {
                    Some(existing) => merge(existing, edge),
                    None => own.push(edge),
                }
            }
            edges.extend(own);
        }
    }
    edges.sort_by(|a, b| a.id.cmp(&b.id));
    Resolution {
        systems: systems.iter().map(summary).collect(),
        edges,
    }
}

impl Resolution {
    /// Records, on each system, the projects its edges point at that have no document here,
    /// with the Hub name `catalogue` gives each (`None` when it does not list the project).
    pub fn mark_unmapped(&mut self, catalogue: impl Fn(&str) -> Option<String>) {
        let mapped: BTreeSet<&str> = self.systems.iter().map(|s| s.id.as_str()).collect();
        let mut unmapped: HashMap<&str, BTreeMap<String, Option<String>>> = HashMap::new();
        for edge in &self.edges {
            let Some(to) = &edge.to else { continue };
            if is_project_node(&to.system) && !mapped.contains(to.system.as_str()) {
                unmapped
                    .entry(edge.from.system.as_str())
                    .or_default()
                    .insert(to.system.clone(), catalogue(&to.system));
            }
        }
        let mut unmapped: HashMap<String, BTreeMap<String, Option<String>>> = unmapped
            .into_iter()
            .map(|(id, targets)| (id.to_owned(), targets))
            .collect();
        for system in &mut self.systems {
            system.unmapped = unmapped.remove(&system.id).unwrap_or_default();
        }
    }
}

fn summary(system: &System) -> SystemSummary {
    let default = system.versions[system.default].document;
    let mut hints = Vec::new();
    for version in &system.versions {
        let mut named = BTreeSet::new();
        for dependency in &version.document.dependencies {
            if let Some(target) = &dependency.target
                && let (Some(project), Some(name)) = (&target.project, &target.name)
                && named.insert(project.as_str())
            {
                hints.push(Hint {
                    version: version.name.to_owned(),
                    project: project.clone(),
                    name: name.clone(),
                });
            }
        }
    }
    SystemSummary {
        id: system.id.to_owned(),
        name: system.name.to_owned(),
        default_version: system.versions[system.default].name.to_owned(),
        versions: system.versions.iter().map(|v| v.name.to_owned()).collect(),
        aliases: default.aliases.clone(),
        interfaces: default.interfaces.len(),
        dependencies: default.dependencies.len(),
        generated_at: default.generated_at.clone(),
        owns: default
            .interfaces
            .iter()
            .filter(|i| i.kind == Kind::Resource && i.role == Role::Owns)
            .map(|i| i.identity.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        description: default.description.clone(),
        externals: default.externals.clone(),
        hints,
        unmapped: BTreeMap::new(),
    }
}

/// What one dependency of `consumer` resolves to: its status and provider, or `None` for no
/// edge.
fn decide(
    systems: &[System],
    by_id: &HashMap<&str, usize>,
    consumer: &str,
    dependency: &Item,
) -> Option<(EdgeStatus, Option<Endpoint>)> {
    if dependency.kind == Kind::Resource {
        // Resources are nodes of their own: every system naming the same server meets there.
        let node = resource_node(consumer, &dependency.identity)?;
        return Some((EdgeStatus::Resolved, Some(outside(node))));
    }
    let Some(target) = dependency.target.as_ref().and_then(|t| t.node()) else {
        return Some((EdgeStatus::Unresolved, None));
    };
    if target == consumer {
        return None;
    }
    if !is_project_node(&target) {
        return Some((EdgeStatus::External, Some(outside(target))));
    }
    let wanted = dependency
        .target
        .as_ref()
        .and_then(|t| t.version.as_deref());
    let Some(system) = by_id.get(target.as_str()).map(|index| &systems[*index]) else {
        return Some((
            EdgeStatus::Unresolved,
            Some(Endpoint {
                system: target,
                version: wanted.unwrap_or_default().to_owned(),
            }),
        ));
    };
    let version = wanted
        .and_then(|name| system.version(name))
        .unwrap_or(system.default);
    let status = if system.offers(version, dependency) {
        EdgeStatus::Resolved
    } else {
        EdgeStatus::Drift
    };
    Some((
        status,
        Some(Endpoint {
            system: target,
            version: system.versions[version].name.to_owned(),
        }),
    ))
}

/// A resource or outside node, which has no version.
fn outside(system: String) -> Endpoint {
    Endpoint {
        system,
        version: String::new(),
    }
}

/// Folds another item's edge into the edge with the same id: origins and evidence join, the
/// first item's status and provider stay.
fn merge(existing: &mut Edge, other: Edge) {
    for origin in other.origins {
        if !existing.origins.contains(&origin) {
            existing.origins.push(origin);
        }
    }
    existing.origins.sort();
    for evidence in other.evidence {
        if existing.evidence.len() < MAX_EVIDENCE && !existing.evidence.contains(&evidence) {
            existing.evidence.push(evidence);
        }
    }
    if existing.version.is_none() {
        existing.version = other.version;
    }
    if existing.note.is_none() {
        existing.note = other.note;
    }
}
