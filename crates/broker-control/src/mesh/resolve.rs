//! Cross-system resolution: every dependency of every system version becomes an edge to the
//! system that provides it, or an edge that says why none does. Graphit Code resolves its local
//! partial mesh with the same rules (its `graphit-mesh` crate, mirrored here, not shared):
//!
//! 1. A `resource` dependency always reaches its resource node, `resolved`, at version `""`
//!    (see [`resource_node`]); a resource is never provided to oneself. An identity that is
//!    not `engine://host[/name]` produces no edge. Otherwise a dependency the same version's
//!    own interfaces satisfy produces no edge.
//! 2. Matching is per kind, see [`super::identity::matches`].
//! 3. A `target` (project id, or case-insensitive name) pins the provider: an unknown project is
//!    `unresolved`; a known one is `resolved` when its provider version (the targeted version
//!    when pushed, else as in 4) offers the interface, else `drift`. Without a target, a host
//!    equal to a system's name or alias, or whose first DNS label is, pins that system the
//!    same way (the first by id). A dependency pinned to its own system produces no edge.
//! 4. Otherwise every other system whose provider version satisfies the dependency is a
//!    candidate. The provider version of a `package` dependency with a semver requirement is
//!    the highest version whose exported package matches it; any other binds the default
//!    version (`main`, else `master`, else the latest `generated_at`).
//! 5. No candidate: a `package` is `external` with no provider; an `http`, `grpc` or `graphql`
//!    call with a host is `external` to the node `external:<host>` at version `""`; a
//!    `database` dependency produces no edge; anything else is `unresolved`. One candidate is
//!    `resolved`; several are `ambiguous`, with `to` the first by name and `candidates` all of
//!    them by name.
//! 6. Items of one document that land on the same edge id merge their origins and evidence
//!    (at most 8); the first keeps its status, provider and target.
//!
//! An edge's `target` is the project a declaration named, else the host the code called.
use super::{
    identity::{LOCAL_HOST, Provided, resource_parts},
    wire::{Edge, EdgeStatus, Endpoint, Item, Kind, MAX_EVIDENCE, MeshDocument, Role},
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

/// Graph node ids of resources and of hosts outside the mesh start with these.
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

/// Whether a node id names a project rather than a resource or an outside host.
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
    /// The lower-case name and every version's aliases, which hosts are compared with.
    hosts: BTreeSet<String>,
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
    /// The version a dependency binds to.
    fn provider_version(&self, dependency: &Item) -> usize {
        if dependency.kind == Kind::Package
            && let Some(requirement) = dependency
                .version
                .as_deref()
                .and_then(|v| semver::VersionReq::parse(v).ok())
        {
            let best = self
                .versions
                .iter()
                .enumerate()
                .filter_map(|(index, version)| {
                    let exported = version.provided.package_version(&dependency.identity)?;
                    let exported = semver::Version::parse(exported).ok()?;
                    requirement.matches(&exported).then_some((exported, index))
                })
                .max_by(|a, b| a.0.cmp(&b.0));
            if let Some((_, index)) = best {
                return index;
            }
        }
        self.default
    }
}

/// What one dependency resolves to.
struct Decision {
    status: EdgeStatus,
    to: Option<Endpoint>,
    candidates: Vec<Endpoint>,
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
            let hosts = std::iter::once(input.name.to_ascii_lowercase())
                .chain(
                    versions
                        .iter()
                        .flat_map(|v| v.document.aliases.iter().cloned()),
                )
                .collect();
            System {
                id: &input.id,
                name: &input.name,
                versions,
                default,
                hosts,
            }
        })
        .collect();
    systems.sort_by(|a, b| a.id.cmp(b.id));
    let mut edges: Vec<Edge> = Vec::new();
    for (index, system) in systems.iter().enumerate() {
        for version in &system.versions {
            let mut own: Vec<Edge> = Vec::new();
            for dependency in &version.document.dependencies {
                let decision = if dependency.kind == Kind::Resource {
                    // Resources are nodes of their own: every system naming the same server
                    // meets there.
                    let Some(node) = resource_node(system.id, &dependency.identity) else {
                        continue;
                    };
                    Decision {
                        status: EdgeStatus::Resolved,
                        to: Some(Endpoint {
                            system: node,
                            version: String::new(),
                        }),
                        candidates: Vec::new(),
                    }
                } else if version
                    .provided
                    .provides(dependency.kind, &dependency.identity)
                {
                    continue; // The system provides it to itself.
                } else {
                    let Some(decision) = decide(&systems, index, dependency) else {
                        continue;
                    };
                    decision
                };
                let edge = Edge {
                    id: edge_id(
                        system.id,
                        version.name,
                        dependency.kind,
                        &dependency.identity,
                        decision.to.as_ref().map(|to| to.system.as_str()),
                    ),
                    kind: dependency.kind,
                    identity: dependency.identity.clone(),
                    from: Endpoint {
                        system: system.id.to_owned(),
                        version: version.name.to_owned(),
                    },
                    to: decision.to,
                    status: decision.status,
                    origins: vec![dependency.origin],
                    version: dependency.version.clone(),
                    target: dependency
                        .target
                        .as_ref()
                        .map(|t| t.project.clone())
                        .or_else(|| dependency.host().map(str::to_owned)),
                    candidates: decision.candidates,
                    evidence: dependency.evidence.clone(),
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

fn summary(system: &System) -> SystemSummary {
    let default = &system.versions[system.default];
    SystemSummary {
        id: system.id.to_owned(),
        name: system.name.to_owned(),
        default_version: default.name.to_owned(),
        versions: system.versions.iter().map(|v| v.name.to_owned()).collect(),
        aliases: default.document.aliases.clone(),
        interfaces: default.document.interfaces.len(),
        dependencies: default.document.dependencies.len(),
        generated_at: default.document.generated_at.clone(),
        owns: default
            .document
            .interfaces
            .iter()
            .filter(|i| i.kind == Kind::Resource && i.role == Role::Owns)
            .map(|i| i.identity.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
    }
}

fn endpoint(system: &System, version: usize) -> Endpoint {
    Endpoint {
        system: system.id.to_owned(),
        version: system.versions[version].name.to_owned(),
    }
}

/// The system a project reference names: its id, or its case-insensitive name.
fn find(systems: &[System], reference: &str) -> Option<usize> {
    let lower = reference.to_ascii_lowercase();
    systems
        .iter()
        .position(|s| s.id == reference || s.name.to_ascii_lowercase() == lower)
}

/// The system a host points to: a name or alias, whole or as the host's first DNS label.
fn by_host(systems: &[System], host: &str) -> Option<usize> {
    let host = host.to_ascii_lowercase();
    let label = host.split('.').next().unwrap_or(&host).to_owned();
    systems
        .iter()
        .position(|s| s.hosts.contains(&host) || s.hosts.contains(&label))
}

fn decide(systems: &[System], consumer: usize, dependency: &Item) -> Option<Decision> {
    // An explicit target, else the host, pins the provider.
    let pinned = match (&dependency.target, dependency.host()) {
        (Some(target), _) => match find(systems, &target.project) {
            Some(index) => Some(index),
            None => {
                return Some(Decision {
                    status: EdgeStatus::Unresolved,
                    to: None,
                    candidates: Vec::new(),
                });
            }
        },
        (None, Some(host)) => by_host(systems, host),
        (None, None) => None,
    };
    if let Some(index) = pinned {
        if index == consumer {
            return None;
        }
        let system = &systems[index];
        let version = dependency
            .target
            .as_ref()
            .and_then(|t| t.version.as_deref())
            .and_then(|name| system.version(name))
            .unwrap_or_else(|| system.provider_version(dependency));
        return Some(Decision {
            status: if system.offers(version, dependency) {
                EdgeStatus::Resolved
            } else {
                EdgeStatus::Drift
            },
            to: Some(endpoint(system, version)),
            candidates: Vec::new(),
        });
    }
    let mut candidates: Vec<(usize, usize)> = (0..systems.len())
        .filter(|index| *index != consumer)
        .filter_map(|index| {
            let version = systems[index].provider_version(dependency);
            systems[index]
                .offers(version, dependency)
                .then_some((index, version))
        })
        .collect();
    match candidates.len() {
        0 => {
            let (status, to) = match (dependency.kind, dependency.host()) {
                // Tables nobody else owns are private, not findings.
                (Kind::Database, _) => return None,
                (Kind::Package, _) => (EdgeStatus::External, None),
                // A host outside the mesh is a node, so what reaches it can be followed.
                (Kind::Http | Kind::Grpc | Kind::Graphql, Some(host)) => (
                    EdgeStatus::External,
                    Some(Endpoint {
                        system: format!("{EXTERNAL_PREFIX}{host}"),
                        version: String::new(),
                    }),
                ),
                _ => (EdgeStatus::Unresolved, None),
            };
            Some(Decision {
                status,
                to,
                candidates: Vec::new(),
            })
        }
        1 => Some(Decision {
            status: EdgeStatus::Resolved,
            to: Some(endpoint(&systems[candidates[0].0], candidates[0].1)),
            candidates: Vec::new(),
        }),
        _ => {
            // By name; a stable sort keeps equal names in id order.
            candidates.sort_by_key(|(index, _)| systems[*index].name.to_ascii_lowercase());
            let by_name: Vec<Endpoint> = candidates
                .iter()
                .map(|(index, version)| endpoint(&systems[*index], *version))
                .collect();
            Some(Decision {
                status: EdgeStatus::Ambiguous,
                to: by_name.first().cloned(),
                candidates: by_name,
            })
        }
    }
}

/// Folds another item's edge into the edge with the same id: origins and evidence join, the
/// first item's status, provider and target stay.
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
}
