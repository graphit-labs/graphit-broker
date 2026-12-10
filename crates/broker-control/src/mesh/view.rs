//! The answers a caller reads, built from the last resolution. A system the caller may not read
//! (no `mesh:read` on its project) becomes an anonymous node `anon:<n>` with no name, version,
//! aliases or counts; its endpoints carry an empty version; edges touching it carry no evidence
//! and no `target`; edges between two hidden systems are dropped, and so is a hidden system no
//! remaining edge names. Resource and outside nodes are never hidden, but one stays only while a
//! visible system reaches it: a hidden system's edge to any other is dropped, and a resource's
//! `owner` label lists only visible systems. Graphit Code anonymises the same way, except that
//! it keeps hidden owners.
use super::{
    identity::{matches, normalise, resource_parts},
    resolve::{EXTERNAL_PREFIX, RESOURCE_PREFIX, SystemSummary, is_project_node},
    wire::{
        Edge, EdgeStatus, Endpoint, GRAPH_FORMAT, IMPACT_FORMAT, Impact, ImpactEntry, Kind,
        MeshDocument, MeshGraph, NodeType, SYSTEM_FORMAT, Scope, SystemDetail, SystemNode,
    },
};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

/// The default impact depth, and the range a requested depth is clamped to.
pub const DEFAULT_DEPTH: usize = 3;
pub const MAX_DEPTH: usize = 8;

/// Which consumer versions the graph draws edges from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VersionMode {
    /// Each system's default version only.
    Default,
    /// Every pushed version.
    All,
}

/// The stored resolution: the systems and their edges, both by id.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub systems: Vec<SystemSummary>,
    pub edges: Vec<Edge>,
}

/// How one caller sees the systems: the anonymous id of every system it may not read,
/// numbered in id order, and the resource and outside nodes a system it may read reaches.
struct Lens {
    hidden: HashMap<String, String>,
    /// Resource and outside nodes some visible system has an edge to: only these stay, so a
    /// node only hidden systems use does not reveal their infrastructure.
    shown: BTreeSet<String>,
}
impl Lens {
    /// The lens over `edges`, the edges the answer draws from.
    fn new<'a>(
        snapshot: &Snapshot,
        visible: &dyn Fn(&str) -> bool,
        edges: impl IntoIterator<Item = &'a Edge>,
    ) -> Self {
        let hidden: HashMap<String, String> = snapshot
            .systems
            .iter()
            .map(|s| s.id.as_str())
            .filter(|id| !visible(id))
            .enumerate()
            .map(|(n, id)| (id.to_owned(), format!("anon:{}", n + 1)))
            .collect();
        let shown = edges
            .into_iter()
            .filter(|e| !hidden.contains_key(&e.from.system))
            .filter_map(|e| e.to.as_ref().map(|to| to.system.clone()))
            .filter(|id| !is_project_node(id))
            .collect();
        Self { hidden, shown }
    }
    fn hides(&self, id: &str) -> bool {
        self.hidden.contains_key(id)
    }
    fn anonymous(id: &str) -> SystemNode {
        SystemNode {
            id: id.to_owned(),
            node: NodeType::Project,
            name: None,
            anonymous: true,
            version: None,
            versions: Vec::new(),
            aliases: Vec::new(),
            labels: BTreeMap::new(),
            interfaces: 0,
            dependencies: 0,
            updated_at: None,
        }
    }
    /// A system at its default version.
    fn node(&self, system: &SystemSummary) -> SystemNode {
        match self.hidden.get(&system.id) {
            Some(anonymous) => Self::anonymous(anonymous),
            None => SystemNode {
                id: system.id.clone(),
                node: NodeType::Project,
                name: Some(system.name.clone()),
                anonymous: false,
                version: Some(system.default_version.clone()),
                versions: system.versions.clone(),
                aliases: system.aliases.clone(),
                labels: BTreeMap::new(),
                interfaces: system.interfaces,
                dependencies: system.dependencies,
                updated_at: Some(system.generated_at.clone()),
            },
        }
    }
    fn endpoint(&self, endpoint: &Endpoint) -> Endpoint {
        match self.hidden.get(&endpoint.system) {
            Some(anonymous) => Endpoint {
                system: anonymous.clone(),
                version: String::new(),
            },
            None => endpoint.clone(),
        }
    }
    /// The edge as the caller sees it, or `None` when its consumer is hidden and its provider
    /// is hidden too: a hidden system, none, or a resource or outside node no visible system
    /// reaches.
    fn edge(&self, edge: &Edge) -> Option<Edge> {
        let from = self.hides(&edge.from.system);
        let to = edge.to.as_ref().is_some_and(|to| self.hides(&to.system));
        let to_unseen = edge.to.as_ref().is_none_or(|to| {
            self.hides(&to.system)
                || (!is_project_node(&to.system) && !self.shown.contains(&to.system))
        });
        if from && to_unseen {
            return None;
        }
        let touched = from || to;
        Some(Edge {
            id: edge.id.clone(),
            kind: edge.kind,
            identity: edge.identity.clone(),
            from: self.endpoint(&edge.from),
            to: edge.to.as_ref().map(|to| self.endpoint(to)),
            status: edge.status,
            origins: edge.origins.clone(),
            version: edge.version.clone(),
            target: if touched { None } else { edge.target.clone() },
            candidates: edge.candidates.iter().map(|c| self.endpoint(c)).collect(),
            evidence: if touched {
                Vec::new()
            } else {
                edge.evidence.clone()
            },
        })
    }
}

/// Graph order: by consumer endpoint, kind and identity (then id).
fn ordered<'a>(edges: impl Iterator<Item = &'a Edge>) -> Vec<&'a Edge> {
    let mut edges: Vec<&Edge> = edges.collect();
    edges.sort_by(|a, b| {
        (&a.from, a.kind, &a.identity, &a.id).cmp(&(&b.from, b.kind, &b.identity, &b.id))
    });
    edges
}

impl Snapshot {
    pub fn system(&self, id: &str) -> Option<&SystemSummary> {
        self.systems.iter().find(|s| s.id == id)
    }
    /// A system by id, or else by case-insensitive name.
    pub fn find(&self, project: &str) -> Option<&SystemSummary> {
        let lower = project.to_ascii_lowercase();
        self.systems
            .iter()
            .find(|s| s.id == project || s.name.to_ascii_lowercase() == lower)
    }
    fn defaults(&self) -> HashMap<&str, &str> {
        self.systems
            .iter()
            .map(|s| (s.id.as_str(), s.default_version.as_str()))
            .collect()
    }
    /// The edges out of every system's default version.
    fn default_edges(&self) -> impl Iterator<Item = &Edge> {
        let defaults = self.defaults();
        self.edges
            .iter()
            .filter(move |e| defaults.get(e.from.system.as_str()) == Some(&e.from.version.as_str()))
    }

    /// The resource and outside nodes `edges` reach, by id. A resource carries its `engine`,
    /// for a local one the system it belongs to (`local_to`) and the readable systems whose
    /// default version owns it (`owner`: an `owns` interface naming its server or a database on
    /// it, either way). An outside host is named by the host.
    fn synthetic(&self, lens: &Lens, edges: &[Edge]) -> Vec<SystemNode> {
        let mut nodes: BTreeMap<String, SystemNode> = BTreeMap::new();
        for edge in edges {
            let Some(to) = &edge.to else { continue };
            if nodes.contains_key(&to.system) {
                continue;
            }
            let (node, name, labels) = if let Some(rest) = to.system.strip_prefix(RESOURCE_PREFIX) {
                let (identity, local) = match rest.rsplit_once('@') {
                    Some((identity, system)) => (identity, Some(system)),
                    None => (rest, None),
                };
                let mut labels = BTreeMap::new();
                if let Some((engine, _, _)) = resource_parts(identity) {
                    labels.insert("engine".to_owned(), vec![engine.to_owned()]);
                }
                if let Some(system) = local {
                    labels.insert("local_to".to_owned(), vec![system.to_owned()]);
                }
                let owners: Vec<String> = self
                    .systems
                    .iter()
                    .filter(|s| !lens.hides(&s.id))
                    .filter(|s| {
                        s.owns.iter().any(|owned| {
                            matches(Kind::Resource, identity, owned)
                                || matches(Kind::Resource, owned, identity)
                        })
                    })
                    .map(|s| s.id.clone())
                    .collect();
                if !owners.is_empty() {
                    labels.insert("owner".to_owned(), owners);
                }
                (NodeType::Resource, identity.to_owned(), labels)
            } else if let Some(host) = to.system.strip_prefix(EXTERNAL_PREFIX) {
                (NodeType::External, host.to_owned(), BTreeMap::new())
            } else {
                continue;
            };
            nodes.insert(
                to.system.clone(),
                SystemNode {
                    id: to.system.clone(),
                    node,
                    name: Some(name),
                    anonymous: false,
                    version: None,
                    versions: Vec::new(),
                    aliases: Vec::new(),
                    labels,
                    interfaces: 0,
                    dependencies: 0,
                    updated_at: None,
                },
            );
        }
        nodes.into_values().collect()
    }

    /// The graph (`graphit.mesh.graph/v1`): every system once, at its default version, then
    /// every resource and outside node an edge reaches.
    pub fn graph(
        &self,
        visible: &dyn Fn(&str) -> bool,
        mode: VersionMode,
        kind: Option<Kind>,
    ) -> MeshGraph {
        let chosen: Vec<&Edge> = match mode {
            VersionMode::Default => self.default_edges().collect(),
            VersionMode::All => self.edges.iter().collect(),
        };
        let chosen = ordered(
            chosen
                .into_iter()
                .filter(|e| kind.is_none_or(|kind| e.kind == kind)),
        );
        let lens = Lens::new(self, visible, chosen.iter().copied());
        let edges: Vec<Edge> = chosen.into_iter().filter_map(|e| lens.edge(e)).collect();
        let named: BTreeSet<&str> = edges
            .iter()
            .flat_map(|e| {
                std::iter::once(e.from.system.as_str())
                    .chain(e.to.iter().map(|t| t.system.as_str()))
            })
            .collect();
        let mut systems: Vec<SystemNode> = self
            .systems
            .iter()
            .map(|s| lens.node(s))
            .filter(|node| !node.anonymous || named.contains(node.id.as_str()))
            .collect();
        systems.extend(self.synthetic(&lens, &edges));
        MeshGraph {
            format: GRAPH_FORMAT.into(),
            scope: Scope::Broker,
            systems,
            edges,
        }
    }

    /// One system version (`graphit.mesh.system/v1`): the system at that version, its document,
    /// the edges out of that version, and the edges into it from the other systems' default
    /// versions (those that bind this version, or name the system among their candidates).
    pub fn detail(
        &self,
        visible: &dyn Fn(&str) -> bool,
        system: &SystemSummary,
        document: MeshDocument,
    ) -> SystemDetail {
        let lens = Lens::new(self, visible, &self.edges);
        let here = Endpoint {
            system: system.id.clone(),
            version: document.version.clone(),
        };
        let inbound = ordered(self.default_edges().filter(|e| {
            e.from.system != here.system
                && (e.to.as_ref() == Some(&here)
                    || e.candidates.iter().any(|c| c.system == here.system))
        }));
        let outbound = ordered(self.edges.iter().filter(|e| e.from == here));
        SystemDetail {
            format: SYSTEM_FORMAT.into(),
            scope: Scope::Broker,
            system: SystemNode {
                id: system.id.clone(),
                node: NodeType::Project,
                name: Some(system.name.clone()),
                anonymous: false,
                version: Some(document.version.clone()),
                versions: system.versions.clone(),
                aliases: document.aliases.clone(),
                labels: BTreeMap::new(),
                interfaces: document.interfaces.len(),
                dependencies: document.dependencies.len(),
                updated_at: Some(document.generated_at.clone()),
            },
            inbound: inbound.into_iter().filter_map(|e| lens.edge(e)).collect(),
            outbound: outbound.into_iter().filter_map(|e| lens.edge(e)).collect(),
            document,
        }
    }

    /// The systems that break, directly or through others, if an interface of `origin`
    /// changes (`graphit.mesh.impact/v1`), breadth first against the edges' direction, by
    /// depth and then id. Depth 1 is the consumers of `kind` whose dependency matches
    /// `identity` either way (any interface of `kind` when it is empty); each further level
    /// follows every edge into a reached system, whatever its kind. Only edges out of default
    /// versions that bind a provider (`resolved`, `ambiguous` through any candidate, `drift`)
    /// count, and never one the origin consumes. `edges` holds every edge on a path.
    pub fn impact(
        &self,
        visible: &dyn Fn(&str) -> bool,
        origin: Endpoint,
        kind: Kind,
        identity: &str,
        depth: usize,
    ) -> Impact {
        let graph = ordered(self.default_edges());
        let lens = Lens::new(self, visible, graph.iter().copied());
        let edges: Vec<&Edge> = graph
            .iter()
            .copied()
            .filter(|e| {
                matches!(
                    e.status,
                    EdgeStatus::Resolved | EdgeStatus::Ambiguous | EdgeStatus::Drift
                )
            })
            .collect();
        let wanted = normalise(kind, identity);
        let reached = walk(&edges, &origin.system, depth, |edge| {
            edge.kind == kind
                && (identity.is_empty()
                    || matches(kind, &edge.identity, &wanted)
                    || matches(kind, &wanted, &edge.identity))
        });
        let mut found: Vec<(&SystemSummary, usize, Vec<String>)> = reached
            .into_iter()
            .filter_map(|(id, (hops, path))| Some((self.system(&id)?, hops, path)))
            .collect();
        found.sort_by(|a, b| (a.1, &a.0.id).cmp(&(b.1, &b.0.id)));
        let on_path: BTreeSet<&str> = found
            .iter()
            .flat_map(|(_, _, path)| path.iter().map(String::as_str))
            .collect();
        Impact {
            format: IMPACT_FORMAT.into(),
            scope: Scope::Broker,
            origin: lens.endpoint(&origin),
            kind,
            identity: identity.to_owned(),
            edges: graph
                .iter()
                .filter(|e| on_path.contains(e.id.as_str()))
                .filter_map(|e| lens.edge(e))
                .collect(),
            systems: found
                .into_iter()
                .map(|(system, hops, path)| ImpactEntry {
                    system: lens.node(system),
                    depth: hops,
                    path,
                })
                .collect(),
        }
    }
}

/// Whether `edge` reaches `system`, as its provider or one of its ambiguous candidates.
fn points_to(edge: &Edge, system: &str) -> bool {
    edge.to.as_ref().is_some_and(|to| to.system == system)
        || edge.candidates.iter().any(|c| c.system == system)
}

/// Breadth-first walk from `origin` against the edges' direction (provider to consumer): the
/// first hop over edges `first` admits, later hops over any edge, never over an edge the origin
/// consumes. Each reached system with its depth and the edge ids from the origin to it.
fn walk(
    edges: &[&Edge],
    origin: &str,
    max_depth: usize,
    first: impl Fn(&Edge) -> bool,
) -> BTreeMap<String, (usize, Vec<String>)> {
    let mut reached: BTreeMap<String, (usize, Vec<String>)> = BTreeMap::new();
    let mut queue: VecDeque<(String, usize, Vec<String>)> = VecDeque::new();
    for edge in edges {
        if points_to(edge, origin)
            && first(edge)
            && edge.from.system != origin
            && !reached.contains_key(&edge.from.system)
        {
            let path = vec![edge.id.clone()];
            reached.insert(edge.from.system.clone(), (1, path.clone()));
            queue.push_back((edge.from.system.clone(), 1, path));
        }
    }
    while let Some((current, depth, path)) = queue.pop_front() {
        if depth >= max_depth {
            continue;
        }
        for edge in edges {
            if points_to(edge, &current)
                && edge.from.system != origin
                && !reached.contains_key(&edge.from.system)
            {
                let mut next = path.clone();
                next.push(edge.id.clone());
                reached.insert(edge.from.system.clone(), (depth + 1, next.clone()));
                queue.push_back((edge.from.system.clone(), depth + 1, next));
            }
        }
    }
    reached
}
