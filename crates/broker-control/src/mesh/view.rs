//! The answers a caller reads, built from the last resolution. A system the caller may not read
//! (no `mesh:read` on its project) becomes an anonymous node `anon:<n>` with no name, version,
//! aliases or counts; its endpoints carry an empty version; edges touching it carry no evidence
//! and no `target`; edges between two hidden systems are dropped, and so is a hidden system no
//! remaining edge names. Graphit Code anonymises the same way.
use super::{
    identity::{matches, normalise},
    resolve::SystemSummary,
    wire::{
        Edge, EdgeStatus, Endpoint, GRAPH_FORMAT, IMPACT_FORMAT, Impact, ImpactEntry, Kind,
        MeshDocument, MeshGraph, SYSTEM_FORMAT, Scope, SystemDetail, SystemNode,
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
/// numbered in id order.
struct Lens {
    hidden: HashMap<String, String>,
}
impl Lens {
    fn new(snapshot: &Snapshot, visible: &dyn Fn(&str) -> bool) -> Self {
        let hidden = snapshot
            .systems
            .iter()
            .map(|s| s.id.as_str())
            .filter(|id| !visible(id))
            .enumerate()
            .map(|(n, id)| (id.to_owned(), format!("anon:{}", n + 1)))
            .collect();
        Self { hidden }
    }
    fn hides(&self, id: &str) -> bool {
        self.hidden.contains_key(id)
    }
    fn anonymous(id: &str) -> SystemNode {
        SystemNode {
            id: id.to_owned(),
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
    /// The edge as the caller sees it, or `None` when both its ends are hidden (an edge with no
    /// provider counts as hidden at that end).
    fn edge(&self, edge: &Edge) -> Option<Edge> {
        let from = self.hides(&edge.from.system);
        let to = edge.to.as_ref().is_some_and(|to| self.hides(&to.system));
        if from && (to || edge.to.is_none()) {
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

    /// The graph (`graphit.mesh.graph/v1`): every system once, at its default version.
    pub fn graph(
        &self,
        visible: &dyn Fn(&str) -> bool,
        mode: VersionMode,
        kind: Option<Kind>,
    ) -> MeshGraph {
        let lens = Lens::new(self, visible);
        let chosen: Vec<&Edge> = match mode {
            VersionMode::Default => self.default_edges().collect(),
            VersionMode::All => self.edges.iter().collect(),
        };
        let edges: Vec<Edge> = ordered(
            chosen
                .into_iter()
                .filter(|e| kind.is_none_or(|kind| e.kind == kind)),
        )
        .into_iter()
        .filter_map(|e| lens.edge(e))
        .collect();
        let named: BTreeSet<&str> = edges
            .iter()
            .flat_map(|e| {
                std::iter::once(e.from.system.as_str())
                    .chain(e.to.iter().map(|t| t.system.as_str()))
            })
            .collect();
        let systems = self
            .systems
            .iter()
            .map(|s| lens.node(s))
            .filter(|node| !node.anonymous || named.contains(node.id.as_str()))
            .collect();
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
        let lens = Lens::new(self, visible);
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
    /// changes (`graphit.mesh.impact/v1`), breadth first. Depth 1 is the consumers of `kind`
    /// whose dependency matches `identity` (any interface of `kind` when it is empty); each
    /// further level follows every edge into a reached system. Only edges out of default
    /// versions that bind a provider (`resolved`, `ambiguous`, `drift`) count.
    pub fn impact(
        &self,
        visible: &dyn Fn(&str) -> bool,
        origin: Endpoint,
        kind: Kind,
        identity: &str,
        depth: usize,
    ) -> Impact {
        let lens = Lens::new(self, visible);
        let edges = ordered(self.default_edges().filter(|e| {
            matches!(
                e.status,
                EdgeStatus::Resolved | EdgeStatus::Ambiguous | EdgeStatus::Drift
            )
        }));
        let points_to = |edge: &Edge, system: &str| {
            edge.to.as_ref().is_some_and(|to| to.system == system)
                || edge.candidates.iter().any(|c| c.system == system)
        };
        let wanted = normalise(kind, identity);
        let mut seen = BTreeSet::from([origin.system.clone()]);
        let mut queue: VecDeque<(String, usize, Vec<String>)> = VecDeque::new();
        for edge in &edges {
            let direct = points_to(edge, &origin.system)
                && edge.kind == kind
                && (identity.is_empty() || matches(kind, &edge.identity, &wanted));
            if direct && seen.insert(edge.from.system.clone()) {
                queue.push_back((edge.from.system.clone(), 1, vec![edge.id.clone()]));
            }
        }
        let mut systems = Vec::new();
        while let Some((current, hops, path)) = queue.pop_front() {
            if hops < depth {
                for edge in &edges {
                    if points_to(edge, &current) && seen.insert(edge.from.system.clone()) {
                        let mut next = path.clone();
                        next.push(edge.id.clone());
                        queue.push_back((edge.from.system.clone(), hops + 1, next));
                    }
                }
            }
            if let Some(system) = self.system(&current) {
                systems.push(ImpactEntry {
                    system: lens.node(system),
                    depth: hops,
                    path,
                });
            }
        }
        Impact {
            format: IMPACT_FORMAT.into(),
            scope: Scope::Broker,
            origin: lens.endpoint(&origin),
            kind,
            identity: identity.to_owned(),
            systems,
        }
    }
}
