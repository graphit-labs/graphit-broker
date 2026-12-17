//! The answers a caller reads, built from the last resolution. A project the caller may not
//! read (no `mesh:read` on it) becomes an anonymous node `anon:<n>` with no name, description,
//! version, aliases or counts (it keeps `mapped`); its endpoints carry an empty version; edges
//! touching it carry no evidence and no note; edges between two hidden systems are dropped, and
//! so is a hidden system no remaining edge names. Hidden systems are numbered in id order, the
//! systems with a document first, then the unmapped projects the answer's edges point at.
//!
//! Resource and outside nodes are never hidden, but one stays only while a visible system
//! reaches it: a hidden system's edge to any other is dropped, a resource's `owner` label lists
//! only visible systems, and an outside system takes its name, aliases and note from the
//! visible systems that register it. An unmapped project the Hub catalogue lists is a project
//! like any other, so grants decide; one the Broker does not know at all has no grants, so it
//! is treated like a resource: shown, with the name a visible consumer wrote for it, only while
//! a visible system points at it. Graphit Code anonymises the same way, except that it keeps
//! hidden owners and reads names and registrations from every system.
use super::{
    history::RevisionRef,
    identity::{matches, normalise, resource_parts},
    resolve::{EXTERNAL_PREFIX, RESOURCE_PREFIX, SystemSummary, is_project_node},
    wire::{
        Edge, Endpoint, External, GRAPH_FORMAT, IMPACT_FORMAT, Impact, ImpactEntry, Kind,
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

/// A resolution, the stored one or one of the past: the systems and their edges, both by id.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub systems: Vec<SystemSummary>,
    pub edges: Vec<Edge>,
    /// The moment a past resolution is of.
    pub as_of: Option<String>,
}

fn blank(id: String, node: NodeType) -> SystemNode {
    SystemNode {
        id,
        node,
        name: None,
        description: None,
        anonymous: false,
        version: None,
        versions: Vec::new(),
        aliases: Vec::new(),
        labels: BTreeMap::new(),
        interfaces: 0,
        dependencies: 0,
        updated_at: None,
        mapped: true,
    }
}

/// How one caller sees the systems.
struct Lens {
    /// The anonymous id of every project the caller may not read.
    hidden: HashMap<String, String>,
    /// The unmapped projects among `hidden`, by anonymous id.
    hidden_unmapped: BTreeMap<String, String>,
    /// Unmapped projects the catalogue does not list: shown like resources.
    unknown: BTreeSet<String>,
    /// Resource, outside and unknown project nodes some visible system has an edge to: only
    /// these stay, so a node only hidden systems use does not reveal their infrastructure.
    shown: BTreeSet<String>,
}
impl Lens {
    /// The lens over `edges`, the edges the answer draws from.
    fn new<'a>(
        snapshot: &Snapshot,
        visible: &dyn Fn(&str) -> bool,
        edges: impl IntoIterator<Item = &'a Edge>,
    ) -> Self {
        let edges: Vec<&Edge> = edges.into_iter().collect();
        let listed = snapshot.unmapped();
        let unmapped: BTreeSet<&str> = edges
            .iter()
            .filter_map(|e| e.to.as_ref().map(|to| to.system.as_str()))
            .filter(|id| is_project_node(id) && snapshot.system(id).is_none())
            .collect();
        let unknown: BTreeSet<String> = unmapped
            .iter()
            .filter(|id| !listed.contains_key(**id))
            .map(|id| (*id).to_owned())
            .collect();
        let mut hidden = HashMap::new();
        let mut hidden_unmapped = BTreeMap::new();
        let candidates = snapshot
            .systems
            .iter()
            .map(|s| (s.id.as_str(), false))
            .chain(
                unmapped
                    .iter()
                    .filter(|id| listed.contains_key(**id))
                    .map(|id| (*id, true)),
            );
        for (id, is_unmapped) in candidates {
            if visible(id) {
                continue;
            }
            let anonymous = format!("anon:{}", hidden.len() + 1);
            if is_unmapped {
                hidden_unmapped.insert(anonymous.clone(), id.to_owned());
            }
            hidden.insert(id.to_owned(), anonymous);
        }
        let shown = edges
            .iter()
            .filter(|e| !hidden.contains_key(&e.from.system))
            .filter_map(|e| e.to.as_ref().map(|to| to.system.clone()))
            .filter(|id| !is_project_node(id) || unknown.contains(id))
            .collect();
        Self {
            hidden,
            hidden_unmapped,
            unknown,
            shown,
        }
    }
    fn hides(&self, id: &str) -> bool {
        self.hidden.contains_key(id)
    }
    /// Whether a node is kept only while a visible system reaches it.
    fn reached_only(&self, id: &str) -> bool {
        !is_project_node(id) || self.unknown.contains(id)
    }
    fn anonymous(id: &str, mapped: bool) -> SystemNode {
        SystemNode {
            anonymous: true,
            mapped,
            ..blank(id.to_owned(), NodeType::Project)
        }
    }
    /// A system at its default version.
    fn node(&self, system: &SystemSummary) -> SystemNode {
        match self.hidden.get(&system.id) {
            Some(anonymous) => Self::anonymous(anonymous, true),
            None => SystemNode {
                id: system.id.clone(),
                node: NodeType::Project,
                name: Some(system.name.clone()),
                description: system.description.clone(),
                anonymous: false,
                version: Some(system.default_version.clone()),
                versions: system.versions.clone(),
                aliases: system.aliases.clone(),
                labels: BTreeMap::new(),
                interfaces: system.interfaces,
                dependencies: system.dependencies,
                updated_at: Some(system.generated_at.clone()),
                mapped: true,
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
    /// is hidden too: a hidden system, none, or a node no visible system reaches.
    fn edge(&self, edge: &Edge) -> Option<Edge> {
        let from = self.hides(&edge.from.system);
        let to = edge.to.as_ref().is_some_and(|to| self.hides(&to.system));
        let to_unseen = edge.to.as_ref().is_none_or(|to| {
            self.hides(&to.system)
                || (self.reached_only(&to.system) && !self.shown.contains(&to.system))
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
            evidence: if touched {
                Vec::new()
            } else {
                edge.evidence.clone()
            },
            note: if touched { None } else { edge.note.clone() },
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
    /// The projects edges point at that have no document here and that the Hub catalogue
    /// lists, with their Hub names.
    fn unmapped(&self) -> BTreeMap<&str, &str> {
        self.systems
            .iter()
            .flat_map(|s| s.unmapped.iter())
            .filter_map(|(id, name)| Some((id.as_str(), name.as_deref()?)))
            .collect()
    }
    /// Every project whose visibility grants decide: the systems, then the unmapped projects
    /// the Hub catalogue lists.
    pub fn projects(&self) -> Vec<&str> {
        let mut ids: Vec<&str> = self.systems.iter().map(|s| s.id.as_str()).collect();
        ids.extend(self.unmapped().into_keys());
        ids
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

    /// Outside systems as the visible systems' default versions register them, merged by id:
    /// the first registration's name and note, every alias once, sorted.
    fn externals(&self, lens: &Lens) -> BTreeMap<&str, External> {
        let mut externals: BTreeMap<&str, External> = BTreeMap::new();
        for system in self.systems.iter().filter(|s| !lens.hides(&s.id)) {
            for external in &system.externals {
                let merged = externals
                    .entry(external.id.as_str())
                    .or_insert_with(|| External {
                        aliases: Vec::new(),
                        ..external.clone()
                    });
                for alias in &external.aliases {
                    if !merged.aliases.contains(alias) {
                        merged.aliases.push(alias.clone());
                    }
                }
                merged.aliases.sort();
            }
        }
        externals
    }

    /// The name a visible consumer wrote for `project`: the first in id order among the
    /// default versions, or every version in name order when the graph shows them all.
    fn hint(&self, lens: &Lens, mode: VersionMode, project: &str) -> Option<String> {
        self.systems
            .iter()
            .filter(|s| !lens.hides(&s.id))
            .flat_map(|s| {
                s.hints
                    .iter()
                    .filter(move |h| mode == VersionMode::All || h.version == s.default_version)
            })
            .find(|h| h.project == project)
            .map(|h| h.name.clone())
    }

    /// The nodes `edges` reach that are not systems with a document, by id. A resource carries
    /// its `engine`, for a local one the system it belongs to (`local_to`) and the readable
    /// systems whose default version owns it (`owner`: an `owns` interface naming its server or
    /// a database on it, either way). An outside system is named as registered, else by its
    /// id. An unmapped project (`mapped: false`) is named as a visible consumer wrote it, else
    /// by its Hub name.
    fn synthetic(&self, lens: &Lens, mode: VersionMode, edges: &[Edge]) -> Vec<SystemNode> {
        let externals = self.externals(lens);
        let listed = self.unmapped();
        let mut nodes: BTreeMap<String, SystemNode> = BTreeMap::new();
        for edge in edges {
            let Some(to) = &edge.to else { continue };
            // Hidden unmapped projects sort by their own id, as Graphit Code keeps them.
            let key = lens
                .hidden_unmapped
                .get(&to.system)
                .unwrap_or(&to.system)
                .clone();
            if nodes.contains_key(&key) || self.system(&to.system).is_some() {
                continue;
            }
            let node = if let Some(rest) = to.system.strip_prefix(RESOURCE_PREFIX) {
                let (identity, local) = match rest.rsplit_once('@') {
                    Some((identity, system)) => (identity, Some(system)),
                    None => (rest, None),
                };
                let mut node = blank(to.system.clone(), NodeType::Resource);
                node.name = Some(identity.to_owned());
                if let Some((engine, _, _)) = resource_parts(identity) {
                    node.labels
                        .insert("engine".to_owned(), vec![engine.to_owned()]);
                }
                if let Some(system) = local {
                    node.labels
                        .insert("local_to".to_owned(), vec![system.to_owned()]);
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
                    node.labels.insert("owner".to_owned(), owners);
                }
                node
            } else if let Some(id) = to.system.strip_prefix(EXTERNAL_PREFIX) {
                let mut node = blank(to.system.clone(), NodeType::External);
                match externals.get(id) {
                    Some(external) => {
                        node.name = Some(external.name.clone());
                        node.aliases = external.aliases.clone();
                        node.description = external.note.clone();
                    }
                    None => node.name = Some(id.to_owned()),
                }
                node
            } else if lens.hidden_unmapped.contains_key(&to.system) {
                Lens::anonymous(&to.system, false)
            } else if lens
                .hidden
                .values()
                .any(|anonymous| *anonymous == to.system)
            {
                continue; // A hidden system with a document: drawn with the systems.
            } else {
                let mut node = blank(to.system.clone(), NodeType::Project);
                node.mapped = false;
                node.name = self
                    .hint(lens, mode, &to.system)
                    .or_else(|| listed.get(to.system.as_str()).map(|n| (*n).to_owned()));
                node
            };
            nodes.insert(key, node);
        }
        nodes.into_values().collect()
    }

    /// The graph (`graphit.mesh.graph/v2`): every system with a document once, at its default
    /// version, then every resource, outside system and unmapped project an edge reaches.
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
        systems.extend(self.synthetic(&lens, mode, &edges));
        MeshGraph {
            format: GRAPH_FORMAT.into(),
            scope: Scope::Broker,
            as_of: self.as_of.clone(),
            systems,
            edges,
        }
    }

    /// One system version (`graphit.mesh.system/v2`): the system at that version, its document,
    /// the edges out of that version, and the edges into it from the other systems' default
    /// versions.
    pub fn detail(
        &self,
        visible: &dyn Fn(&str) -> bool,
        system: &SystemSummary,
        document: MeshDocument,
        revision: Option<RevisionRef>,
    ) -> SystemDetail {
        let lens = Lens::new(self, visible, &self.edges);
        let here = Endpoint {
            system: system.id.clone(),
            version: document.version.clone(),
        };
        let inbound = ordered(
            self.default_edges()
                .filter(|e| e.from.system != here.system && e.to.as_ref() == Some(&here)),
        );
        let outbound = ordered(self.edges.iter().filter(|e| e.from == here));
        SystemDetail {
            format: SYSTEM_FORMAT.into(),
            scope: Scope::Broker,
            as_of: self.as_of.clone(),
            system: SystemNode {
                id: system.id.clone(),
                node: NodeType::Project,
                name: Some(system.name.clone()),
                description: document.description.clone(),
                anonymous: false,
                version: Some(document.version.clone()),
                versions: system.versions.clone(),
                aliases: document.aliases.clone(),
                labels: BTreeMap::new(),
                interfaces: document.interfaces.len(),
                dependencies: document.dependencies.len(),
                updated_at: Some(document.generated_at.clone()),
                mapped: true,
            },
            revision,
            inbound: inbound.into_iter().filter_map(|e| lens.edge(e)).collect(),
            outbound: outbound.into_iter().filter_map(|e| lens.edge(e)).collect(),
            document,
        }
    }

    /// The systems that break, directly or through others, if an interface of `origin`
    /// changes (`graphit.mesh.impact/v2`), breadth first against the edges' direction, by
    /// depth and then id. Depth 1 is the consumers of `kind` whose dependency matches
    /// `identity` either way (any interface of `kind` when it is empty); each further level
    /// follows every edge into a reached system, whatever its kind. Every edge out of a default
    /// version that points at a system counts, whatever its status (a drifted provider is still
    /// the one the consumer calls), never one the origin consumes. `edges` holds every edge on
    /// a path.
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
        let wanted = normalise(kind, identity);
        let reached = walk(&graph, &origin.system, depth, |edge| {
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
            as_of: self.as_of.clone(),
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

/// Whether `edge` points at `system`, whatever its status.
fn points_to(edge: &Edge, system: &str) -> bool {
    edge.to.as_ref().is_some_and(|to| to.system == system)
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
