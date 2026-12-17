//! The mesh wire shapes (`graphit.mesh/v2` and the graph, system and impact answers).
//!
//! Graphit Code mirrors these structs field for field; there is no shared crate. Fields are
//! snake_case and unknown fields are refused.
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const DOCUMENT_FORMAT: &str = "graphit.mesh/v2";
pub const GRAPH_FORMAT: &str = "graphit.mesh.graph/v2";
pub const SYSTEM_FORMAT: &str = "graphit.mesh.system/v2";
pub const IMPACT_FORMAT: &str = "graphit.mesh.impact/v2";
/// At most this many evidence locations are kept per item or edge.
pub const MAX_EVIDENCE: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Http,
    Grpc,
    Graphql,
    Topic,
    Package,
    /// A table or view in a SQL schema.
    Database,
    /// Infrastructure a system connects to: a database server, cache, search engine, object
    /// store or message broker, named `engine://host[/name]`.
    Resource,
}
impl Kind {
    pub const ALL: [Kind; 7] = [
        Kind::Http,
        Kind::Grpc,
        Kind::Graphql,
        Kind::Topic,
        Kind::Package,
        Kind::Database,
        Kind::Resource,
    ];
    pub const fn as_str(self) -> &'static str {
        match self {
            Kind::Http => "http",
            Kind::Grpc => "grpc",
            Kind::Graphql => "graphql",
            Kind::Topic => "topic",
            Kind::Package => "package",
            Kind::Database => "database",
            Kind::Resource => "resource",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == text)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    // Interfaces.
    Serves,
    Publishes,
    Owns,
    Exports,
    // Dependencies.
    Calls,
    Subscribes,
    Links,
    Reads,
    Writes,
    /// Connects to a resource.
    Uses,
}
impl Role {
    /// Whether the role describes something a system provides.
    pub const fn provides(self) -> bool {
        matches!(
            self,
            Role::Serves | Role::Publishes | Role::Owns | Role::Exports
        )
    }
}

/// Who recorded an entry of a system's `.graphit/mesh.yaml`.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// An agent, while writing, editing or reading the code.
    #[default]
    Agent,
    /// A person, through Graphit Code's UI or CLI.
    Person,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub path: String,
    pub start_line: u32,
    pub end_line: u32,
}

/// The system a dependency points at: a project (by id, with its name as written when the entry
/// was recorded) or an outside system the document registers in `externals`. Exactly one of
/// `project` and `external` is set.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    /// The project's name when the entry was recorded: for reading, never for matching.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// An outside system's id (`stripe` for the node `external:stripe`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external: Option<String>,
    /// A provider version (branch) to bind to instead of its default one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}
impl Target {
    /// The graph node the target names: a project id or `external:<id>`.
    pub fn node(&self) -> Option<String> {
        match (&self.project, &self.external) {
            (Some(project), None) => Some(project.clone()),
            (None, Some(external)) => {
                Some(format!("{}{external}", super::resolve::EXTERNAL_PREFIX))
            }
            _ => None,
        }
    }
}

/// A system outside Graphit that systems use: a SaaS API, a partner or a legacy system.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct External {
    /// Lower-case slug: the node is `external:<id>`.
    pub id: String,
    pub name: String,
    /// Host names and other names it goes by (`api.stripe.com`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Item {
    pub kind: Kind,
    pub identity: String,
    pub role: Role,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Target>,
    #[serde(default)]
    pub origin: Origin,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectRef {
    pub id: String,
    pub name: String,
}

/// What one project version provides and consumes, as its committed `.graphit/mesh.yaml`
/// records it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshDocument {
    pub format: String,
    pub project: ProjectRef,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    pub generated_at: String,
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub externals: Vec<External>,
    #[serde(default)]
    pub interfaces: Vec<Item>,
    #[serde(default)]
    pub dependencies: Vec<Item>,
}
impl MeshDocument {
    /// Whether both record the same mesh, whatever commit and time each was read at.
    pub fn same_mesh(&self, other: &Self) -> bool {
        self.description == other.description
            && self.aliases == other.aliases
            && self.externals == other.externals
            && self.interfaces == other.interfaces
            && self.dependencies == other.dependencies
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeStatus {
    /// The target provides what the dependency uses.
    Resolved,
    /// The target's mesh does not list what the dependency uses: one side is out of date.
    Drift,
    /// The target is a system outside Graphit.
    External,
    /// The target's mesh is not on the Broker, or the entry names no target.
    Unresolved,
}
impl EdgeStatus {
    pub const ALL: [EdgeStatus; 4] = [
        EdgeStatus::Resolved,
        EdgeStatus::Drift,
        EdgeStatus::External,
        EdgeStatus::Unresolved,
    ];
    pub const fn as_str(self) -> &'static str {
        match self {
            EdgeStatus::Resolved => "resolved",
            EdgeStatus::Drift => "drift",
            EdgeStatus::External => "external",
            EdgeStatus::Unresolved => "unresolved",
        }
    }
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|status| status.as_str() == text)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub system: String,
    pub version: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edge {
    pub id: String,
    pub kind: Kind,
    pub identity: String,
    pub from: Endpoint,
    pub to: Option<Endpoint>,
    pub status: EdgeStatus,
    pub origins: Vec<Origin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// What a graph node stands for.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum NodeType {
    /// A project.
    #[default]
    Project,
    /// A resource systems connect to (`resource:<engine>://<host>`, or
    /// `resource:<identity>@<system>` when the host is local or a placeholder).
    Resource,
    /// A system outside Graphit (`external:<id>`).
    External,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemNode {
    pub id: String,
    #[serde(default)]
    pub node: NodeType,
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub anonymous: bool,
    pub version: Option<String>,
    #[serde(default)]
    pub versions: Vec<String>,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, Vec<String>>,
    pub interfaces: usize,
    pub dependencies: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    /// For a project: whether its mesh is on the Broker. A project only others point at is
    /// drawn from their entries, without interfaces or versions.
    #[serde(default = "mapped")]
    pub mapped: bool,
}
fn mapped() -> bool {
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Local,
    Broker,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshGraph {
    pub format: String,
    pub scope: Scope,
    /// The moment in the past this answers for; absent: the latest mesh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of: Option<String>,
    pub systems: Vec<SystemNode>,
    pub edges: Vec<Edge>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemDetail {
    pub format: String,
    pub scope: Scope,
    /// The moment in the past this answers for; absent: the latest mesh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of: Option<String>,
    pub system: SystemNode,
    /// The revision `document` is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<super::history::RevisionRef>,
    pub document: MeshDocument,
    pub inbound: Vec<Edge>,
    pub outbound: Vec<Edge>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImpactEntry {
    pub system: SystemNode,
    pub depth: usize,
    /// Edge ids from the changed interface to this system.
    pub path: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Impact {
    pub format: String,
    pub scope: Scope,
    /// The moment in the past this answers for; absent: the latest mesh.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of: Option<String>,
    pub origin: Endpoint,
    pub kind: Kind,
    pub identity: String,
    pub systems: Vec<ImpactEntry>,
    /// Every edge on a path, with the consumer's evidence: where each consumer uses it.
    #[serde(default)]
    pub edges: Vec<Edge>,
}
