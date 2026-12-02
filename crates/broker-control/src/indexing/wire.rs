//! The worker job API wire types. Graphit Code mirrors them; neither side shares a crate.
//!
//! Every body is JSON. Requests refuse unknown members; responses add members only with a
//! new API version.
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// `PUT /v1/indexing/workers/{worker_id}`: register the worker or refresh its heartbeat.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerRegistration {
    pub hostname: String,
    pub code_version: String,
    pub capacity: u32,
    pub active_jobs: u32,
    /// Public key fingerprints only; never key material.
    #[serde(default)]
    pub ssh_public_keys: Vec<SshPublicKey>,
    #[serde(default)]
    pub last_error_code: Option<String>,
    /// Git hosts this worker can reach; it leases only jobs of repositories on them. Empty
    /// means every host.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// The SCIP sandbox this worker runs (`gvisor` or `rootless`); absent when it has none.
    /// Only workers with a sandbox lease `index` jobs of repositories with SCIP on.
    #[serde(default)]
    pub scip_sandbox: Option<String>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SshPublicKey {
    #[serde(rename = "type")]
    pub key_type: String,
    pub fingerprint: String,
    #[serde(default)]
    pub comment: String,
}

/// `POST /v1/indexing/jobs/lease`: a long poll; `204` means no job before `wait_ms`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LeaseRequest {
    pub worker_id: String,
    pub kinds: Vec<String>,
    /// At most 25 000.
    #[serde(default)]
    pub wait_ms: u64,
}

/// A leased job: everything the worker needs, with no further Broker reads.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct LeasedJob {
    pub job: JobLease,
    pub repository: LeasedRepository,
    pub branch: Option<String>,
    pub commit: Option<String>,
    pub project: Option<LeasedProject>,
    pub publication: Option<Publication>,
    /// The job token: absent for `probe` and `scan`.
    pub token: Option<String>,
    /// `gc` only: unpublished snapshots whose payloads the worker deletes, unless a catalogue
    /// lists them again.
    #[serde(default)]
    pub purge: Vec<Snapshot>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct JobLease {
    pub id: String,
    /// `probe`, `scan`, `index`, `retire`, `prune` or `gc`.
    pub kind: String,
    /// The fencing token every heartbeat and completion repeats.
    pub attempt: i64,
    /// RFC 3339.
    pub lease_expires_at: String,
    /// RFC 3339; the job token expires then.
    pub deadline: String,
    pub lease_ttl_ms: u64,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct LeasedRepository {
    pub id: String,
    pub url: String,
    pub provider: String,
    pub default_branch: Option<String>,
    pub branches: BranchFilters,
    /// Check out submodules on the repository's own host, with the same credentials.
    pub submodules: bool,
    /// Fetch without blobs (`--filter=blob:none`); checkouts fetch the blobs they need.
    pub partial_clone: bool,
}
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BranchFilters {
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
    #[serde(default = "default_max_branches")]
    pub max: u32,
}
pub(crate) fn default_max_branches() -> u32 {
    100
}
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct LeasedProject {
    pub id: String,
    pub name: String,
    pub is_default_branch: bool,
}
/// Where and as what the worker publishes an `index` job; for `retire` and `prune`, which
/// artifact they change (their `version` is empty).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Publication {
    /// The Broker origin the job token is valid for.
    pub provider_endpoint: String,
    /// `branch/<branch>`, with components the Hub refuses encoded.
    pub artifact_id: String,
    /// `<sha12>`, or `<sha12>-N` for a forced rebuild.
    pub version: String,
    pub name: String,
    pub description: String,
    pub tags: Vec<String>,
    pub author: String,
    pub retain: u32,
    pub publish: bool,
    /// Index with SCIP in the worker's sandbox.
    pub scip: bool,
    /// `branch/default` when the branch is the repository's default branch: index jobs copy
    /// the snapshot there, retire and prune change it too.
    pub alias: Option<String>,
}

/// `POST /v1/indexing/jobs/{id}/heartbeat`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HeartbeatRequest {
    pub worker_id: String,
    pub attempt: i64,
    #[serde(default)]
    pub progress: Option<String>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HeartbeatResponse {
    pub lease_expires_at: String,
}

/// `POST /v1/indexing/jobs/{id}/complete`.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteRequest {
    pub worker_id: String,
    pub attempt: i64,
    /// `succeeded`, `failed` or `superseded`.
    pub outcome: String,
    #[serde(default)]
    pub error_code: Option<String>,
    #[serde(default)]
    pub error_message: Option<String>,
    /// At most 64 KiB, already redacted by the worker.
    #[serde(default)]
    pub log_tail: Option<String>,
    /// Per kind: see [`ProbeResult`], [`ScanResult`] and [`IndexResult`].
    #[serde(default)]
    pub result: Option<Value>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Marker {
    pub id: String,
    #[serde(default)]
    pub name: Option<String>,
    pub ephemeral: bool,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProbeResult {
    pub default_branch: Option<String>,
    pub marker: Option<Marker>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ScanResult {
    pub default_branch: Option<String>,
    pub branches: Vec<ScannedBranch>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ScannedBranch {
    pub name: String,
    pub sha: String,
    pub marker: Option<Marker>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct IndexResult {
    /// `indexed`, `no_marker`, `ephemeral` or `project_mismatch`.
    pub branch_status: String,
    /// `vectors` when Knowledge was embedded through the Broker, `none` when the Broker
    /// serves no embeddings (the snapshot is lexical only).
    #[serde(default)]
    pub embeddings: Option<String>,
    #[serde(default)]
    pub publications: Vec<PublicationResult>,
    /// Versions retention unpublished after the publication.
    #[serde(default)]
    pub unpublished: Vec<Unpublished>,
    /// Why retention did not run; the Broker then queues a `prune` job.
    #[serde(default)]
    pub prune_error: Option<String>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PublicationResult {
    /// `knowledge` or `ast`.
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub id: String,
    pub version: String,
    #[serde(default)]
    pub sha256: Option<String>,
    /// `published`, or `latest` when the snapshot already existed and only `latest` moved.
    pub status: String,
}
/// `retire` and `prune`: what was taken out of the catalogue.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct RetireResult {
    #[serde(default)]
    pub unpublished: Vec<Unpublished>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Unpublished {
    /// `knowledge` or `ast`.
    #[serde(rename = "type")]
    pub artifact_type: String,
    /// `branch/<branch>` or the alias.
    pub id: String,
    pub version: String,
}
/// One snapshot of a branch artifact: what a `gc` job purges.
#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct Snapshot {
    /// `knowledge` or `ast`.
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub id: String,
    pub version: String,
}
/// `gc`: payloads deleted, and snapshots a catalogue lists again (they are kept).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct GcResult {
    #[serde(default)]
    pub purged: Vec<Snapshot>,
    #[serde(default)]
    pub kept: Vec<Snapshot>,
}

/// Error codes that fail a job at once instead of retrying.
pub const PERMANENT_ERRORS: &[&str] = &[
    "host_key_unknown",
    "host_key_changed",
    "git_auth_failed",
    "ssh_key_permissions",
    "repository_not_found",
    "invalid_url",
    "marker_invalid",
    "unsupported_kind",
    "tls_failed",
];
