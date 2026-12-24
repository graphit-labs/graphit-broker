//! Closed SQL schema. This module performs no I/O or authorization.
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dialect {
    Sqlite,
    Postgres,
    Mysql,
}

/// Data describing the current format; successful validation grants no authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SchemaVersion;
impl SchemaVersion {
    pub const FORMAT: &'static str = "rust-broker-v1";
    pub const EPOCH: i64 = 2;
    pub fn validate(format: &str, epoch: i64) -> Result<Self, SchemaMismatch> {
        if format == Self::FORMAT && epoch == Self::EPOCH {
            Ok(Self)
        } else {
            Err(SchemaMismatch)
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SchemaMismatch;
impl fmt::Display for SchemaMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unsupported broker database schema; recreate the database")
    }
}
impl std::error::Error for SchemaMismatch {}

mod model;
use CheckCondition::{EqualOne, Positive};
use ColumnType::{BigInt, Blob, LargeText, SmallInt, Text, Varchar};
pub use model::{
    CheckCondition, ColumnDefault, ColumnDefinition, ColumnType, ForeignKeyDefinition,
    IndexDefinition, PrimaryKeyDefinition, TableDefinition,
};

const fn column(name: &'static str, kind: ColumnType, not_null: bool) -> ColumnDefinition {
    ColumnDefinition::new(name, kind, not_null)
}
const fn primary(columns: &'static [&'static str], inline: bool) -> PrimaryKeyDefinition {
    PrimaryKeyDefinition::new(columns, inline)
}
const fn foreign(
    column: &'static str,
    target: Table,
    target_column: &'static str,
) -> ForeignKeyDefinition {
    ForeignKeyDefinition::new(column, target, target_column)
}
const fn index(name: &'static str, columns: &'static [&'static str]) -> IndexDefinition {
    IndexDefinition::new(name, columns)
}

macro_rules! tables {
    ($( $variant:ident => ($name:literal, [$($column:expr),+ $(,)?], $primary:expr, [$($foreign:expr),* $(,)?] $(, [$($index:expr),* $(,)?])?) ),+ $(,)?) => {
        /// Fixed inventory. External identifiers cannot select or construct SQL.
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum Table { $( $variant ),+ }
        pub const TABLES: &[Table] = &[$( Table::$variant ),+];
        impl Table {
            pub const fn definition(self) -> &'static TableDefinition {
                match self { $( Self::$variant => {
                    const DEFINITION: TableDefinition = TableDefinition::new($name, &[$($column),+], $primary, &[$($foreign),*], &[$($($index),*)?]);
                    &DEFINITION
                } ),+ }
            }
            pub const fn name(self) -> &'static str { self.definition().name() }
            pub fn create_statement(self, dialect: Dialect) -> String { self.definition().render(dialect) }
            /// The table, then its secondary indexes where the dialect creates them separately.
            pub fn statements(self, dialect: Dialect) -> Vec<String> {
                let mut statements = vec![self.create_statement(dialect)];
                statements.extend(self.definition().index_statements(dialect));
                statements
            }
        }
    };
}

tables! {
    SchemaMeta => ("schema_meta", [
        column("id", SmallInt, false).with_check(EqualOne),
        column("format", Varchar(64), true),
        column("epoch", BigInt, true).with_check(Positive)
    ], primary(&["id"], true), []),
    Roles => ("roles", [column("name", Varchar(128), false), column("created_at", BigInt, true)], primary(&["name"], true), []),
    RolePermissions => ("role_permissions", [column("role", Varchar(128), true), column("action", Varchar(128), true)], primary(&["role", "action"], false), [foreign("role", Table::Roles, "name")]),
    RoleAssignments => ("role_assignments", [column("subject", Varchar(512), true), column("role", Varchar(128), true), column("created_at", BigInt, true)], primary(&["subject", "role"], false), [foreign("role", Table::Roles, "name")]),
    AdminSessions => ("admin_sessions", [
        column("token_hash", Varchar(64), false), column("subject", Varchar(512), true), column("name", Varchar(512), true), column("email", Varchar(512), true), column("csrf_token", Varchar(128), true), column("expires_at", BigInt, true), column("created_at", BigInt, true)
    ], primary(&["token_hash"], true), []),
    AdminSessionPrincipals => ("admin_session_principals", [
        column("token_hash", Varchar(64), false), column("issuer", Varchar(1024), true), column("username", Varchar(512), true), column("organization", Varchar(512), true), column("teams_json", Text, true), column("local_user_revision", BigInt, true)
    ], primary(&["token_hash"], true), [foreign("token_hash", Table::AdminSessions, "token_hash")]),
    AdminSessionClaimRoles => ("admin_session_claim_roles", [column("token_hash", Varchar(64), false), column("claim_selector", Varchar(4096), true), column("roles_json", Text, true)], primary(&["token_hash"], true), [foreign("token_hash", Table::AdminSessions, "token_hash")]),
    OidcFlows => ("oidc_flows", [
        column("state_hash", Varchar(64), false), column("browser_binding_hash", Varchar(64), true), column("nonce", Varchar(128), true), column("pkce_verifier", Varchar(256), true), column("purpose", Varchar(32), true), column("continuation_json", Text, true), column("expires_at", BigInt, true), column("created_at", BigInt, true)
    ], primary(&["state_hash"], true), []),
    LocalUsers => ("local_users", [
        column("username", Varchar(128), false), column("subject", Varchar(512), true).with_unique(), column("identity_kind", Varchar(16), true), column("password_hash", Varchar(512), true), column("name", Varchar(512), true), column("email", Varchar(512), true), column("organization", Varchar(512), true), column("teams_json", Text, true), column("enabled", SmallInt, true), column("password_change_required", SmallInt, true), column("revision", BigInt, true), column("created_at", BigInt, true), column("updated_at", BigInt, true)
    ], primary(&["username"], true), []),
    LocalMfa => ("local_mfa", [column("subject", Varchar(512), false), column("secret_ciphertext", Text, true), column("last_totp_step", BigInt, true), column("confirmed_at", BigInt, true)], primary(&["subject"], true), [foreign("subject", Table::LocalUsers, "subject")]),
    LocalMfaRecoveryCodes => ("local_mfa_recovery_codes", [column("subject", Varchar(512), true), column("code_hash", Varchar(64), true), column("created_at", BigInt, true)], primary(&["subject", "code_hash"], false), [foreign("subject", Table::LocalUsers, "subject")]),
    LocalAuthChallenges => ("local_auth_challenges", [
        column("challenge_hash", Varchar(64), false), column("subject", Varchar(512), true), column("local_user_revision", BigInt, true), column("purpose", Varchar(32), true), column("binding_hash", Varchar(64), true), column("stage", Varchar(32), true), column("secret_ciphertext", Text, true), column("expires_at", BigInt, true), column("created_at", BigInt, true)
    ], primary(&["challenge_hash"], true), [foreign("subject", Table::LocalUsers, "subject")]),
    LocalTokens => ("local_tokens", [
        column("token_hash", Varchar(64), false), column("token_id", Varchar(128), true).with_unique(), column("token_kind", Varchar(16), true), column("subject", Varchar(512), true), column("oidc_subject", Varchar(128), true), column("principal_json", Text, true), column("client_id", Varchar(128), true), column("audience", Varchar(128), true), column("resource", Varchar(512), true).with_empty_default(), column("scopes_json", Text, true), column("local_user_revision", BigInt, true), column("family_id", Varchar(128), true), column("auth_time", BigInt, true), column("expires_at", BigInt, true), column("revoked_at", BigInt, false), column("consumed_at", BigInt, false), column("last_used_at", BigInt, false), column("created_at", BigInt, true)
    ], primary(&["token_hash"], true), []),
    OidcAuthRequests => ("oidc_auth_requests", [column("request_hash", Varchar(64), false), column("identity_subject", Varchar(512), true), column("request_json", Text, true), column("code_hash", Varchar(64), false).with_unique(), column("expires_at", BigInt, true), column("created_at", BigInt, true)], primary(&["request_hash"], true), []),
    OauthDeviceCodes => ("oauth_device_codes", [
        column("device_hash", Varchar(64), false), column("user_hash", Varchar(64), true).with_unique(), column("client_id", Varchar(128), true), column("scopes_json", Text, true), column("subject", Varchar(512), true), column("local_user_revision", BigInt, true), column("status", Varchar(16), true), column("interval_seconds", BigInt, true), column("last_poll_at", BigInt, false), column("expires_at", BigInt, true), column("created_at", BigInt, true)
    ], primary(&["device_hash"], true), []),
    OauthDynamicClients => ("oauth_dynamic_clients", [column("client_id", Varchar(128), false), column("client_name", Varchar(256), true), column("redirect_uris_json", Text, true), column("scopes_json", Text, true), column("application_type", Varchar(16), true), column("created_at", BigInt, true)], primary(&["client_id"], true), []),
    ResourceAclState => ("resource_acl_state", [column("id", SmallInt, false), column("revision", BigInt, true), column("updated_at", BigInt, true)], primary(&["id"], true), []),
    ResourceGrants => ("resource_grants", [column("id", Varchar(128), false), column("name", Varchar(256), true), column("access_kind", Varchar(32), true), column("principal", Varchar(512), true), column("s3_route", Varchar(128), true), column("created_at", BigInt, true), column("updated_at", BigInt, true)], primary(&["id"], true), []),
    GrantCapabilities => ("grant_capabilities", [column("grant_id", Varchar(128), true), column("value", Varchar(128), true)], primary(&["grant_id", "value"], false), [foreign("grant_id", Table::ResourceGrants, "id")]),
    GrantProjects => ("grant_projects", [column("grant_id", Varchar(128), true), column("value", Varchar(256), true)], primary(&["grant_id", "value"], false), [foreign("grant_id", Table::ResourceGrants, "id")]),
    GrantS3Operations => ("grant_s3_operations", [column("grant_id", Varchar(128), true), column("value", Varchar(32), true)], primary(&["grant_id", "value"], false), [foreign("grant_id", Table::ResourceGrants, "id")]),
    GrantS3Prefixes => ("grant_s3_prefixes", [column("grant_id", Varchar(128), true), column("value", Varchar(512), true)], primary(&["grant_id", "value"], false), [foreign("grant_id", Table::ResourceGrants, "id")]),
    BrokerInstances => ("broker_instances", [column("instance_id", Varchar(128), true), column("owner_issuer", Varchar(1024), true), column("owner_subject", Varchar(512), true), column("created_at", BigInt, true), column("updated_at", BigInt, true)], primary(&["instance_id"], true), []),
    BrokerInstanceProjectVersions => ("broker_instance_project_versions", [column("instance_id", Varchar(128), true), column("project_id", Varchar(26), true), column("position", BigInt, true).with_check(Positive), column("version", LargeText, true)], primary(&["instance_id", "project_id", "position"], false), [foreign("instance_id", Table::BrokerInstances, "instance_id")]),
    ResourceGrantManagement => ("resource_grant_management", [column("grant_id", Varchar(128), false), column("managed_by", Varchar(128), true)], primary(&["grant_id"], true), [foreign("grant_id", Table::ResourceGrants, "id")]),
    IndexingRepositories => ("indexing_repositories", [
        column("id", Varchar(26), false), column("name", Varchar(256), true), column("url", Varchar(512), true).with_unique(), column("host", Varchar(255), true), column("provider", Varchar(32), true), column("project_id", Varchar(26), false).with_unique(), column("project_name", Varchar(128), false), column("default_branch", Varchar(255), false), column("branch_include_json", Text, true), column("branch_exclude_json", Text, true), column("max_branches", BigInt, true), column("webhook_secret_ciphertext", Text, true), column("webhook_secret_previous_ciphertext", Text, false), column("webhook_previous_expires_at", BigInt, false), column("submodules", SmallInt, true), column("partial_clone", SmallInt, true), column("enabled", SmallInt, true), column("deleting_at", BigInt, false), column("revision", BigInt, true), column("last_scan_at", BigInt, false), column("webhook_state", Varchar(16), true), column("webhook_hook_id", Varchar(128), false), column("webhook_error", Varchar(512), false), column("api_url", Varchar(512), false), column("api_token_ciphertext", Text, false), column("created_by", Varchar(512), true), column("created_at", BigInt, true), column("updated_at", BigInt, true)
    ], primary(&["id"], true), []),
    IndexingJobs => ("indexing_jobs", [
        column("id", Varchar(26), false), column("repository_id", Varchar(26), true), column("kind", Varchar(16), true), column("branch", Varchar(255), false), column("branch_hash", Varchar(64), false), column("commit_sha", Varchar(64), false), column("force_rebuild", SmallInt, true), column("state", Varchar(16), true), column("priority", BigInt, true), column("run_after", BigInt, true), column("attempts", BigInt, true), column("max_attempts", BigInt, true), column("lease_owner", Varchar(128), false), column("lease_expires_at", BigInt, false), column("heartbeat_at", BigInt, false), column("deadline_at", BigInt, false), column("pending_key", Varchar(128), false).with_unique(), column("running_key", Varchar(128), false).with_unique(), column("lock_key", Varchar(128), true), column("min_indexer_key", BigInt, false), column("trigger_source", Varchar(16), true), column("requested_by", Varchar(512), true), column("progress", Varchar(256), false), column("error_code", Varchar(64), false), column("error_message", Text, false), column("log_tail", LargeText, false), column("result_json", LargeText, false), column("created_at", BigInt, true), column("started_at", BigInt, false), column("finished_at", BigInt, false)
    ], primary(&["id"], true), [foreign("repository_id", Table::IndexingRepositories, "id")], [index("indexing_jobs_queue", &["state", "run_after"]), index("indexing_jobs_repository", &["repository_id", "created_at"])]),
    IndexingBranches => ("indexing_branches", [
        column("repository_id", Varchar(26), true), column("branch_hash", Varchar(64), true), column("branch", Varchar(255), true), column("head_sha", Varchar(64), false), column("indexed_sha", Varchar(64), false), column("status", Varchar(32), true), column("ast_version", Varchar(64), false), column("knowledge_version", Varchar(64), false), column("indexer_version", Varchar(64), false), column("last_job_id", Varchar(26), false), column("updated_at", BigInt, true), column("deleted_at", BigInt, false)
    ], primary(&["repository_id", "branch_hash"], false), [foreign("repository_id", Table::IndexingRepositories, "id")]),
    IndexingWebhookDeliveries => ("indexing_webhook_deliveries", [
        column("repository_id", Varchar(26), true), column("delivery_hash", Varchar(64), true), column("event", Varchar(64), true), column("received_at", BigInt, true), column("outcome", Varchar(32), true)
    ], primary(&["repository_id", "delivery_hash"], false), [foreign("repository_id", Table::IndexingRepositories, "id")], [index("indexing_webhook_deliveries_received", &["received_at"])]),
    IndexingWorkers => ("indexing_workers", [
        column("worker_id", Varchar(128), false), column("owner_subject", Varchar(512), true), column("hostname", Varchar(255), true), column("code_version", Varchar(64), true), column("capacity", BigInt, true), column("active_jobs", BigInt, true), column("ssh_public_keys_json", Text, true), column("last_error_code", Varchar(64), false), column("version_key", BigInt, true), column("started_at", BigInt, true), column("heartbeat_at", BigInt, true), column("last_lease_at", BigInt, false)
    ], primary(&["worker_id"], true), []),
    IndexingWorkerHosts => ("indexing_worker_hosts", [
        column("worker_id", Varchar(128), true), column("host", Varchar(255), true)
    ], primary(&["worker_id", "host"], false), [foreign("worker_id", Table::IndexingWorkers, "worker_id")]),
    IndexingApiTokens => ("indexing_api_tokens", [
        column("host", Varchar(255), false), column("api_url", Varchar(512), false), column("token_ciphertext", Text, true), column("created_by", Varchar(512), true), column("created_at", BigInt, true), column("updated_at", BigInt, true)
    ], primary(&["host"], true), []),
    IndexingUnpublished => ("indexing_unpublished", [
        column("repository_id", Varchar(26), true), column("artifact_type", Varchar(16), true), column("artifact_id", Varchar(320), true), column("version", Varchar(64), true), column("branch_hash", Varchar(64), true), column("branch", Varchar(255), true), column("unpublished_at", BigInt, true)
    ], primary(&["repository_id", "artifact_type", "artifact_id", "version"], false), [foreign("repository_id", Table::IndexingRepositories, "id")], [index("indexing_unpublished_due", &["unpublished_at"])]),
    // One vector per embedding space, input type (0 document, 1 query) and SHA-256 of the
    // input text; the text itself is never stored. `vector` is little-endian f32.
    EmbeddingVectors => ("embedding_vectors", [
        column("space_hash", Varchar(64), true), column("input_type", SmallInt, true), column("input_hash", Varchar(64), true), column("embedding", Blob, true), column("tokens", BigInt, false), column("created_at", BigInt, true), column("used_at", BigInt, true)
    ], primary(&["space_hash", "input_type", "input_hash"], false), [], [index("embedding_vectors_used", &["used_at"])]),
    // Each embedding space's identity and its cumulative cache counters, summed over replicas.
    EmbeddingSpaces => ("embedding_spaces", [
        column("space_hash", Varchar(64), false), column("space_id", Varchar(64), true), column("protocol", Varchar(128), true), column("model", Varchar(512), true), column("revision", Varchar(512), true), column("recipe", Varchar(512), true), column("dimensions", BigInt, true), column("requests", BigInt, true), column("inputs", BigInt, true), column("hits", BigInt, true), column("shared", BigInt, true), column("duplicates", BigInt, true), column("misses", BigInt, true), column("saved_bytes", BigInt, true), column("saved_tokens", BigInt, true), column("upstream_bytes", BigInt, true), column("upstream_tokens", BigInt, true), column("updated_at", BigInt, true)
    ], primary(&["space_hash"], true), []),
    // The service mesh (migration 4). One row serialises recomputation and counts its revisions.
    MeshState => ("mesh_state", [
        column("id", SmallInt, false).with_check(EqualOne), column("revision", BigInt, true), column("updated_at", BigInt, true)
    ], primary(&["id"], true), []),
    // One pushed mesh document per project version, kept as sent (`graphit.mesh/v2` since
    // migration 6, which drops the `graphit.mesh/v1` ones).
    MeshDocuments => ("mesh_documents", [
        column("project_id", Varchar(26), true), column("version", Varchar(255), true), column("commit_sha", Varchar(128), false), column("digest", Varchar(64), true), column("document", LargeText, true), column("updated_at", BigInt, true)
    ], primary(&["project_id", "version"], false), []),
    // The systems of the last resolution: the documents' projects active in the Hub catalogue.
    MeshSystems => ("mesh_systems", [
        column("project_id", Varchar(26), false), column("name", Varchar(256), true), column("default_version", Varchar(255), true), column("versions_json", LargeText, true), column("aliases_json", LargeText, true), column("interfaces", BigInt, true), column("dependencies", BigInt, true), column("generated_stamp", Varchar(64), true)
    ], primary(&["project_id"], true), []),
    // The resolved consumer -> provider edges, each the graph's edge as JSON.
    MeshEdges => ("mesh_edges", [
        column("edge_id", Varchar(32), false), column("from_project", Varchar(26), true), column("from_version", Varchar(255), true), column("to_project", Varchar(26), false), column("kind", Varchar(16), true), column("status", Varchar(16), true), column("edge", LargeText, true)
    ], primary(&["edge_id"], true), [], [index("mesh_edges_from", &["from_project", "from_version"]), index("mesh_edges_to", &["to_project"])]),
    // The resources each system's default version owns (migration 5), for the graph's owner
    // labels: a JSON array of `resource` identities, one row per system that owns any.
    MeshSystemResources => ("mesh_system_resources", [
        column("project_id", Varchar(26), false), column("resources_json", LargeText, true)
    ], primary(&["project_id"], true), []),
    // What the graph reads of each system besides its counts (migration 6): a JSON object with
    // the default version's description and outside systems, the project names its targets
    // write and the projects its edges point at that have no document.
    MeshSystemDetails => ("mesh_system_details", [
        column("project_id", Varchar(26), false), column("details_json", LargeText, true)
    ], primary(&["project_id"], true), []),
    // People's own AI credentials (migration 10, which replaced migration 7's
    // `ai_provider_keys`): one per owner and provider or agent account. `owner` is the person's
    // OIDC subject; `kind` says what the secret is (an API key, a subscription token or a login
    // file); `hint` is what is ever shown of it.
    AiCredentials => ("ai_credentials", [
        column("owner", Varchar(128), true), column("provider", Varchar(32), true), column("kind", Varchar(32), true), column("secret_ciphertext", LargeText, true), column("hint", Varchar(8), true), column("created_at", BigInt, true), column("updated_at", BigInt, true)
    ], primary(&["owner", "provider"], false), []),
    // Every state a project version's mesh has been in (migration 8): never updated or deleted.
    // A `retired` row, without a document, is where its branch left the mesh. `changes` is what
    // changed from the revision before, as JSON; NULL on the first ones migration 8 copied.
    MeshRevisions => ("mesh_revisions", [
        column("project_id", Varchar(26), true), column("version", Varchar(255), true), column("revision", BigInt, true), column("recorded_at", BigInt, true), column("retired", SmallInt, true), column("commit_sha", Varchar(128), false), column("document", LargeText, false), column("changes", LargeText, false)
    ], primary(&["project_id", "version", "revision"], false), [], [index("mesh_revisions_recorded", &["recorded_at"])]),
    // Usage (migration 9): what the Graphit installations signed in to this Broker report, as
    // the usage settings allow. `person` columns hold a person key (a SHA-256 of the
    // person's issuer and subject), or '' when the setting records anonymously.
    // One row per installation: what it runs and when it was last heard from.
    UsageInstallations => ("usage_installations", [
        column("installation_id", Varchar(128), false), column("kind", Varchar(16), true), column("graphit_version", Varchar(64), true), column("os", Varchar(32), true), column("arch", Varchar(32), true), column("person", Varchar(64), true), column("started_at", BigInt, true), column("first_seen", BigInt, true), column("last_seen", BigInt, true)
    ], primary(&["installation_id"], true), []),
    // The project versions each installation serves, with the name it knows them by.
    UsageProjects => ("usage_projects", [
        column("installation_id", Varchar(128), true), column("project_id", Varchar(26), true), column("version", Varchar(255), true), column("name", Varchar(256), true), column("first_seen", BigInt, true), column("last_seen", BigInt, true)
    ], primary(&["installation_id", "project_id", "version"], false), [], [index("usage_projects_project", &["project_id"])]),
    // Event counts per hour: added to, never replaced. `detail` is the tool or agent name,
    // `project_id` and `version` are '' for an event outside a project.
    UsageCounts => ("usage_counts", [
        column("hour", BigInt, true), column("installation_id", Varchar(128), true), column("category", Varchar(16), true), column("event", Varchar(64), true), column("detail", Varchar(64), true), column("outcome", Varchar(16), true), column("project_id", Varchar(26), true), column("version", Varchar(255), true), column("person", Varchar(64), true), column("count", BigInt, true)
    ], primary(&["hour", "installation_id", "category", "event", "detail", "outcome", "project_id", "version", "person"], false), [], [index("usage_counts_installation", &["installation_id"])]),
    // The people usage names, only while the settings record them.
    UsagePeople => ("usage_people", [
        column("person", Varchar(64), false), column("issuer", Varchar(1024), true), column("subject", Varchar(512), true), column("name", Varchar(512), true), column("last_seen", BigInt, true)
    ], primary(&["person"], true), []),
    // The batches already counted, so a batch sent again is not counted twice.
    UsageBatches => ("usage_batches", [
        column("installation_id", Varchar(128), true), column("batch_id", Varchar(26), true), column("received_at", BigInt, true)
    ], primary(&["installation_id", "batch_id"], false), [], [index("usage_batches_received", &["received_at"])]),
}

/// The tables migration 1 creates. Later tables belong to later migrations.
pub const MIGRATION_1_TABLES: &[Table] = &[
    Table::SchemaMeta,
    Table::Roles,
    Table::RolePermissions,
    Table::RoleAssignments,
    Table::AdminSessions,
    Table::AdminSessionPrincipals,
    Table::AdminSessionClaimRoles,
    Table::OidcFlows,
    Table::LocalUsers,
    Table::LocalMfa,
    Table::LocalMfaRecoveryCodes,
    Table::LocalAuthChallenges,
    Table::LocalTokens,
    Table::OidcAuthRequests,
    Table::OauthDeviceCodes,
    Table::OauthDynamicClients,
    Table::ResourceAclState,
    Table::ResourceGrants,
    Table::GrantCapabilities,
    Table::GrantProjects,
    Table::GrantS3Operations,
    Table::GrantS3Prefixes,
    Table::BrokerInstances,
    Table::BrokerInstanceProjectVersions,
];
/// The tables migration 2 adds: grant management and repository indexing.
pub const MIGRATION_2_TABLES: &[Table] = &[
    Table::ResourceGrantManagement,
    Table::IndexingRepositories,
    Table::IndexingJobs,
    Table::IndexingBranches,
    Table::IndexingWebhookDeliveries,
    Table::IndexingWorkers,
    Table::IndexingWorkerHosts,
    Table::IndexingApiTokens,
    Table::IndexingUnpublished,
];

/// The tables migration 3 adds: the persistent embedding cache and its per-space counters.
pub const MIGRATION_3_TABLES: &[Table] = &[Table::EmbeddingVectors, Table::EmbeddingSpaces];

/// The tables migration 4 adds: the service mesh's documents and resolution.
pub const MIGRATION_4_TABLES: &[Table] = &[
    Table::MeshState,
    Table::MeshDocuments,
    Table::MeshSystems,
    Table::MeshEdges,
];

/// The tables migration 5 adds: the resources each mesh system owns.
pub const MIGRATION_5_TABLES: &[Table] = &[Table::MeshSystemResources];

/// The tables migration 6 adds: what the mesh graph reads of each system besides its counts.
pub const MIGRATION_6_TABLES: &[Table] = &[Table::MeshSystemDetails];

/// Migration 7 added `ai_provider_keys`, which migration 10 replaced; its frozen shape.
const AI_PROVIDER_KEYS: TableDefinition = TableDefinition::new(
    "ai_provider_keys",
    &[
        column("owner", Varchar(128), true),
        column("provider", Varchar(32), true),
        column("key_ciphertext", Text, true),
        column("hint", Varchar(8), true),
        column("created_at", BigInt, true),
        column("updated_at", BigInt, true),
    ],
    primary(&["owner", "provider"], false),
    &[],
    &[],
);
/// What migration 7 created, for databases that have not run it yet.
pub fn migration_7_statements(dialect: Dialect) -> Vec<String> {
    vec![AI_PROVIDER_KEYS.render(dialect)]
}

/// The tables migration 8 adds: the service mesh's history.
pub const MIGRATION_8_TABLES: &[Table] = &[Table::MeshRevisions];

/// The tables migration 10 adds: people's AI credentials, with their kind.
pub const MIGRATION_10_TABLES: &[Table] = &[Table::AiCredentials];

/// The tables migration 9 adds: usage reported by Graphit installations.
pub const MIGRATION_9_TABLES: &[Table] = &[
    Table::UsageInstallations,
    Table::UsageProjects,
    Table::UsageCounts,
    Table::UsagePeople,
    Table::UsageBatches,
];

/// Generate the fixed schema in foreign-key creation order from its single declaration:
/// every table, each followed by its separately created indexes.
pub fn schema_statements(dialect: Dialect) -> impl Iterator<Item = String> {
    TABLES
        .iter()
        .flat_map(move |table| table.statements(dialect))
}
