use broker_store::{
    schema::{Dialect, SchemaVersion, TABLES, Table, schema_statements},
    seeds::{BuiltinRole, InitialSeeds},
    time::TimestampMicros,
};
use rusqlite::{Connection, params};
use std::{
    collections::BTreeSet,
    time::{Duration, UNIX_EPOCH},
};

fn database() -> Connection {
    let db = Connection::open_in_memory().expect("SQLite fixture");
    db.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    for _ in 0..2 {
        for sql in schema_statements(Dialect::Sqlite) {
            db.execute_batch(&sql).unwrap();
        }
    }
    db
}

#[test]
fn complete_schema_is_idempotent_and_matches_maintained_durable_fields() {
    let db = database();
    let mut stmt = db
        .prepare("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name")
        .unwrap();
    let actual = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<Result<BTreeSet<_>, _>>()
        .unwrap();
    let expected = TABLES
        .iter()
        .map(|table| table.name().to_owned())
        .collect::<BTreeSet<_>>();
    assert_eq!(actual, expected);
    assert_eq!(actual.len(), 48);
    // Independent physical inventory for the current Rust schema.
    let fields: &[(&str, &[&str])] = &[
        ("schema_meta", &["id", "format", "epoch"]),
        ("roles", &["name", "created_at"]),
        ("role_permissions", &["role", "action"]),
        ("role_assignments", &["subject", "role", "created_at"]),
        (
            "admin_sessions",
            &[
                "token_hash",
                "subject",
                "name",
                "email",
                "csrf_token",
                "expires_at",
                "created_at",
            ],
        ),
        (
            "admin_session_principals",
            &[
                "token_hash",
                "issuer",
                "username",
                "organization",
                "teams_json",
                "local_user_revision",
            ],
        ),
        (
            "admin_session_claim_roles",
            &["token_hash", "claim_selector", "roles_json"],
        ),
        (
            "oidc_flows",
            &[
                "state_hash",
                "browser_binding_hash",
                "nonce",
                "pkce_verifier",
                "purpose",
                "continuation_json",
                "expires_at",
                "created_at",
            ],
        ),
        (
            "local_users",
            &[
                "username",
                "subject",
                "identity_kind",
                "password_hash",
                "name",
                "email",
                "organization",
                "teams_json",
                "enabled",
                "password_change_required",
                "revision",
                "created_at",
                "updated_at",
            ],
        ),
        (
            "local_mfa",
            &[
                "subject",
                "secret_ciphertext",
                "last_totp_step",
                "confirmed_at",
            ],
        ),
        (
            "local_mfa_recovery_codes",
            &["subject", "code_hash", "created_at"],
        ),
        (
            "local_auth_challenges",
            &[
                "challenge_hash",
                "subject",
                "local_user_revision",
                "purpose",
                "binding_hash",
                "stage",
                "secret_ciphertext",
                "expires_at",
                "created_at",
            ],
        ),
        (
            "local_tokens",
            &[
                "token_hash",
                "token_id",
                "token_kind",
                "subject",
                "oidc_subject",
                "principal_json",
                "client_id",
                "audience",
                "resource",
                "scopes_json",
                "local_user_revision",
                "family_id",
                "auth_time",
                "expires_at",
                "revoked_at",
                "consumed_at",
                "last_used_at",
                "created_at",
            ],
        ),
        (
            "oidc_auth_requests",
            &[
                "request_hash",
                "identity_subject",
                "request_json",
                "code_hash",
                "expires_at",
                "created_at",
            ],
        ),
        (
            "oauth_device_codes",
            &[
                "device_hash",
                "user_hash",
                "client_id",
                "scopes_json",
                "subject",
                "local_user_revision",
                "status",
                "interval_seconds",
                "last_poll_at",
                "expires_at",
                "created_at",
            ],
        ),
        (
            "oauth_dynamic_clients",
            &[
                "client_id",
                "client_name",
                "redirect_uris_json",
                "scopes_json",
                "application_type",
                "created_at",
            ],
        ),
        ("resource_acl_state", &["id", "revision", "updated_at"]),
        (
            "resource_grants",
            &[
                "id",
                "name",
                "access_kind",
                "principal",
                "s3_route",
                "created_at",
                "updated_at",
            ],
        ),
        ("grant_capabilities", &["grant_id", "value"]),
        ("grant_projects", &["grant_id", "value"]),
        ("grant_s3_operations", &["grant_id", "value"]),
        ("grant_s3_prefixes", &["grant_id", "value"]),
        (
            "broker_instances",
            &[
                "instance_id",
                "owner_issuer",
                "owner_subject",
                "created_at",
                "updated_at",
            ],
        ),
        (
            "broker_instance_project_versions",
            &["instance_id", "project_id", "position", "version"],
        ),
        ("resource_grant_management", &["grant_id", "managed_by"]),
        (
            "indexing_repositories",
            &[
                "id",
                "name",
                "url",
                "host",
                "provider",
                "project_id",
                "project_name",
                "default_branch",
                "branch_include_json",
                "branch_exclude_json",
                "max_branches",
                "webhook_secret_ciphertext",
                "webhook_secret_previous_ciphertext",
                "webhook_previous_expires_at",
                "submodules",
                "partial_clone",
                "enabled",
                "deleting_at",
                "revision",
                "last_scan_at",
                "webhook_state",
                "webhook_hook_id",
                "webhook_error",
                "api_url",
                "api_token_ciphertext",
                "created_by",
                "created_at",
                "updated_at",
            ],
        ),
        (
            "indexing_jobs",
            &[
                "id",
                "repository_id",
                "kind",
                "branch",
                "branch_hash",
                "commit_sha",
                "force_rebuild",
                "state",
                "priority",
                "run_after",
                "attempts",
                "max_attempts",
                "lease_owner",
                "lease_expires_at",
                "heartbeat_at",
                "deadline_at",
                "pending_key",
                "running_key",
                "lock_key",
                "min_indexer_key",
                "trigger_source",
                "requested_by",
                "progress",
                "error_code",
                "error_message",
                "log_tail",
                "result_json",
                "created_at",
                "started_at",
                "finished_at",
            ],
        ),
        (
            "indexing_branches",
            &[
                "repository_id",
                "branch_hash",
                "branch",
                "head_sha",
                "indexed_sha",
                "status",
                "ast_version",
                "knowledge_version",
                "indexer_version",
                "last_job_id",
                "updated_at",
                "deleted_at",
            ],
        ),
        (
            "indexing_webhook_deliveries",
            &[
                "repository_id",
                "delivery_hash",
                "event",
                "received_at",
                "outcome",
            ],
        ),
        (
            "indexing_workers",
            &[
                "worker_id",
                "owner_subject",
                "hostname",
                "code_version",
                "capacity",
                "active_jobs",
                "ssh_public_keys_json",
                "last_error_code",
                "version_key",
                "started_at",
                "heartbeat_at",
                "last_lease_at",
            ],
        ),
        ("indexing_worker_hosts", &["worker_id", "host"]),
        (
            "indexing_api_tokens",
            &[
                "host",
                "api_url",
                "token_ciphertext",
                "created_by",
                "created_at",
                "updated_at",
            ],
        ),
        (
            "indexing_unpublished",
            &[
                "repository_id",
                "artifact_type",
                "artifact_id",
                "version",
                "branch_hash",
                "branch",
                "unpublished_at",
            ],
        ),
        (
            "embedding_vectors",
            &[
                "space_hash",
                "input_type",
                "input_hash",
                "embedding",
                "tokens",
                "created_at",
                "used_at",
            ],
        ),
        (
            "embedding_spaces",
            &[
                "space_hash",
                "space_id",
                "protocol",
                "model",
                "revision",
                "recipe",
                "dimensions",
                "requests",
                "inputs",
                "hits",
                "shared",
                "duplicates",
                "misses",
                "saved_bytes",
                "saved_tokens",
                "upstream_bytes",
                "upstream_tokens",
                "updated_at",
            ],
        ),
        ("mesh_state", &["id", "revision", "updated_at"]),
        (
            "mesh_documents",
            &[
                "project_id",
                "version",
                "commit_sha",
                "digest",
                "document",
                "updated_at",
            ],
        ),
        (
            "mesh_systems",
            &[
                "project_id",
                "name",
                "default_version",
                "versions_json",
                "aliases_json",
                "interfaces",
                "dependencies",
                "generated_stamp",
            ],
        ),
        (
            "mesh_edges",
            &[
                "edge_id",
                "from_project",
                "from_version",
                "to_project",
                "kind",
                "status",
                "edge",
            ],
        ),
        ("mesh_system_resources", &["project_id", "resources_json"]),
        ("mesh_system_details", &["project_id", "details_json"]),
        (
            "ai_credentials",
            &[
                "owner",
                "provider",
                "kind",
                "secret_ciphertext",
                "hint",
                "created_at",
                "updated_at",
            ],
        ),
        (
            "mesh_revisions",
            &[
                "project_id",
                "version",
                "revision",
                "recorded_at",
                "retired",
                "commit_sha",
                "document",
                "changes",
            ],
        ),
        (
            "usage_installations",
            &[
                "installation_id",
                "kind",
                "graphit_version",
                "os",
                "arch",
                "person",
                "started_at",
                "first_seen",
                "last_seen",
            ],
        ),
        (
            "usage_projects",
            &[
                "installation_id",
                "project_id",
                "version",
                "name",
                "first_seen",
                "last_seen",
            ],
        ),
        (
            "usage_counts",
            &[
                "hour",
                "installation_id",
                "category",
                "event",
                "detail",
                "outcome",
                "project_id",
                "version",
                "person",
                "count",
            ],
        ),
        (
            "usage_people",
            &["person", "issuer", "subject", "name", "last_seen"],
        ),
        (
            "usage_batches",
            &["installation_id", "batch_id", "received_at"],
        ),
    ];
    for (table, wanted) in fields {
        let found = db
            .prepare(&format!("PRAGMA table_info({table})"))
            .unwrap()
            .query_map([], |row| row.get::<_, String>(1))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert_eq!(found, *wanted, "durable fields: {table}");
        for forbidden in [
            "password",
            "pepper",
            "access_token",
            "refresh_token",
            "code",
            "recovery_code",
            "totp_secret",
        ] {
            assert!(!found.iter().any(|field| field == forbidden));
        }
    }
    assert!(!actual.contains("broker_config"));
}

#[test]
fn foreign_keys_reject_orphans_and_cascade_all_defined_relations() {
    let db = database();
    assert!(
        db.execute(
            "INSERT INTO role_permissions VALUES ('missing','session.read')",
            []
        )
        .is_err()
    );
    assert!(
        db.execute(
            "INSERT INTO role_assignments VALUES ('subject','missing',1)",
            []
        )
        .is_err()
    );
    db.execute("INSERT INTO roles VALUES ('auditor',1)", [])
        .unwrap();
    db.execute(
        "INSERT INTO role_permissions VALUES ('auditor','grants.read')",
        [],
    )
    .unwrap();
    db.execute(
        "INSERT INTO role_assignments VALUES ('subject','auditor',1)",
        [],
    )
    .unwrap();
    db.execute("DELETE FROM roles WHERE name='auditor'", [])
        .unwrap();
    for table in ["role_permissions", "role_assignments"] {
        let count: i64 = db
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    db.execute(
        "INSERT INTO admin_sessions VALUES ('h','sub','name','email','csrf',2,1)",
        [],
    )
    .unwrap();
    db.execute(
        "INSERT INTO admin_session_principals VALUES ('h','issuer','user','org','[]',0)",
        [],
    )
    .unwrap();
    db.execute(
        "INSERT INTO admin_session_claim_roles VALUES ('h','$.roles','[]')",
        [],
    )
    .unwrap();
    db.execute("DELETE FROM admin_sessions", []).unwrap();
    for table in ["admin_session_principals", "admin_session_claim_roles"] {
        let count: i64 = db
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    db.execute(
        "INSERT INTO local_users VALUES ('user','sub','human','phc','n','e','o','[]',1,0,1,1,1)",
        [],
    )
    .unwrap();
    db.execute("INSERT INTO local_mfa VALUES ('sub','ciphertext',1,1)", [])
        .unwrap();
    db.execute(
        "INSERT INTO local_mfa_recovery_codes VALUES ('sub','hash',1)",
        [],
    )
    .unwrap();
    db.execute("INSERT INTO local_auth_challenges VALUES ('hash','sub',1,'admin-login','binding','mfa','ciphertext',2,1)", []).unwrap();
    db.execute("DELETE FROM local_users", []).unwrap();
    for table in [
        "local_mfa",
        "local_mfa_recovery_codes",
        "local_auth_challenges",
    ] {
        let count: i64 = db
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }

    db.execute(
        "INSERT INTO resource_grants VALUES ('g','name','read','user','route',1,1)",
        [],
    )
    .unwrap();
    for table in [
        "grant_capabilities",
        "grant_projects",
        "grant_s3_operations",
        "grant_s3_prefixes",
    ] {
        db.execute(&format!("INSERT INTO {table} VALUES ('g','value')"), [])
            .unwrap();
        assert!(
            db.execute(
                &format!("INSERT INTO {table} VALUES ('absent','value')"),
                []
            )
            .is_err()
        );
    }
    db.execute("DELETE FROM resource_grants", []).unwrap();
    for table in [
        "grant_capabilities",
        "grant_projects",
        "grant_s3_operations",
        "grant_s3_prefixes",
    ] {
        let count: i64 = db
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }
    // Exercise every declared relation rather than merely counting CREATE strings.
    let mut foreign_key_count = 0;
    for table in TABLES {
        let count = db
            .prepare(&format!("PRAGMA foreign_key_list({})", table.name()))
            .unwrap()
            .query_map([], |_| Ok(()))
            .unwrap()
            .count();
        foreign_key_count += count;
    }
    assert_eq!(foreign_key_count, 18);
}

#[test]
fn embedding_index_and_identity_uniqueness_are_enforced() {
    let db = database();
    let insert = "INSERT INTO embedding_vectors VALUES (?1,?2,?3,x'0000803f',NULL,1,1)";
    db.execute(insert, params!["a", 0, "input"]).unwrap();
    assert!(db.execute(insert, params!["a", 0, "input"]).is_err());
    db.execute(insert, params!["b", 0, "input"]).unwrap();
    db.execute(insert, params!["a", 1, "input"]).unwrap();
    db.execute(insert, params!["a", 0, "other"]).unwrap();
    let kind: String = db
        .query_row(
            "SELECT typeof(embedding) FROM embedding_vectors LIMIT 1",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(kind, "blob");
    db.execute(
        "INSERT INTO local_users VALUES ('a','subject','human','phc','','','','[]',1,0,1,1,1)",
        [],
    )
    .unwrap();
    assert!(
        db.execute(
            "INSERT INTO local_users VALUES ('b','subject','human','phc','','','','[]',1,0,1,1,1)",
            []
        )
        .is_err()
    );
    db.execute(
        "INSERT INTO oauth_dynamic_clients VALUES ('client','n','[]','[]','native',1)",
        [],
    )
    .unwrap();
    assert!(
        db.execute(
            "INSERT INTO oauth_dynamic_clients VALUES ('client','other','[]','[]','native',1)",
            []
        )
        .is_err()
    );
}

#[test]
fn timestamps_are_integer_and_absent_lifecycle_events_are_null() {
    let db = database();
    let large = 1_728_000_000_123_456_i64;
    db.execute("INSERT INTO roles VALUES ('time',?1)", [large])
        .unwrap();
    let (kind, value): (String, i64) = db
        .query_row("SELECT typeof(created_at),created_at FROM roles", [], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .unwrap();
    assert_eq!((kind.as_str(), value), ("integer", large));
    for table in TABLES {
        let columns = db
            .prepare(&format!("PRAGMA table_info({})", table.name()))
            .unwrap()
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        for (name, kind, required) in columns {
            if name.ends_with("_at") || name == "auth_time" {
                assert_eq!(kind, "BIGINT", "{}.{name}", table.name());
                if ["revoked_at", "consumed_at", "last_used_at", "last_poll_at"]
                    .contains(&name.as_str())
                {
                    assert_eq!(required, 0);
                }
            }
        }
    }
    db.execute("INSERT INTO local_tokens VALUES ('hash','id','access','subject','oidc','{}','client','aud','', '[]',1,'family',1,2,NULL,NULL,NULL,1)",[]).unwrap();
    let absent: (Option<i64>, Option<i64>, Option<i64>) = db
        .query_row(
            "SELECT revoked_at,consumed_at,last_used_at FROM local_tokens",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(absent, (None, None, None));
}

#[test]
fn dialects_select_static_sql_without_placeholder_or_identifier_rewriting() {
    for table in TABLES {
        let sqlite = table.create_statement(Dialect::Sqlite);
        // Blobs are the one type the two spell differently.
        assert_eq!(
            sqlite,
            table
                .create_statement(Dialect::Postgres)
                .replace(" BYTEA ", " BLOB ")
        );
        assert_eq!(sqlite.contains(" BLOB "), *table == Table::EmbeddingVectors);
        assert!(sqlite.starts_with(&format!("CREATE TABLE IF NOT EXISTS {} (", table.name())));
        let mysql = table.create_statement(Dialect::Mysql);
        assert!(mysql.ends_with(
            " ENGINE=InnoDB ROW_FORMAT=DYNAMIC DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
        ));
        assert!(!mysql.contains("VARCHAR(40)"));
        let inline: String = table
            .definition()
            .indexes()
            .iter()
            .map(|index| format!(", INDEX {}({})", index.name(), index.columns().join(", ")))
            .collect();
        let body = mysql
            .strip_suffix(
                " ENGINE=InnoDB ROW_FORMAT=DYNAMIC DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
            )
            .unwrap()
            .replacen(&format!("{inline})"), ")", 1);
        if *table == Table::BrokerInstanceProjectVersions {
            assert!(sqlite.contains(" TEXT NOT NULL"));
            assert!(mysql.contains(" LONGTEXT NOT NULL"));
        } else if *table == Table::EmbeddingVectors {
            assert_eq!(body.replace("LONGBLOB", "BLOB"), sqlite);
        } else if matches!(
            table,
            Table::IndexingJobs
                | Table::MeshDocuments
                | Table::MeshSystems
                | Table::MeshEdges
                | Table::MeshSystemResources
                | Table::MeshSystemDetails
                | Table::MeshRevisions
                | Table::AiCredentials
        ) {
            assert_eq!(body.replace("LONGTEXT", "TEXT"), sqlite);
        } else {
            assert_eq!(body, sqlite);
        }
        for index in table.definition().indexes() {
            assert!(table.statements(Dialect::Sqlite).contains(&format!(
                "CREATE INDEX IF NOT EXISTS {} ON {}({})",
                index.name(),
                table.name(),
                index.columns().join(", ")
            )));
        }
        assert_eq!(table.statements(Dialect::Mysql), [mysql]);
    }
}

#[test]
fn fresh_version_is_exact_and_errors_do_not_reflect_supplied_data() {
    assert!(SchemaVersion::validate("rust-broker-v1", 2).is_ok());
    for (format, epoch) in [
        ("rust-broker-v1", 0),
        ("rust-broker-v1", 11),
        ("rust-broker-v1", 1),
        ("rust-broker-v1", 3),
        ("rust-broker-v1", -1),
        ("go", 1),
        ("Rust-broker-v1", 1),
        ("rust-broker-v1 ", 1),
        ("", 1),
    ] {
        let error = SchemaVersion::validate(format, epoch).unwrap_err();
        assert_eq!(
            error.to_string(),
            "unsupported broker database schema; recreate the database"
        );
    }
    let db = database();
    assert!(
        db.execute("INSERT INTO schema_meta VALUES (2,'rust-broker-v1',1)", [])
            .is_err()
    );
    assert!(
        db.execute("INSERT INTO schema_meta VALUES (1,'rust-broker-v1',0)", [])
            .is_err()
    );
    db.execute("INSERT INTO schema_meta VALUES (1,'rust-broker-v1',2)", [])
        .unwrap();
    assert!(
        db.execute("INSERT INTO schema_meta VALUES (1,'rust-broker-v1',2)", [])
            .is_err()
    );
}

#[test]
fn seeds_match_builtin_contract_and_supply_one_captured_timestamp() {
    let db = database();
    let seeds = InitialSeeds::new(TimestampMicros::new(123).unwrap());
    assert_eq!(seeds.roles(), &[BuiltinRole::Admin, BuiltinRole::User]);
    for role in seeds.roles() {
        db.execute(
            "INSERT INTO roles VALUES (?1,?2)",
            params![role.name(), seeds.timestamp().as_i64()],
        )
        .unwrap();
    }
    for (role, action) in seeds.permissions() {
        db.execute(
            "INSERT INTO role_permissions VALUES (?1,?2)",
            params![role.name(), action.as_str()],
        )
        .unwrap();
        assert_ne!(action.as_str(), "*");
    }
    assert_eq!(BuiltinRole::Admin.actions().len(), 11);
    let expected_admin: BTreeSet<&str> = [
        "session.read",
        "configuration.read",
        "grants.read",
        "grants.write",
        "roles.read",
        "roles.write",
        "users.read",
        "users.write",
        "projects.read",
        "repositories.read",
        "repositories.write",
    ]
    .into_iter()
    .collect();
    assert_eq!(
        BuiltinRole::Admin
            .actions()
            .iter()
            .map(|v| v.as_str())
            .collect::<BTreeSet<_>>(),
        expected_admin
    );
    assert_eq!(
        BuiltinRole::User
            .actions()
            .iter()
            .map(|v| v.as_str())
            .collect::<Vec<_>>(),
        ["session.read", "projects.read"]
    );
    assert_eq!(seeds.permissions().count(), 13);
    assert_eq!(seeds.acl_revision(), 1);
    db.execute(
        "INSERT INTO resource_acl_state VALUES (1,?1,?2)",
        params![seeds.acl_revision(), seeds.timestamp().as_i64()],
    )
    .unwrap();
}

#[test]
fn timestamp_conversion_rejects_invalid_range_and_orders_numerically() {
    assert!(TimestampMicros::new(-1).is_err());
    assert_eq!(TimestampMicros::new(i64::MAX).unwrap().as_i64(), i64::MAX);
    assert_eq!(TimestampMicros::try_from(UNIX_EPOCH).unwrap().as_i64(), 0);
    assert!(TimestampMicros::try_from(UNIX_EPOCH - Duration::from_secs(1)).is_err());
    assert_eq!(
        TimestampMicros::try_from(UNIX_EPOCH + Duration::from_nanos(1999))
            .unwrap()
            .as_i64(),
        1
    );
    if let Some(out_of_range) = UNIX_EPOCH.checked_add(Duration::from_secs(i64::MAX as u64)) {
        assert!(TimestampMicros::try_from(out_of_range).is_err());
    }
    assert!(TimestampMicros::new(2).unwrap() > TimestampMicros::new(1).unwrap());
}

const TYPED_SCHEMA_ORACLE: usize = 336;

#[test]
fn typed_schema_projects_every_declared_column_and_constraint() {
    let definitions = TABLES
        .iter()
        .map(|table| table.definition())
        .collect::<Vec<_>>();
    assert_eq!(
        definitions
            .iter()
            .map(|table| table.columns().len())
            .sum::<usize>(),
        TYPED_SCHEMA_ORACLE,
        "typed schema column inventory"
    );
    assert_eq!(
        definitions
            .iter()
            .filter(|table| table.primary_key().inline())
            .count(),
        29
    );
    assert_eq!(
        definitions
            .iter()
            .filter(|table| !table.primary_key().inline())
            .count(),
        19
    );
    assert_eq!(
        definitions
            .iter()
            .flat_map(|table| table.columns())
            .filter(|column| column.unique())
            .count(),
        8
    );
    assert_eq!(
        definitions
            .iter()
            .map(|table| table.foreign_keys().len())
            .sum::<usize>(),
        18
    );
    assert_eq!(
        definitions
            .iter()
            .map(|table| table.indexes().len())
            .sum::<usize>(),
        11
    );
    assert_eq!(
        definitions
            .iter()
            .flat_map(|table| table.columns())
            .filter(|column| column.check().is_some())
            .count(),
        4
    );
}

#[test]
fn sqlite_nullable_inline_primary_keys_and_explicit_composite_keys_remain_distinct() {
    let db = database();
    let not_null = |table: &str, column: &str| -> i64 {
        db.query_row(
            &format!("SELECT \"notnull\" FROM pragma_table_info('{table}') WHERE name=?1"),
            [column],
            |row| row.get(0),
        )
        .unwrap()
    };
    assert_eq!(not_null("roles", "name"), 0);
    assert_eq!(not_null("role_permissions", "role"), 1);
    db.execute("INSERT INTO roles(name,created_at) VALUES (NULL,1)", [])
        .unwrap();
    db.execute("INSERT INTO roles(name,created_at) VALUES (NULL,2)", [])
        .unwrap();
    let null_keys: i64 = db
        .query_row("SELECT COUNT(*) FROM roles WHERE name IS NULL", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(null_keys, 2);
    let error = db
        .execute(
            "INSERT INTO role_permissions(role,action) VALUES (NULL,'session.read')",
            [],
        )
        .unwrap_err();
    assert_eq!(
        error.sqlite_error().unwrap().extended_code,
        rusqlite::ffi::SQLITE_CONSTRAINT_NOTNULL
    );
    assert!(!Table::Roles.definition().columns()[0].declared_not_null());
}

#[test]
fn typed_dialects_preserve_large_text_empty_defaults_and_utf8_capacities() {
    use broker_store::schema::{ColumnDefault, ColumnType};
    let versions = Table::BrokerInstanceProjectVersions.definition();
    assert_eq!(
        versions.columns().last().unwrap().column_type(),
        ColumnType::LargeText
    );
    assert!(
        Table::BrokerInstanceProjectVersions
            .create_statement(Dialect::Mysql)
            .contains("version LONGTEXT NOT NULL")
    );
    for dialect in [Dialect::Sqlite, Dialect::Postgres] {
        assert!(
            Table::BrokerInstanceProjectVersions
                .create_statement(dialect)
                .contains("version TEXT NOT NULL")
        );
        assert!(
            !Table::BrokerInstanceProjectVersions
                .create_statement(dialect)
                .contains("LONGTEXT")
        );
    }
    // A mesh document (up to 8 MiB) is LONGTEXT on MySQL, TEXT elsewhere.
    for (dialect, text) in [
        (Dialect::Sqlite, "document TEXT NOT NULL"),
        (Dialect::Postgres, "document TEXT NOT NULL"),
        (Dialect::Mysql, "document LONGTEXT NOT NULL"),
    ] {
        assert!(
            Table::MeshDocuments
                .create_statement(dialect)
                .contains(text)
        );
    }
    let vectors = Table::EmbeddingVectors.definition();
    assert_eq!(vectors.columns()[3].column_type(), ColumnType::Blob);
    for (dialect, blob) in [
        (Dialect::Sqlite, "embedding BLOB NOT NULL"),
        (Dialect::Postgres, "embedding BYTEA NOT NULL"),
        (Dialect::Mysql, "embedding LONGBLOB NOT NULL"),
    ] {
        assert!(
            Table::EmbeddingVectors
                .create_statement(dialect)
                .contains(blob)
        );
    }
    let tokens = Table::LocalTokens.definition();
    let resource = tokens
        .columns()
        .iter()
        .find(|column| column.name() == "resource")
        .unwrap();
    assert_eq!(resource.default(), ColumnDefault::EmptyString);
    assert!(
        Table::LocalTokens
            .create_statement(Dialect::Mysql)
            .ends_with("DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin")
    );
}

#[test]
fn instance_inventory_enforces_identity_positions_and_cascade() {
    let db = database();
    assert!(
        db.execute(
            "INSERT INTO broker_instances VALUES (NULL,'issuer','subject',1,1)",
            []
        )
        .is_err()
    );
    assert!(db.execute("INSERT INTO broker_instance_project_versions VALUES ('absent','01KSH1CRFFG8Z74B5ZS78WW808',1,'main')", []).is_err());
    db.execute(
        "INSERT INTO broker_instances VALUES ('instance','https://issuer.example','Subject ',1,2)",
        [],
    )
    .unwrap();
    assert!(
        db.execute(
            "INSERT INTO broker_instances VALUES ('instance','another','subject',3,3)",
            []
        )
        .is_err()
    );
    let version = "界😀".repeat(10_000);
    db.execute("INSERT INTO broker_instance_project_versions VALUES ('instance','01KSH1CRFFG8Z74B5ZS78WW808',1,?1)", [&version]).unwrap();
    let actual: (String, String, i64, i64, String) = db.query_row("SELECT i.owner_issuer,i.owner_subject,i.created_at,i.updated_at,v.version FROM broker_instances i JOIN broker_instance_project_versions v USING(instance_id)", [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).unwrap();
    assert_eq!(
        actual,
        (
            "https://issuer.example".into(),
            "Subject ".into(),
            1,
            2,
            version
        )
    );
    for position in [0, -1, 1] {
        assert!(db.execute("INSERT INTO broker_instance_project_versions VALUES ('instance','01KSH1CRFFG8Z74B5ZS78WW808',?1,'main')", [position]).is_err());
    }
    db.execute("INSERT INTO broker_instance_project_versions VALUES ('instance','01KSH1CRFFG8Z74B5ZS78WW808',2,'main')", []).unwrap();
    db.execute(
        "DELETE FROM broker_instance_project_versions WHERE instance_id='instance'",
        [],
    )
    .unwrap();
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM broker_instances", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    db.execute("INSERT INTO broker_instance_project_versions VALUES ('instance','01KSH1CRFFG8Z74B5ZS78WW808',1,'main')", []).unwrap();
    db.execute(
        "DELETE FROM broker_instances WHERE instance_id='instance'",
        [],
    )
    .unwrap();
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM broker_instance_project_versions",
            [],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
}
