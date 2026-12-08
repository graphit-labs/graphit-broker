//! Administration over `Control`: sessions, cookies, roles, users, grants and reads.
use broker_control::{
    AdminCredential, AdminGrantInput, AdminGrantRequest, AdminGrantRoutes, AdminReadRequest,
    AdminServiceCredentialInput, AdminSession, AdminUserInput, LocalAuthStep, SystemAction,
    SystemPermission,
};
use broker_security::LocalAuthBinding;
use broker_test_support::{
    backend::Backend,
    backend_test,
    control::{
        A, B, Fixture, LOCAL_AUDIENCE, PASSWORD, admin_access, digester, local_login, subject,
    },
};
use serde_json::{Value as Json, json};
use std::time::Duration;

backend_test!(
    bearer_sessions_carry_current_roles,
    cookie_sessions_issue_read_expire_and_log_out,
    roles_and_assignments_keep_an_administrator,
    local_users_and_service_credentials,
    grant_writes_bump_the_revision_and_validate_the_rules,
    reads_assemble_documents_from_rows,
    the_first_administrator_is_created_once,
);

const HOUR: Duration = Duration::from_secs(3600);
const USERS_WRITE: SystemPermission = SystemPermission::Action(SystemAction::UsersWrite);

async fn session(f: &Fixture, credential: AdminCredential<'_>) -> Result<AdminSession, String> {
    f.control
        .admin_session(credential, &admin_access())
        .await
        .map_err(|e| e.code.to_owned())
}

async fn bearer_sessions_carry_current_roles(backend: Backend) {
    let f = Fixture::new(backend).await;
    f.user("alice", "human", &["dev"]).await;
    f.bearer("gb_at_alice", "alice", LOCAL_AUDIENCE, &[], HOUR)
        .await;
    let s = session(&f, AdminCredential::Bearer("gb_at_alice"))
        .await
        .unwrap();
    assert_eq!((s.issuer.as_str(), s.username.as_str()), ("local", "alice"));
    assert_eq!(s.roles, ["user"]);
    assert_eq!(s.role_source, "database");
    assert!(s.csrf.is_none() && s.check_csrf(None).is_ok());
    assert!(s.allows(SystemPermission::Action(SystemAction::SessionRead)));
    assert_eq!(
        f.control.authorize_admin(&s, USERS_WRITE).unwrap_err().code,
        "forbidden"
    );
    // Roles are read fresh on every request.
    f.assign(&format!("local|{}", subject("alice")), "admin")
        .await;
    let s = session(&f, AdminCredential::Bearer("gb_at_alice"))
        .await
        .unwrap();
    assert_eq!(s.roles, ["admin", "user"]);
    f.control.authorize_admin(&s, USERS_WRITE).unwrap();

    // A Broker JWT names its user by username and carries the user's pseudonym.
    let pseudonym = digester()
        .oidc_subject(b"local", subject("alice").as_bytes())
        .unwrap();
    let jwt = f.jwt(
        pseudonym.as_str(),
        &[],
        json!({"preferred_username":"alice"}),
    );
    let s = session(&f, AdminCredential::Bearer(&jwt)).await.unwrap();
    assert_eq!(s.subject, subject("alice"));
    assert_eq!(s.roles, ["admin", "user"]);
    let forged = f.jwt("someone-else", &[], json!({"preferred_username":"alice"}));
    assert_eq!(
        session(&f, AdminCredential::Bearer(&forged))
            .await
            .unwrap_err(),
        "forbidden"
    );
    let anonymous = f.jwt(pseudonym.as_str(), &[], json!({}));
    assert_eq!(
        session(&f, AdminCredential::Bearer(&anonymous))
            .await
            .unwrap_err(),
        "forbidden"
    );
    f.exec(
        "UPDATE local_users SET enabled=0 WHERE username='alice'",
        &[],
    )
    .await;
    for raw in [jwt.as_str(), "gb_at_alice"] {
        assert!(session(&f, AdminCredential::Bearer(raw)).await.is_err());
    }
    // Cookies are refused when administration does not accept them.
    let access = broker_control::AdminAccess::default();
    let error = f
        .control
        .admin_session(AdminCredential::Cookie("x"), &access)
        .await
        .unwrap_err();
    assert_eq!(error.code, "unauthenticated");
}

async fn cookie_sessions_issue_read_expire_and_log_out(backend: Backend) {
    let f = Fixture::new(backend).await;
    f.human("alice", false).await;
    let login = local_login(false).await;
    let LocalAuthStep::Complete(completed) = login
        .password(
            &f.control,
            "alice",
            PASSWORD,
            None,
            LocalAuthBinding::AdminLogin,
        )
        .await
        .unwrap()
    else {
        panic!("no MFA is required");
    };
    // A login without a verified factor cannot open a session where MFA is required.
    assert_eq!(
        f.control
            .issue_local_admin_cookie(&completed, true, HOUR)
            .await
            .unwrap_err()
            .code,
        "unauthenticated"
    );
    let cookie = f
        .control
        .issue_local_admin_cookie(&completed, false, HOUR)
        .await
        .unwrap();
    let s = session(&f, AdminCredential::Cookie(&cookie.secret))
        .await
        .unwrap();
    assert_eq!(s.username, "alice");
    let csrf = s.csrf.clone().unwrap();
    assert_eq!(s.check_csrf(None).unwrap_err().code, "csrf_failed");
    s.check_csrf(Some(&csrf)).unwrap();
    for raw in ["", "not-a-secret", &"A".repeat(43)] {
        assert_eq!(
            session(&f, AdminCredential::Cookie(raw)).await.unwrap_err(),
            "unauthenticated"
        );
    }
    // Logout needs the CSRF token of a live session.
    assert_eq!(
        f.control
            .admin_logout(&cookie.secret, None)
            .await
            .unwrap_err()
            .code,
        "csrf_failed"
    );
    f.control
        .admin_logout(&cookie.secret, Some(&csrf))
        .await
        .unwrap();
    assert!(
        session(&f, AdminCredential::Cookie(&cookie.secret))
            .await
            .is_err()
    );
    f.control.admin_logout(&cookie.secret, None).await.unwrap();

    // An expired session is refused and removed.
    let cookie = f
        .control
        .issue_local_admin_cookie(&completed, false, HOUR)
        .await
        .unwrap();
    f.exec("UPDATE admin_sessions SET expires_at=1", &[]).await;
    assert!(
        session(&f, AdminCredential::Cookie(&cookie.secret))
            .await
            .is_err()
    );
    assert_eq!(
        f.scalar("SELECT COUNT(*) FROM admin_sessions", &[]).await,
        0.into()
    );
    // A changed user ends the session.
    let cookie = f
        .control
        .issue_local_admin_cookie(&completed, false, HOUR)
        .await
        .unwrap();
    f.exec("UPDATE local_users SET revision=2", &[]).await;
    assert!(
        session(&f, AdminCredential::Cookie(&cookie.secret))
            .await
            .is_err()
    );
    assert_eq!(
        f.control
            .issue_local_admin_cookie(&completed, false, HOUR)
            .await
            .unwrap_err()
            .code,
        "unauthenticated"
    );
}

async fn roles_and_assignments_keep_an_administrator(backend: Backend) {
    let f = Fixture::new(backend).await;
    let c = &f.control;
    c.set_role("auditor", &["grants.read".into(), "roles.read".into()])
        .await
        .unwrap();
    for (name, permissions) in [
        ("admin", vec!["grants.read".to_owned()]),
        ("auditor", vec!["unknown.read".into()]),
        ("bad name", vec!["grants.read".into()]),
        ("empty", vec![]),
    ] {
        assert_eq!(
            c.set_role(name, &permissions).await.unwrap_err().code,
            "invalid_role"
        );
    }
    c.assign_role("https://issuer|bob", "auditor")
        .await
        .unwrap();
    assert_eq!(
        c.assign_role("https://issuer|bob", "missing")
            .await
            .unwrap_err()
            .code,
        "assignment_failed"
    );
    f.user("alice", "human", &[]).await;
    f.bearer("gb_at_alice", "alice", LOCAL_AUDIENCE, &[], HOUR)
        .await;
    c.assign_role(&format!("local|{}", subject("alice")), "auditor")
        .await
        .unwrap();
    let s = session(&f, AdminCredential::Bearer("gb_at_alice"))
        .await
        .unwrap();
    assert_eq!(s.roles, ["auditor", "user"]);
    assert!(s.allows(SystemPermission::Action(SystemAction::GrantsRead)));
    // The last administrator keeps the role; with another one it can go.
    let alice = format!("local|{}", subject("alice"));
    c.assign_role(&alice, "admin").await.unwrap();
    assert_eq!(
        c.revoke_role(&alice, "admin").await.unwrap_err().code,
        "assignment_failed"
    );
    c.assign_role("https://issuer|bob", "admin").await.unwrap();
    c.revoke_role(&alice, "admin").await.unwrap();
    c.revoke_role(&alice, "admin").await.unwrap();
    for name in ["admin", "user", "missing"] {
        assert_eq!(
            c.delete_role(name).await.unwrap_err().code,
            "role_delete_failed"
        );
    }
    c.revoke_role("https://issuer|bob", "auditor")
        .await
        .unwrap();
    c.revoke_role(&alice, "auditor").await.unwrap();
    c.delete_role("auditor").await.unwrap();
}

fn user(username: &str, kind: &str, roles: &[&str]) -> AdminUserInput {
    let mut input = AdminUserInput::default();
    input.username = username.into();
    input.subject = format!("{username}-subject");
    input.kind = kind.into();
    if kind == "human" {
        input.password = PASSWORD.into();
    }
    input.teams = vec![" team ".into(), "team".into()];
    input.roles = roles.iter().map(|r| (*r).to_owned()).collect();
    input
}

async fn local_users_and_service_credentials(backend: Backend) {
    let f = Fixture::new(backend).await;
    let c = &f.control;
    let engine = broker_test_support::control::password_engine().await;
    let hash = engine
        .hash(PASSWORD, std::time::Instant::now() + HOUR)
        .await
        .unwrap();
    let alice = user("alice", "human", &["admin"]);
    c.check_local_user_write(None, &alice).await.unwrap();
    c.create_local_user(&alice, Some(&hash)).await.unwrap();
    assert_eq!(
        c.create_local_user(&alice, Some(&hash))
            .await
            .unwrap_err()
            .code,
        "user_create_failed"
    );
    // A human needs a password; a short one is refused.
    let mut short = user("carol", "human", &[]);
    short.password = "short".into();
    assert_eq!(
        c.check_local_user_write(None, &short)
            .await
            .unwrap_err()
            .code,
        "user_create_failed"
    );
    c.create_local_user(&user("bot", "service", &[]), None)
        .await
        .unwrap();

    // The only administrator cannot be disabled, demoted or deleted.
    let mut demoted = user("alice", "human", &[]);
    demoted.password.clear();
    assert_eq!(
        c.update_local_user("alice", &demoted, None)
            .await
            .unwrap_err()
            .code,
        "user_update_failed"
    );
    assert_eq!(
        c.delete_local_user("alice").await.unwrap_err().code,
        "user_delete_failed"
    );
    let mut renamed = user("alice", "human", &["admin"]);
    renamed.password.clear();
    renamed.name = "Alice".into();
    c.check_local_user_write(Some("alice"), &renamed)
        .await
        .unwrap();
    c.update_local_user("alice", &renamed, None).await.unwrap();
    assert_eq!(
        f.scalar(
            "SELECT revision FROM local_users WHERE username='alice'",
            &[]
        )
        .await,
        2.into()
    );
    let mut other = user("alice", "human", &[]);
    other.subject = "other".into();
    assert!(
        c.check_local_user_write(Some("alice"), &other)
            .await
            .is_err()
    );
    c.reset_local_mfa("alice").await.unwrap();
    assert_eq!(
        c.reset_local_mfa("bot").await.unwrap_err().code,
        "mfa_reset_failed"
    );

    // Service credentials authenticate as the service user until revoked.
    let issued = c
        .issue_service_credential(
            "bot",
            &AdminServiceCredentialInput {
                scopes: vec!["b".into(), " a ".into()],
                ..AdminServiceCredentialInput::default()
            },
            LOCAL_AUDIENCE,
            HOUR * 24,
        )
        .await
        .unwrap();
    assert!(issued.token.starts_with("gb_sc_"));
    let json = serde_json::to_value(&issued).unwrap();
    assert_eq!(json["scopes"], json!(["a", "b"]));
    assert_eq!(json["token_type"], "Bearer");
    f.local(&issued.token, &["a"]).await.unwrap();
    let listed = c.service_credentials("bot").await.unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, issued.id);
    assert!(listed[0].revoked_at.is_none());
    for (expires_in, client) in [
        (60, ""),
        (HOUR.as_secs() as i64 * 48, ""),
        (0, "bad client"),
    ] {
        let input = AdminServiceCredentialInput {
            expires_in,
            client_id: client.into(),
            ..AdminServiceCredentialInput::default()
        };
        assert_eq!(
            c.issue_service_credential("bot", &input, LOCAL_AUDIENCE, HOUR * 24)
                .await
                .unwrap_err()
                .code,
            "invalid_credential"
        );
    }
    for target in ["alice", "missing"] {
        assert_eq!(
            c.service_credentials(target).await.unwrap_err().code,
            "service_identity_not_found"
        );
    }
    c.revoke_service_credential("bot", &issued.id)
        .await
        .unwrap();
    assert_eq!(
        c.revoke_service_credential("bot", &issued.id)
            .await
            .unwrap_err()
            .code,
        "credential_revoke_failed"
    );
    assert!(f.local(&issued.token, &[]).await.is_err());
    assert!(
        c.service_credentials("bot").await.unwrap()[0]
            .revoked_at
            .is_some()
    );

    // Deleting a user removes their tokens and assignments.
    c.delete_local_user("bot").await.unwrap();
    assert_eq!(
        f.scalar("SELECT COUNT(*) FROM local_tokens", &[]).await,
        0.into()
    );
    assert_eq!(
        c.delete_local_user("bot").await.unwrap_err().code,
        "user_delete_failed"
    );
}

fn grant(id: &str, access: &str, capabilities: &[&str]) -> AdminGrantInput {
    AdminGrantInput {
        id: id.into(),
        name: format!("{id} grant"),
        access: access.into(),
        principal: String::new(),
        capabilities: capabilities.iter().map(|c| (*c).to_owned()).collect(),
        projects: vec!["*".into()],
        s3_operations: Vec::new(),
        s3_prefixes: Vec::new(),
        s3_route: String::new(),
    }
}

async fn grant_writes_bump_the_revision_and_validate_the_rules(backend: Backend) {
    let f = Fixture::new(backend).await;
    let routes = AdminGrantRoutes::new(Vec::new(), String::new()).unwrap();
    let c = &f.control;
    let before = c.grants().await.unwrap().revision();
    let read = grant("read", "authenticated", &["task:read"]);
    let snapshot = c
        .write_grant(AdminGrantRequest::Create(&read), &routes)
        .await
        .unwrap();
    assert_eq!(snapshot.revision(), before + 1);
    assert_eq!(snapshot.rules().len(), 1);
    assert_eq!(
        c.write_grant(AdminGrantRequest::Create(&read), &routes)
            .await
            .unwrap_err()
            .code,
        "grant_write_failed"
    );
    // The last write wins.
    let write = grant("read", "authenticated", &["task:read", "memory:read"]);
    let update = AdminGrantRequest::Update {
        id: "read",
        grant: &write,
    };
    let snapshot = c.write_grant(update, &routes).await.unwrap();
    assert_eq!(
        snapshot.rules()[0].capabilities(),
        ["memory:read", "task:read"]
    );
    // Invalid rules are refused before commit.
    for invalid in [
        grant("bad", "user", &["task:read"]),
        grant("bad", "authenticated", &[]),
    ] {
        assert_eq!(
            c.write_grant(AdminGrantRequest::Create(&invalid), &routes)
                .await
                .unwrap_err()
                .code,
            "invalid_grant"
        );
    }
    assert_eq!(c.grants().await.unwrap().revision(), before + 2);
    // Without any storage route the Broker serves no storage: a storage capability is inert and
    // does not stop the grant (a preset with AI saves while storage is off).
    let preset = grant(
        "preset",
        "authenticated",
        &["embeddings", "hub", "rerank", "s3"],
    );
    c.write_grant(AdminGrantRequest::Create(&preset), &routes)
        .await
        .unwrap();
    // With routes but no default, a new storage grant must name one. A grant written earlier
    // that no longer fits the storage configuration does not block other grants: an
    // `embeddings` grant saves beside it.
    let routed = AdminGrantRoutes::new(["primary".to_owned()], String::new()).unwrap();
    let storage = grant("storage", "authenticated", &["s3"]);
    let refused = c
        .write_grant(AdminGrantRequest::Create(&storage), &routed)
        .await
        .unwrap_err();
    assert_eq!(refused.code, "invalid_grant");
    let models = grant("models", "user", &["embeddings", "rerank"]);
    let models = AdminGrantInput {
        principal: "graphit-server".into(),
        ..models
    };
    let snapshot = c
        .write_grant(AdminGrantRequest::Create(&models), &routed)
        .await
        .unwrap();
    assert_eq!(snapshot.rules().len(), 3);
    c.write_grant(AdminGrantRequest::Delete { id: "preset" }, &routes)
        .await
        .unwrap();
    c.write_grant(AdminGrantRequest::Delete { id: "models" }, &routes)
        .await
        .unwrap();
    let snapshot = c
        .write_grant(AdminGrantRequest::Delete { id: "read" }, &routes)
        .await
        .unwrap();
    assert!(snapshot.rules().is_empty());
    assert_eq!(
        c.write_grant(AdminGrantRequest::Delete { id: "read" }, &routes)
            .await
            .unwrap_err()
            .code,
        "grant_write_failed"
    );
}

async fn reads_assemble_documents_from_rows(backend: Backend) {
    let f = Fixture::new(backend).await;
    let routes = AdminGrantRoutes::new(Vec::new(), String::new()).unwrap();
    f.user("alice", "human", &["b", "a"]).await;
    f.user("bot", "service", &[]).await;
    f.assign(&format!("local|{}", subject("alice")), "admin")
        .await;
    f.bearer("gb_at_alice", "alice", LOCAL_AUDIENCE, &[], HOUR)
        .await;
    let mut hub = grant("hub", "authenticated", &["answer:read", "hub", "task:read"]);
    hub.projects = vec![B.into(), A.into()];
    f.control
        .write_grant(AdminGrantRequest::Create(&hub), &routes)
        .await
        .unwrap();
    let s = session(&f, AdminCredential::Bearer("gb_at_alice"))
        .await
        .unwrap();
    let read = async |request| -> Json {
        let document = f.control.admin_read(request, &s, 1 << 20).await.unwrap();
        serde_json::from_slice(&document.body).unwrap()
    };
    let roles = read(AdminReadRequest::Roles).await;
    assert_eq!(roles["roles"][0]["name"], "admin");
    assert_eq!(
        roles["roles"][1]["permissions"],
        json!(["projects.read", "session.read"])
    );
    let assignments = read(AdminReadRequest::Assignments).await;
    assert_eq!(assignments["bootstrap_only"], false);
    assert_eq!(assignments["assignments"][0]["role"], "admin");
    let users = read(AdminReadRequest::Users).await;
    assert_eq!(users["users"][0]["username"], "alice");
    assert_eq!(users["users"][0]["roles"], json!(["admin", "user"]));
    assert_eq!(users["users"][0]["teams"], json!(["a", "b"]));
    assert_eq!(users["users"][1]["kind"], "service");
    let projects = read(AdminReadRequest::Projects {
        provider_command: "graphit login",
    })
    .await;
    assert_eq!(projects["projects"][0]["id"], A);
    // The Answer module reads like the other modules.
    assert_eq!(
        projects["projects"][0]["capabilities"],
        json!(["answer:read", "hub", "task:read"])
    );
    assert_eq!(projects["provider_command"], "graphit login");
    let config = read(AdminReadRequest::Configuration { yaml: "a: 1" }).await;
    assert_eq!(config["yaml"], "a: 1");
    let document = f
        .control
        .admin_read(AdminReadRequest::Grants, &s, 1 << 20)
        .await
        .unwrap();
    let grants: Json = serde_json::from_slice(&document.body).unwrap();
    assert!(grants["revision"].as_i64().unwrap() > 0);
    assert_eq!(grants["rules"][0]["id"], "hub");
    // A document over the limit fails with the read's own code.
    let error = f
        .control
        .admin_read(AdminReadRequest::Users, &s, 16)
        .await
        .unwrap_err();
    assert_eq!(error.code, "users_read_failed");
}

async fn the_first_administrator_is_created_once(backend: Backend) {
    let f = Fixture::new(backend).await;
    let engine = broker_test_support::control::password_engine().await;
    let hash = engine
        .hash(PASSWORD, std::time::Instant::now() + HOUR)
        .await
        .unwrap();
    assert!(
        f.control
            .bootstrap_local_administrator("not-a-hash")
            .await
            .is_err()
    );
    f.control
        .bootstrap_local_administrator(&hash)
        .await
        .unwrap();
    assert_eq!(
        f.control
            .bootstrap_local_administrator(&hash)
            .await
            .unwrap_err()
            .code,
        "already_initialized"
    );
    assert_eq!(
        f.scalar(
            "SELECT password_change_required FROM local_users WHERE username='admin'",
            &[]
        )
        .await,
        1.into()
    );
    assert_eq!(
        f.scalar(
            "SELECT role FROM role_assignments WHERE subject='local|admin'",
            &[]
        )
        .await,
        "admin".into()
    );
}
