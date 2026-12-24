//! `/v1/ai-keys`: a person's AI credentials need the server's service credential and the
//! person's own token together, keep their kind, are stored encrypted and go with their owner.
use broker_presence::{AiKeysHttpConfig, USER_TOKEN, ai_keys_router};
use broker_test_support::{
    backend::Backend,
    backend_test,
    control::{Fixture, LOCAL_AUDIENCE, digester, rule, subject},
    server::Server,
};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use std::time::Duration;

backend_test!(
    keys_belong_to_one_person_and_are_stored_encrypted,
    each_kind_keeps_its_own_shape,
    migration_10_keeps_saved_keys,
    both_credentials_are_required,
    deleting_a_local_user_deletes_their_keys,
);

const TIMEOUT: Duration = Duration::from_secs(10);
const SERVER: &str = "gb_sc_server";
const KEY: &str = "sk-ant-first-key-0001";

async fn start(f: &Fixture) -> Server {
    f.grants(&[rule("server", "user", "graphit-server", &["ai_keys"], &[])])
        .await;
    f.user("graphit-server", "service", &[]).await;
    f.bearer(SERVER, "graphit-server", LOCAL_AUDIENCE, &[], TIMEOUT * 360)
        .await;
    Server::start(
        ai_keys_router(
            f.control.clone(),
            AiKeysHttpConfig {
                audience: LOCAL_AUDIENCE.into(),
                request_timeout: TIMEOUT,
            },
        )
        .unwrap(),
    )
    .await
}
async fn send(
    server: &Server,
    method: Method,
    path: &str,
    bearer: Option<&str>,
    user: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut builder = client.request(method, format!("http://{}{path}", server.address));
    if let Some(bearer) = bearer {
        builder = builder.bearer_auth(bearer);
    }
    if let Some(user) = user {
        builder = builder.header(USER_TOKEN, user);
    }
    if let Some(body) = body {
        builder = builder.json(&body);
    }
    let response = builder.send().await.unwrap();
    assert_eq!(response.headers()["cache-control"], "no-store");
    let status = response.status();
    let bytes = response.bytes().await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}
async fn save(server: &Server, user: &str, provider: &str, key: &str) -> (StatusCode, Value) {
    save_kind(server, user, provider, "api_key", key).await
}
async fn save_kind(
    server: &Server,
    user: &str,
    provider: &str,
    kind: &str,
    key: &str,
) -> (StatusCode, Value) {
    send(
        server,
        Method::PUT,
        &format!("/v1/ai-keys/{provider}"),
        Some(SERVER),
        Some(user),
        Some(json!({ "kind": kind, "key": key })),
    )
    .await
}
async fn read(server: &Server, user: &str, path: &str) -> Value {
    let (status, body) = send(server, Method::GET, path, Some(SERVER), Some(user), None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

async fn keys_belong_to_one_person_and_are_stored_encrypted(backend: Backend) {
    let f = Fixture::new(backend).await;
    let server = start(&f).await;
    let alice = f.jwt("alice", &[], json!({}));
    let bob = f.jwt("bob", &[], json!({}));
    assert_eq!(
        read(&server, &alice, "/v1/ai-keys").await,
        json!({"keys":[]})
    );

    let (status, body) = save(&server, &alice, "anthropic", KEY).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, _) = save(&server, &alice, "openai", "  sk-openai-key-of-alice-9876\n").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let listed = read(&server, &alice, "/v1/ai-keys").await;
    assert_eq!(listed["keys"][0]["provider"], "anthropic");
    assert_eq!(listed["keys"][0]["kind"], "api_key");
    assert_eq!(listed["keys"][0]["hint"], "0001");
    assert_eq!(listed["keys"][1]["hint"], "9876");
    assert!(listed["keys"][0]["updated_at"].is_string());
    assert!(!listed.to_string().contains("sk-"));
    assert_eq!(
        read(&server, &alice, "/v1/ai-key-secrets").await,
        json!({"keys":[
            {"provider":"anthropic","kind":"api_key","key":KEY},
            {"provider":"openai","kind":"api_key","key":"sk-openai-key-of-alice-9876"},
        ]})
    );
    for path in ["/v1/ai-keys", "/v1/ai-key-secrets"] {
        assert_eq!(read(&server, &bob, path).await, json!({"keys":[]}));
    }

    let stored = f
        .scalar(
            "SELECT secret_ciphertext FROM ai_credentials WHERE owner='alice' AND provider='anthropic'",
            &[],
        )
        .await;
    let stored = format!("{stored:?}");
    assert!(
        stored.contains("aik1.") && !stored.contains("sk-ant"),
        "{stored}"
    );

    // A saved key replaces the former one.
    let (status, _) = save(&server, &alice, "anthropic", "sk-ant-second-key-0002").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let secrets = read(&server, &alice, "/v1/ai-key-secrets").await;
    assert_eq!(secrets["keys"][0]["key"], "sk-ant-second-key-0002");
    assert_eq!(secrets["keys"].as_array().unwrap().len(), 2);

    // A ciphertext moved to another person does not open.
    f.exec(
        "UPDATE ai_credentials SET owner='bob' WHERE owner='alice' AND provider='openai'",
        &[],
    )
    .await;
    let (status, body) = send(
        &server,
        Method::GET,
        "/v1/ai-key-secrets",
        Some(SERVER),
        Some(&bob),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"]["code"], "ai_key_unreadable", "{body}");

    for _ in 0..2 {
        let (status, _) = send(
            &server,
            Method::DELETE,
            "/v1/ai-keys/anthropic",
            Some(SERVER),
            Some(&alice),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }
    assert_eq!(
        read(&server, &alice, "/v1/ai-keys").await,
        json!({"keys":[]})
    );

    for (provider, key) in [
        ("OpenAI", KEY),
        ("openai", ""),
        ("openai", "two words"),
        ("openai", "sk-é"),
        ("openai", "a\nb"),
    ] {
        let (status, body) = save(&server, &alice, provider, key).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{provider} {key}: {body}");
    }
    let (status, _) = save(&server, &alice, "openai", &"k".repeat(8193)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    server.stop().await;
}

async fn each_kind_keeps_its_own_shape(backend: Backend) {
    let f = Fixture::new(backend).await;
    let server = start(&f).await;
    let alice = f.jwt("alice", &[], json!({}));
    let token = "sk-ant-oat01-subscription-token-7777";
    let (status, body) = save_kind(&server, &alice, "anthropic", "subscription_token", token).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    // A login file keeps its lines; what is shown of it is the end of its digest.
    let file =
        "{\n  \"auth_mode\": \"chatgpt\",\n  \"tokens\": {\"refresh_token\": \"rt-secret\"}\n}";
    let (status, body) = save_kind(
        &server,
        &alice,
        "openai",
        "auth_file",
        &format!("\n{file}\n"),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let listed = read(&server, &alice, "/v1/ai-keys").await;
    assert_eq!(listed["keys"][0]["kind"], "subscription_token");
    assert_eq!(listed["keys"][0]["hint"], "7777");
    assert_eq!(listed["keys"][1]["kind"], "auth_file");
    let hint = listed["keys"][1]["hint"].as_str().unwrap();
    assert!(
        hint.len() == 4 && hint.bytes().all(|b| b.is_ascii_hexdigit()),
        "{hint}"
    );
    assert!(!listed.to_string().contains("secret"), "{listed}");
    let secrets = read(&server, &alice, "/v1/ai-key-secrets").await;
    assert_eq!(
        secrets,
        json!({"keys":[
            {"provider":"anthropic","kind":"subscription_token","key":token},
            {"provider":"openai","kind":"auth_file","key":file},
        ]})
    );
    // One credential per provider: another kind replaces it.
    let (status, _) = save(&server, &alice, "anthropic", "sk-ant-api-key-0003").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let listed = read(&server, &alice, "/v1/ai-keys").await;
    assert_eq!(listed["keys"][0]["kind"], "api_key");
    assert_eq!(listed["keys"].as_array().unwrap().len(), 2);

    for (kind, key) in [
        ("password", "x-0123456789"),
        ("subscription_token", "two words"),
        ("auth_file", "a\u{0}b"),
        ("auth_file", "  \n"),
    ] {
        let (status, body) = save_kind(&server, &alice, "openai", kind, key).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{kind}: {body}");
    }
    let (status, _) = save_kind(
        &server,
        &alice,
        "openai",
        "auth_file",
        &"x".repeat(64 * 1024 + 1),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // A body without a kind is not a save.
    let (status, _) = send(
        &server,
        Method::PUT,
        "/v1/ai-keys/openai",
        Some(SERVER),
        Some(&alice),
        Some(json!({"key": "sk-openai-0123456789"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    server.stop().await;
}

async fn migration_10_keeps_saved_keys(backend: Backend) {
    let f = Fixture::new(backend).await;
    let server = start(&f).await;
    let alice = f.jwt("alice", &[], json!({}));
    let (status, _) = save(&server, &alice, "anthropic", KEY).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    // A Broker before 0.10.0 kept the same sealed key in `ai_provider_keys`, without a kind.
    f.exec(
        "CREATE TABLE ai_provider_keys(owner VARCHAR(128) NOT NULL,provider VARCHAR(32) NOT NULL,\
         key_ciphertext TEXT NOT NULL,hint VARCHAR(8) NOT NULL,created_at BIGINT NOT NULL,\
         updated_at BIGINT NOT NULL,PRIMARY KEY(owner,provider))",
        &[],
    )
    .await;
    f.exec(
        "INSERT INTO ai_provider_keys(owner,provider,key_ciphertext,hint,created_at,updated_at) \
         SELECT owner,provider,secret_ciphertext,hint,created_at,updated_at FROM ai_credentials",
        &[],
    )
    .await;
    f.exec("DELETE FROM ai_credentials", &[]).await;
    f.exec("DELETE FROM schema_migrations WHERE version>=10", &[])
        .await;
    drop(f.harness.open().await.unwrap());
    assert_eq!(
        read(&server, &alice, "/v1/ai-key-secrets").await,
        json!({"keys":[{"provider":"anthropic","kind":"api_key","key":KEY}]})
    );
    // The old table is gone, and running the migration again changes nothing.
    f.exec("DELETE FROM schema_migrations WHERE version>=10", &[])
        .await;
    drop(f.harness.open().await.unwrap());
    let listed = read(&server, &alice, "/v1/ai-keys").await;
    assert_eq!(listed["keys"].as_array().unwrap().len(), 1);
    server.stop().await;
}

async fn both_credentials_are_required(backend: Backend) {
    let f = Fixture::new(backend).await;
    let server = start(&f).await;
    let alice = f.jwt("alice", &[], json!({}));
    let (status, _) = save(&server, &alice, "anthropic", KEY).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let requests = [
        (Method::GET, "/v1/ai-keys"),
        (Method::GET, "/v1/ai-key-secrets"),
        (Method::PUT, "/v1/ai-keys/anthropic"),
        (Method::DELETE, "/v1/ai-keys/anthropic"),
    ];
    for (method, path) in &requests {
        let body =
            (*method == Method::PUT).then(|| json!({"kind":"api_key","key":"sk-ant-replaced-key"}));
        let attempt =
            |bearer, user| send(&server, method.clone(), path, bearer, user, body.clone());
        // The person's token alone, as a web MCP connector holds it, even sent twice.
        for user in [None, Some(alice.as_str())] {
            let (status, _) = attempt(Some(alice.as_str()), user).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
        }
        // The server's credential alone, or with something that is not a person's token.
        for user in [None, Some("nonsense"), Some(SERVER)] {
            let (status, body) = attempt(Some(SERVER), user).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}");
            assert_eq!(body["error"]["code"], "user_unauthenticated", "{body}");
        }
        let (status, _) = attempt(None, Some(alice.as_str())).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // A person's bearer is refused even when a broad grant gives them every capability.
    f.alice("carol", &[]).await;
    f.grants(&[rule("all", "authenticated", "", &["*"], &[])])
        .await;
    let (status, _) = send(
        &server,
        Method::GET,
        "/v1/ai-key-secrets",
        Some("gb_at_carol"),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // So is a server without the capability.
    f.grants(&[rule("other", "authenticated", "", &["embeddings"], &[])])
        .await;
    let (status, _) = send(
        &server,
        Method::GET,
        "/v1/ai-key-secrets",
        Some(SERVER),
        Some(&alice),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    server.stop().await;
}

async fn deleting_a_local_user_deletes_their_keys(backend: Backend) {
    let f = Fixture::new(backend).await;
    let server = start(&f).await;
    f.user("dave", "human", &[]).await;
    // A local person's tokens name them by their OIDC subject.
    let owner = digester()
        .oidc_subject(b"local", subject("dave").as_bytes())
        .unwrap();
    let dave = f.jwt(owner.as_str(), &[], json!({}));
    let alice = f.jwt("alice", &[], json!({}));
    for user in [&dave, &alice] {
        let (status, _) = save(&server, user, "openai", "sk-openai-key-0123456").await;
        assert_eq!(status, StatusCode::NO_CONTENT);
    }
    f.control.delete_local_user("dave").await.unwrap();
    assert_eq!(
        read(&server, &dave, "/v1/ai-keys").await,
        json!({"keys":[]})
    );
    let kept = read(&server, &alice, "/v1/ai-keys").await;
    assert_eq!(kept["keys"].as_array().unwrap().len(), 1);
    server.stop().await;
}
