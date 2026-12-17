//! The mesh API over HTTP: indexing workers push (`indexing:work`, the branch's index job in
//! the repository pinned to the project, the Hub catalogue), document validation, `mesh:read` and the graph
//! with anonymous systems, system details, impact and the console's routes.
use broker_control::{AdminGrantRoutes, Error, Mesh, MeshCatalog};
use broker_presence::{
    AdminHttpConfig, AdminMesh, MeshHttp, MeshHttpConfig, admin_router, mesh_router,
};
use broker_test_support::{
    backend::Backend,
    control::{Fixture, LOCAL_AUDIENCE, password_engine, rule, subject},
    server::Server,
};
use futures_util::future::BoxFuture;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use std::{collections::BTreeMap, num::NonZeroUsize, sync::Arc, time::Duration};

const ORDERS: &str = "01D39ZY06FGSCTVN4T2V9PKHFZ";
const SHOP: &str = "01D39ZY06FGSCTVN4T2V9PKHG0";
const UNLISTED: &str = "01D39ZY06FGSCTVN4T2V9PKHG1";
/// Active in the Hub catalogue, but no registered repository is pinned to it.
const UNINDEXED: &str = "01D39ZY06FGSCTVN4T2V9PKHG2";
const DIGEST: &str = "2222222222222222222222222222222222222222222222222222222222222222";

/// ORDERS and SHOP are active in the Hub catalogue; UNLISTED is not.
struct Catalog;
impl MeshCatalog for Catalog {
    fn listed<'a>(
        &'a self,
        ids: &'a [String],
    ) -> BoxFuture<'a, Result<BTreeMap<String, String>, Error>> {
        Box::pin(async move {
            Ok(ids
                .iter()
                .filter_map(|id| match id.as_str() {
                    ORDERS => Some((id.clone(), "orders".to_owned())),
                    SHOP => Some((id.clone(), "shop".to_owned())),
                    UNINDEXED => Some((id.clone(), "loose".to_owned())),
                    _ => None,
                })
                .collect())
        })
    }
}

fn n(v: usize) -> NonZeroUsize {
    NonZeroUsize::new(v).unwrap()
}
async fn serve(f: &Fixture) -> (Server, String) {
    let mesh = Arc::new(Mesh::new(f.control.clone(), Duration::from_secs(20)));
    let api = mesh_router(
        f.control.clone(),
        MeshHttp {
            mesh: mesh.clone(),
            catalog: Arc::new(Catalog),
            config: MeshHttpConfig {
                audience: LOCAL_AUDIENCE.into(),
                request_timeout: Duration::from_secs(20),
            },
        },
    )
    .unwrap();
    let admin = admin_router(
        f.control.clone(),
        password_engine().await,
        AdminHttpConfig {
            request_timeout: Duration::from_secs(20),
            body_bytes: n(65536),
            response_json_bytes: n(1 << 20),
            local_audience: Some(LOCAL_AUDIENCE.into()),
            local_scopes: Vec::new(),
            cookie: None,
            provider_command: "graphit login".into(),
            configuration_yaml: "server: {}".into(),
            routes: Arc::new(AdminGrantRoutes::new(Vec::new(), String::new()).unwrap()),
            service_credential_audience: LOCAL_AUDIENCE.into(),
            service_credential_max_ttl: Duration::from_secs(86400),
            platform: Default::default(),
            indexing: None,
            mesh: Some(AdminMesh {
                mesh,
                catalog: Arc::new(Catalog),
            }),
        },
    )
    .unwrap();
    let server = Server::start(api.merge(admin)).await;
    let base = format!("http://{}", server.address);
    (server, base)
}

struct Reply {
    status: StatusCode,
    body: Value,
}
impl Reply {
    #[track_caller]
    fn error(&self, status: u16, code: &str) {
        assert_eq!(
            (self.status.as_u16(), self.body["error"]["code"].as_str()),
            (status, Some(code)),
            "{}",
            self.body
        );
    }
    #[track_caller]
    fn ok(&self) -> &Value {
        assert_eq!(self.status, StatusCode::OK, "{}", self.body);
        &self.body
    }
}
async fn call(
    base: &str,
    method: Method,
    path: &str,
    token: Option<&str>,
    body: Option<String>,
) -> Reply {
    let mut request = reqwest::Client::new().request(method, format!("{base}{path}"));
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    if let Some(body) = body {
        request = request
            .header("content-type", "application/json")
            .body(body);
    }
    let response = request.send().await.unwrap();
    let status = response.status();
    let bytes = response.bytes().await.unwrap();
    Reply {
        status,
        body: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    }
}
fn document(id: &str, name: &str, version: &str, body: Value) -> Value {
    let mut value = json!({
        "format": "graphit.mesh/v2", "project": {"id": id, "name": name}, "version": version,
        "generated_at": "2026-12-10T12:00:00Z", "digest": DIGEST,
    });
    value
        .as_object_mut()
        .unwrap()
        .extend(body.as_object().unwrap().clone());
    value
}
fn orders() -> Value {
    document(
        ORDERS,
        "orders",
        "main",
        json!({"aliases": ["orders-svc"], "interfaces": [{"kind":"http","identity":"GET /orders/{}","role":"serves"}]}),
    )
}
fn shop() -> Value {
    document(
        SHOP,
        "shop",
        "main",
        json!({"dependencies": [
            {"kind":"http","identity":"GET /orders/{}","role":"calls","origin":"agent",
             "target":{"project":ORDERS,"name":"orders"},
             "evidence":[{"path":"src/client.rs","start_line":10,"end_line":12}]},
            {"kind":"http","identity":"GET /ghosts","role":"calls",
             "target":{"project":UNLISTED,"name":"legacy"}},
            {"kind":"topic","identity":"kafka:payments","role":"subscribes"}
        ]}),
    )
}
/// Registers a repository pinned to `project`, as confirming a project in the console does.
async fn pin(f: &Fixture, n: u8, project: &str) {
    f.exec(
        "INSERT INTO indexing_repositories(id,name,url,host,provider,project_id,project_name,\
         default_branch,branch_include_json,branch_exclude_json,max_branches,\
         webhook_secret_ciphertext,submodules,partial_clone,enabled,revision,webhook_state,\
         created_by,created_at,updated_at) VALUES($1,$2,$3,'git.example','generic',$4,'x',\
         'main','[]','[]',10,'sealed',0,0,1,1,'manual','local|admin',1,1)",
        &[
            format!("01D39ZY06FGSCTVN4T2V9PKJ{n:02}").into(),
            format!("repo-{n}").into(),
            format!("git@git.example:team/repo-{n}.git").into(),
            project.into(),
        ],
    )
    .await;
}
/// Registers the worker of `owner` and leases it the index job of `branch` in repository `n`,
/// as the job API does.
async fn lease(f: &Fixture, n: u8, branch: &str, owner: &str) {
    f.exec(
        "INSERT INTO indexing_workers(worker_id,owner_subject,hostname,code_version,capacity,\
         active_jobs,ssh_public_keys_json,version_key,started_at,heartbeat_at) \
         SELECT 'worker-1',$1,'host','0.5.0',4,1,'[]',1,1,1 WHERE NOT EXISTS \
         (SELECT 1 FROM indexing_workers WHERE worker_id='worker-1')",
        &[owner.into()],
    )
    .await;
    f.exec(
        "INSERT INTO indexing_jobs(id,repository_id,kind,branch,branch_hash,commit_sha,\
         force_rebuild,state,priority,run_after,attempts,max_attempts,lease_owner,\
         lease_expires_at,lock_key,trigger_source,requested_by,created_at) \
         VALUES($1,$2,'index',$3,$4,'a',0,'leased',30,1,1,3,'worker-1',$5,$1,'webhook','',1)",
        &[
            format!("01D39ZY06FGSCTVN4T2V9PKK{n:02}").into(),
            format!("01D39ZY06FGSCTVN4T2V9PKJ{n:02}").into(),
            branch.into(),
            format!("{branch:0>64}").into(),
            i64::MAX.into(),
        ],
    )
    .await;
}
async fn put(base: &str, token: &str, id: &str, version: &str, body: &Value) -> Reply {
    call(
        base,
        Method::PUT,
        &format!("/v1/mesh/projects/{id}?version={version}"),
        Some(token),
        Some(body.to_string()),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mesh_http_contract() {
    let f = Fixture::new(Backend::Sqlite).await;
    let hour = Duration::from_secs(3600);
    for user in ["alice", "bob", "carol"] {
        f.user(user, "human", &[]).await;
        f.bearer(&format!("gb_at_{user}"), user, LOCAL_AUDIENCE, &[], hour)
            .await;
    }
    f.user("worker", "service", &[]).await;
    f.bearer("gb_sc_worker", "worker", LOCAL_AUDIENCE, &[], hour)
        .await;
    f.user("other", "service", &[]).await;
    f.bearer("gb_sc_other", "other", LOCAL_AUDIENCE, &[], hour)
        .await;
    f.assign(&format!("local|{}", subject("alice")), "admin")
        .await;
    f.assign(&format!("local|{}", subject("bob")), "user").await;
    f.grants(&[
        rule(
            "alice",
            "user",
            "alice",
            &["mesh:read"],
            &[ORDERS, SHOP, UNLISTED],
        ),
        rule("worker", "user", "worker", &["indexing:work"], &["*"]),
        rule("other", "user", "other", &["indexing:work"], &["*"]),
        rule("bob", "user", "bob", &["mesh:read"], &[SHOP]),
    ])
    .await;
    for (n, project) in [ORDERS, SHOP, UNLISTED].into_iter().enumerate() {
        pin(&f, n as u8, project).await;
        lease(&f, n as u8, "main", &format!("local|{}", subject("worker"))).await;
    }
    let (server, base) = serve(&f).await;
    let base = base.as_str();

    // Authentication comes first; then the worker's indexing:work.
    call(base, Method::GET, "/v1/mesh", None, None)
        .await
        .error(401, "unauthenticated");
    call(base, Method::GET, "/v1/mesh", Some("gb_at_nobody"), None)
        .await
        .error(401, "unauthenticated");
    put(base, "gb_at_bob", SHOP, "main", &shop())
        .await
        .error(403, "forbidden");
    put(base, "gb_at_alice", SHOP, "main", &shop())
        .await
        .error(403, "forbidden");
    // The worker's credential pushes the branch it is indexing; 204, also unchanged.
    let worker = "gb_sc_worker";
    assert_eq!(
        put(base, worker, SHOP, "main", &shop()).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        put(base, worker, SHOP, "main", &shop()).await.status,
        StatusCode::NO_CONTENT
    );
    // A branch it holds no index job for is refused, and so is another credential with
    // indexing:work.
    let mut release = shop();
    release["version"] = json!("release/1");
    put(base, worker, SHOP, "release/1", &release)
        .await
        .error(403, "forbidden");
    put(base, "gb_sc_other", SHOP, "main", &shop())
        .await
        .error(403, "forbidden");
    // A project no registered repository is pinned to is refused, even if the Hub lists it.
    let loose = document(UNINDEXED, "loose", "main", json!({}));
    put(base, worker, UNINDEXED, "main", &loose)
        .await
        .error(403, "forbidden");
    // A project the Hub catalogue does not list yet is kept, and stays out of the mesh.
    let unlisted = document(UNLISTED, "ghost", "main", json!({}));
    assert_eq!(
        put(base, worker, UNLISTED, "main", &unlisted).await.status,
        StatusCode::NO_CONTENT
    );

    // Validation: the version, the path's project, the format, evidence, size and the query.
    call(
        base,
        Method::PUT,
        &format!("/v1/mesh/projects/{ORDERS}"),
        Some(worker),
        Some(orders().to_string()),
    )
    .await
    .error(400, "invalid_version");
    put(base, worker, "not-a-project", "main", &orders())
        .await
        .error(400, "invalid_project");
    let mut dev = orders();
    dev["version"] = json!("dev");
    put(base, worker, ORDERS, "main", &dev)
        .await
        .error(400, "invalid_mesh_document");
    put(base, worker, SHOP, "main", &orders())
        .await
        .error(400, "invalid_mesh_document");
    let mut bad = orders();
    bad["format"] = json!("graphit.mesh/v0");
    let reply = put(base, worker, ORDERS, "main", &bad).await;
    reply.error(400, "invalid_mesh_document");
    assert_eq!(reply.body["error"]["field"], "format");
    // A graphit.mesh/v1 document (extracted from code) is refused for its format.
    let mut old = orders();
    old["format"] = json!("graphit.mesh/v1");
    old["interfaces"][0]["confidence"] = json!("high");
    let reply = put(base, worker, ORDERS, "main", &old).await;
    reply.error(400, "invalid_mesh_document");
    assert_eq!(reply.body["error"]["reason"], "unsupported");
    let mut bad = shop();
    bad["dependencies"][0]["target"]["external"] = json!("stripe");
    let reply = put(base, worker, SHOP, "main", &bad).await;
    assert_eq!(reply.body["error"]["reason"], "target");
    let mut bad = shop();
    bad["dependencies"][0]["evidence"][0]["path"] = json!("/home/me/src/client.rs");
    let reply = put(base, worker, SHOP, "main", &bad).await;
    assert_eq!(reply.body["error"]["reason"], "evidence_path");
    let mut bad = orders();
    bad["surprise"] = json!(true);
    put(base, worker, ORDERS, "main", &bad)
        .await
        .error(400, "invalid_mesh_document");
    let huge = format!("{{\"pad\":\"{}\"}}", "x".repeat(8 * 1024 * 1024 + 1));
    call(
        base,
        Method::PUT,
        &format!("/v1/mesh/projects/{ORDERS}?version=main"),
        Some(worker),
        Some(huge),
    )
    .await
    .error(413, "body_too_large");
    call(
        base,
        Method::GET,
        "/v1/mesh?version=newest",
        Some("gb_at_alice"),
        None,
    )
    .await
    .error(400, "invalid_query");
    call(
        base,
        Method::GET,
        "/v1/mesh?kind=smtp",
        Some("gb_at_alice"),
        None,
    )
    .await
    .error(400, "invalid_kind");
    call(
        base,
        Method::GET,
        "/v1/mesh?other=1",
        Some("gb_at_alice"),
        None,
    )
    .await
    .error(400, "invalid_query");

    assert_eq!(
        put(base, worker, ORDERS, "main", &orders()).await.status,
        StatusCode::NO_CONTENT
    );

    // Alice reads both systems; the shop call resolves to orders.
    let graph = call(base, Method::GET, "/v1/mesh", Some("gb_at_alice"), None).await;
    let graph = graph.ok();
    assert_eq!(graph["format"], "graphit.mesh.graph/v2");
    assert_eq!(graph["scope"], "broker");
    // The two systems, then the project the Broker does not know, drawn from shop's entry.
    assert_eq!(graph["systems"].as_array().unwrap().len(), 3);
    let ghost = &graph["systems"][2];
    assert_eq!(
        (&ghost["id"], &ghost["name"], &ghost["mapped"]),
        (&json!(UNLISTED), &json!("legacy"), &json!(false))
    );
    let ghosts = graph["edges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["identity"] == "GET /ghosts")
        .unwrap();
    assert_eq!(ghosts["status"], "unresolved");
    assert_eq!(ghosts["to"], json!({"system": UNLISTED, "version": ""}));
    assert!(
        graph["systems"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["node"] == "project")
    );
    let resolved = graph["edges"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["status"] == "resolved")
        .unwrap();
    assert_eq!(resolved["to"], json!({"system": ORDERS, "version": "main"}));
    assert_eq!(resolved["origins"], json!(["agent"]));
    let kinds = call(
        base,
        Method::GET,
        "/v1/mesh?kind=topic&version=all",
        Some("gb_at_alice"),
        None,
    )
    .await;
    assert_eq!(kinds.ok()["edges"].as_array().unwrap().len(), 1);

    // Bob reads shop only: orders is an anonymous node that keeps its edges.
    let graph = call(base, Method::GET, "/v1/mesh", Some("gb_at_bob"), None).await;
    let text = graph.ok().to_string();
    assert!(!text.contains(ORDERS) && !text.contains("orders-svc"));
    // The unknown project shop points at stays visible to a reader of shop.
    assert!(text.contains(UNLISTED) && text.contains("legacy"));
    let anonymous = graph.body["systems"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["anonymous"] == true)
        .unwrap();
    assert_eq!(anonymous["id"], "anon:1");
    assert_eq!(anonymous["name"], Value::Null);
    assert!(
        graph.body["edges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["to"]["system"] == "anon:1")
    );
    // Carol reads nothing: edges between two hidden systems are dropped, and so are the hidden
    // systems no remaining edge names.
    let graph = call(base, Method::GET, "/v1/mesh", Some("gb_at_carol"), None).await;
    assert_eq!(graph.ok()["systems"], json!([]));
    assert_eq!(graph.body["edges"], json!([]));

    // System detail needs mesh:read on that project.
    call(
        base,
        Method::GET,
        &format!("/v1/mesh/projects/{ORDERS}"),
        Some("gb_at_bob"),
        None,
    )
    .await
    .error(403, "forbidden");
    let detail = call(
        base,
        Method::GET,
        &format!("/v1/mesh/projects/{SHOP}"),
        Some("gb_at_bob"),
        None,
    )
    .await;
    let detail = detail.ok();
    assert_eq!(detail["format"], "graphit.mesh.system/v2");
    assert_eq!(detail["document"]["project"]["id"], SHOP);
    assert_eq!(detail["outbound"].as_array().unwrap().len(), 3);
    assert_eq!(detail["inbound"].as_array().unwrap().len(), 0);
    call(
        base,
        Method::GET,
        &format!("/v1/mesh/projects/{SHOP}?version=dev"),
        Some("gb_at_bob"),
        None,
    )
    .await
    .error(404, "mesh_system_not_found");
    call(
        base,
        Method::GET,
        &format!("/v1/mesh/projects/{UNLISTED}"),
        Some("gb_at_alice"),
        None,
    )
    .await
    .error(404, "mesh_system_not_found");
    let detail = call(
        base,
        Method::GET,
        &format!("/v1/mesh/projects/{ORDERS}?version=main"),
        Some("gb_at_alice"),
        None,
    )
    .await;
    assert_eq!(detail.ok()["inbound"].as_array().unwrap().len(), 1);

    // Impact: shop consumes orders' route.
    let impact = call(
        base,
        Method::GET,
        "/v1/mesh/impact?project=orders&kind=http&identity=GET%20%2Forders%2F%7B%7D",
        Some("gb_at_alice"),
        None,
    )
    .await;
    let impact = impact.ok();
    assert_eq!(impact["format"], "graphit.mesh.impact/v2");
    assert_eq!(
        impact["origin"],
        json!({"system": ORDERS, "version": "main"})
    );
    assert_eq!(impact["systems"][0]["system"]["id"], SHOP);
    assert_eq!(impact["systems"][0]["system"]["node"], "project");
    assert_eq!(impact["systems"][0]["depth"], 1);
    // The edges on the paths come with the answer.
    assert_eq!(impact["edges"].as_array().unwrap().len(), 1);
    assert_eq!(impact["edges"][0]["id"], impact["systems"][0]["path"][0]);
    assert_eq!(impact["edges"][0]["from"]["system"], SHOP);
    // By name, a system the caller cannot read is not found; by id it is forbidden.
    call(
        base,
        Method::GET,
        "/v1/mesh/impact?project=orders&kind=http&identity=x",
        Some("gb_at_bob"),
        None,
    )
    .await
    .error(404, "mesh_system_not_found");
    call(
        base,
        Method::GET,
        &format!("/v1/mesh/impact?project={ORDERS}&kind=http&identity=x"),
        Some("gb_at_bob"),
        None,
    )
    .await
    .error(403, "forbidden");
    call(
        base,
        Method::GET,
        &format!("/v1/mesh/impact?project={SHOP}&kind=http&identity=x&depth=deep"),
        Some("gb_at_bob"),
        None,
    )
    .await
    .error(400, "invalid_depth");
    // A depth out of range is clamped to 1..8; no identity means every interface of the kind.
    let deep = call(
        base,
        Method::GET,
        &format!("/v1/mesh/impact?project={SHOP}&kind=http&depth=11"),
        Some("gb_at_bob"),
        None,
    )
    .await;
    assert_eq!(deep.ok()["systems"], json!([]));
    let any = call(
        base,
        Method::GET,
        &format!("/v1/mesh/impact?project={ORDERS}&kind=http"),
        Some("gb_at_alice"),
        None,
    )
    .await;
    assert_eq!(any.ok()["identity"], "");
    assert_eq!(any.body["systems"][0]["path"].as_array().unwrap().len(), 1);

    // orders adds a route and renames another: the latest answers, and so does the past.
    let mut changed = orders();
    changed["interfaces"] = json!([{"kind":"http","identity":"GET /v2/orders/{}","role":"serves"}]);
    put(base, worker, ORDERS, "main", &changed).await;
    let get =
        async |path: &str, token: &str| call(base, Method::GET, path, Some(token), None).await;
    let alice = "gb_at_alice";
    let history = get(&format!("/v1/mesh/projects/{ORDERS}/history"), alice).await;
    let history = history.ok().clone();
    assert_eq!(history["format"], "graphit.mesh.history/v1");
    assert_eq!(history["revisions"][0]["revision"], 2);
    assert_eq!(history["revisions"][0]["latest"], true);
    assert_eq!(history["next"], Value::Null);
    let first = history["revisions"][1]["recorded_at"].as_str().unwrap();
    let statuses = |graph: &Value| -> Vec<String> {
        graph["edges"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["to"]["system"] == ORDERS)
            .map(|e| e["status"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(statuses(get("/v1/mesh", alice).await.ok()), ["drift"]);
    let past = get(&format!("/v1/mesh?at={first}"), alice).await;
    assert_eq!(past.ok()["as_of"], first);
    assert_eq!(statuses(&past.body), ["resolved"]);
    let detail = get(&format!("/v1/mesh/projects/{ORDERS}?revision=1"), alice).await;
    assert_eq!(detail.ok()["revision"]["revision"], 1);
    assert_eq!(detail.body["inbound"].as_array().unwrap().len(), 1);
    let detail = get(&format!("/v1/mesh/projects/{ORDERS}"), alice).await;
    assert_eq!(detail.ok()["revision"]["revision"], 2);
    assert_eq!(detail.body.get("as_of"), None);
    let impact = get(
        &format!("/v1/mesh/impact?project={ORDERS}&kind=http&identity=GET%20%2Forders%2F%7B%7D&revision=1"),
        alice,
    )
    .await;
    assert_eq!(impact.ok()["systems"][0]["system"]["id"], SHOP);
    assert_eq!(impact.body["as_of"], first);
    let compared = get(
        &format!("/v1/mesh/projects/{ORDERS}/compare?from=1&to=2"),
        alice,
    )
    .await;
    assert_eq!(compared.ok()["changes"].as_array().unwrap().len(), 2);
    let found = get("/v1/mesh/search?q=%2Forders%2F%7B%7D&kind=http", alice).await;
    assert_eq!(found.ok()["format"], "graphit.mesh.search/v1");
    assert!(
        found.body["hits"]
            .as_array()
            .unwrap()
            .iter()
            .any(|h| h["system"]["id"] == ORDERS && h["current"] == false)
    );
    // Grants decide over the past as over the present.
    let bob = "gb_at_bob";
    let past = get(&format!("/v1/mesh?at={first}"), bob).await;
    assert!(!past.ok().to_string().contains(ORDERS));
    let found = get("/v1/mesh/search", bob).await;
    assert!(!found.ok()["hits"].as_array().unwrap().is_empty());
    assert!(
        found.body["hits"]
            .as_array()
            .unwrap()
            .iter()
            .all(|h| h["system"]["id"] == SHOP)
    );
    for path in ["history", "compare?from=1"] {
        get(&format!("/v1/mesh/projects/{ORDERS}/{path}"), bob)
            .await
            .error(403, "forbidden");
        get(&format!("/admin/api/v1/mesh/projects/{ORDERS}/{path}"), bob)
            .await
            .error(403, "admin_forbidden");
        get(
            &format!("/admin/api/v1/mesh/projects/{ORDERS}/{path}"),
            alice,
        )
        .await
        .ok();
    }
    get(
        &format!("/admin/api/v1/mesh/projects/{ORDERS}?revision=1"),
        bob,
    )
    .await
    .error(403, "admin_forbidden");
    let found = get("/admin/api/v1/mesh/search?q=v2", bob).await;
    assert_eq!(found.ok()["total"], 0);
    let found = get("/admin/api/v1/mesh/search?q=v2", alice).await;
    assert_eq!(found.ok()["total"], 1);
    let past = get(&format!("/admin/api/v1/mesh?at={first}"), alice).await;
    assert_eq!(statuses(past.ok()), ["resolved"]);
    // Refusals.
    get("/v1/mesh?at=yesterday", alice)
        .await
        .error(400, "invalid_time");
    get("/v1/mesh?revision=1", alice)
        .await
        .error(400, "invalid_query");
    get(
        &format!("/v1/mesh/projects/{ORDERS}?revision=1&at=2026-12-17"),
        alice,
    )
    .await
    .error(400, "invalid_query");
    get(&format!("/v1/mesh/projects/{ORDERS}?revision=9"), alice)
        .await
        .error(404, "mesh_revision_not_found");
    get(&format!("/v1/mesh/projects/{ORDERS}/compare?from=9"), alice)
        .await
        .error(404, "mesh_revision_not_found");
    // The history of a project the catalogue does not list yet is kept for those granted it.
    let kept = get(&format!("/v1/mesh/projects/{UNLISTED}/history"), alice).await;
    assert_eq!(kept.status, StatusCode::OK);
    assert_eq!(kept.body["revisions"][0]["revision"], json!(1));
    get(&format!("/v1/mesh/projects/{UNINDEXED}/history"), alice)
        .await
        .error(403, "forbidden");

    // The console: an administrator sees everything, a user through their own grants.
    let admin = call(
        base,
        Method::GET,
        "/admin/api/v1/mesh",
        Some("gb_at_alice"),
        None,
    )
    .await;
    assert!(
        admin.ok()["systems"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| s["anonymous"] == false)
    );
    let user = call(
        base,
        Method::GET,
        "/admin/api/v1/mesh?version=all",
        Some("gb_at_bob"),
        None,
    )
    .await;
    assert_eq!(
        user.ok()["systems"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| s["anonymous"] == true)
            .count(),
        1
    );
    call(
        base,
        Method::GET,
        &format!("/admin/api/v1/mesh/projects/{ORDERS}"),
        Some("gb_at_bob"),
        None,
    )
    .await
    .error(403, "admin_forbidden");
    let detail = call(
        base,
        Method::GET,
        &format!("/admin/api/v1/mesh/projects/{ORDERS}"),
        Some("gb_at_alice"),
        None,
    )
    .await;
    assert_eq!(detail.ok()["system"]["name"], "orders");
    // Every signed-in person may open My projects and the console's mesh, through their grants.
    let carol = call(
        base,
        Method::GET,
        "/admin/api/v1/mesh",
        Some("gb_at_carol"),
        None,
    )
    .await;
    assert_eq!(carol.ok()["systems"], json!([]));

    // Nobody deletes a document: the Broker drops it once its branch is no longer indexed.
    let path = format!("/v1/mesh/projects/{ORDERS}?version=main");
    assert_eq!(
        call(base, Method::DELETE, &path, Some(worker), None)
            .await
            .status,
        StatusCode::METHOD_NOT_ALLOWED
    );
    server.stop().await;
}
