//! The mesh store on every backend: documents persist with their resolution, a recompute only
//! writes what changed, the catalogue decides which projects take part, concurrent pushes
//! serialise, and grants decide which systems a caller reads.
use broker_control::{
    Action, Listing, Mesh, MeshCatalog, Module,
    db::Value,
    mesh::wire::{EdgeStatus, MeshDocument},
};
use broker_test_support::{
    backend::Backend,
    backend_test,
    control::{Fixture, rule},
};
use futures_util::future::BoxFuture;
use serde_json::{Value as Json, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

backend_test!(
    documents_persist_with_their_resolution,
    the_catalogue_decides_which_projects_take_part,
    concurrent_pushes_take_turns,
    large_documents_round_trip,
    grants_select_readable_systems,
    pushes_follow_registered_repositories,
);

const ORDERS: &str = "01D39ZY06FGSCTVN4T2V9PKHFZ";
const SHOP: &str = "01D39ZY06FGSCTVN4T2V9PKHG0";
const DIGEST: &str = "1111111111111111111111111111111111111111111111111111111111111111";

#[derive(Default)]
struct Catalog(Mutex<BTreeMap<String, String>>);
impl Catalog {
    fn with(projects: &[(&str, &str)]) -> Arc<Self> {
        let catalog = Self::default();
        catalog.set(projects);
        Arc::new(catalog)
    }
    fn set(&self, projects: &[(&str, &str)]) {
        *self.0.lock().unwrap() = projects
            .iter()
            .map(|(id, name)| ((*id).to_owned(), (*name).to_owned()))
            .collect();
    }
}
impl MeshCatalog for Catalog {
    fn listed<'a>(
        &'a self,
        ids: &'a [String],
    ) -> BoxFuture<'a, Result<BTreeMap<String, String>, broker_control::Error>> {
        let all = self.0.lock().unwrap().clone();
        Box::pin(async move { Ok(all.into_iter().filter(|(id, _)| ids.contains(id)).collect()) })
    }
}

fn document(id: &str, name: &str, version: &str, body: Json) -> MeshDocument {
    let mut value = json!({
        "format": "graphit.mesh/v1", "project": {"id": id, "name": name}, "version": version,
        "generated_at": "2026-12-10T12:00:00Z", "digest": DIGEST,
    });
    value
        .as_object_mut()
        .unwrap()
        .extend(body.as_object().unwrap().clone());
    serde_json::from_value(value).unwrap()
}
fn orders(version: &str) -> MeshDocument {
    document(
        ORDERS,
        "orders",
        version,
        json!({"interfaces": [{"kind":"http","identity":"GET /orders/{}","role":"serves"}]}),
    )
}
fn shop() -> MeshDocument {
    document(
        SHOP,
        "shop",
        "main",
        json!({"dependencies": [{"kind":"http","identity":"GET /orders/{}","role":"calls",
            "evidence":[{"path":"src/client.rs","start_line":10,"end_line":12}]}]}),
    )
}
fn mesh(f: &Fixture) -> Mesh {
    Mesh::new(f.control.clone(), Duration::from_secs(30))
}
async fn push(mesh: &Mesh, catalog: &Catalog, document: &MeshDocument) -> bool {
    let listing = mesh
        .listing(catalog, Some(&document.project.id))
        .await
        .unwrap();
    mesh.put(document, &listing).await.unwrap()
}
async fn count(f: &Fixture, table: &str) -> i64 {
    match f
        .scalar(&format!("SELECT COUNT(*) FROM {table}"), &[])
        .await
    {
        Value::Int(n) => n,
        other => panic!("{other:?}"),
    }
}

async fn documents_persist_with_their_resolution(backend: Backend) {
    let f = Fixture::new(backend).await;
    let mesh = mesh(&f);
    let catalog = Catalog::with(&[(ORDERS, "orders"), (SHOP, "shop")]);
    assert!(push(&mesh, &catalog, &shop()).await);
    let snapshot = mesh.snapshot().await.unwrap();
    assert_eq!(snapshot.systems.len(), 1);
    assert_eq!(snapshot.edges[0].status, EdgeStatus::Unresolved);
    assert!(push(&mesh, &catalog, &orders("main")).await);
    let snapshot = mesh.snapshot().await.unwrap();
    assert_eq!(snapshot.systems.len(), 2);
    assert_eq!(snapshot.edges.len(), 1);
    let edge = &snapshot.edges[0];
    assert_eq!(edge.status, EdgeStatus::Resolved);
    assert_eq!(edge.to.as_ref().unwrap().system, ORDERS);
    assert_eq!(edge.evidence[0].path, "src/client.rs");
    // An edge id names its provider, so the resolved edge replaced the unresolved one.
    assert_eq!(count(&f, "mesh_edges").await, 1);
    assert_eq!(
        f.scalar("SELECT to_project FROM mesh_edges", &[]).await,
        Value::Text(ORDERS.into())
    );
    // The same document again changes nothing; a later generated_at dates the system.
    let revision = f.scalar("SELECT revision FROM mesh_state", &[]).await;
    assert!(!push(&mesh, &catalog, &orders("main")).await);
    assert_eq!(
        f.scalar("SELECT revision FROM mesh_state", &[]).await,
        revision
    );
    let mut again = orders("main");
    again.generated_at = "2026-12-11T00:00:00Z".into();
    assert!(push(&mesh, &catalog, &again).await);
    assert_eq!(
        mesh.snapshot()
            .await
            .unwrap()
            .system(ORDERS)
            .unwrap()
            .generated_at,
        "2026-12-11T00:00:00Z"
    );
    // Another version of orders is a second document of the same system.
    assert!(push(&mesh, &catalog, &orders("release/1")).await);
    let snapshot = mesh.snapshot().await.unwrap();
    let system = snapshot.system(ORDERS).unwrap();
    assert_eq!(system.versions, ["main", "release/1"]);
    assert_eq!(system.default_version, "main");
    assert_eq!(
        mesh.document(ORDERS, "release/1").await.unwrap(),
        Some(orders("release/1"))
    );
    // Deleting main leaves release/1 as the default; deleting it again finds nothing.
    let listing = mesh.listing(&*catalog, None).await.unwrap();
    assert!(mesh.delete(ORDERS, "main", &listing).await.unwrap());
    assert!(!mesh.delete(ORDERS, "main", &listing).await.unwrap());
    let snapshot = mesh.snapshot().await.unwrap();
    assert_eq!(
        snapshot.system(ORDERS).unwrap().default_version,
        "release/1"
    );
    assert_eq!(snapshot.edges[0].to.as_ref().unwrap().version, "release/1");
    assert_eq!(count(&f, "mesh_documents").await, 2);
}

async fn the_catalogue_decides_which_projects_take_part(backend: Backend) {
    let f = Fixture::new(backend).await;
    let mesh = mesh(&f);
    let catalog = Catalog::with(&[(ORDERS, "orders"), (SHOP, "shop")]);
    push(&mesh, &catalog, &orders("main")).await;
    push(&mesh, &catalog, &shop()).await;
    assert!(!mesh.reconcile(&*catalog).await.unwrap());
    // orders leaves the catalogue: it drops out and shop's call is unresolved again.
    catalog.set(&[(SHOP, "shop")]);
    assert!(mesh.reconcile(&*catalog).await.unwrap());
    let snapshot = mesh.snapshot().await.unwrap();
    assert_eq!(snapshot.systems.len(), 1);
    assert_eq!(snapshot.edges[0].status, EdgeStatus::Unresolved);
    // Its document stays, so it comes back (renamed) without a new push.
    catalog.set(&[(ORDERS, "orders-api"), (SHOP, "shop")]);
    assert!(mesh.reconcile(&*catalog).await.unwrap());
    let snapshot = mesh.snapshot().await.unwrap();
    assert_eq!(snapshot.system(ORDERS).unwrap().name, "orders-api");
    assert_eq!(snapshot.edges[0].status, EdgeStatus::Resolved);
    // A listing that did not ask about a project keeps that project as it was.
    let partial = Listing {
        checked: [SHOP.to_owned()].into(),
        listed: [(SHOP.to_owned(), "shop".to_owned())].into(),
    };
    let mut changed = shop();
    changed.aliases = vec!["shop-svc".into()];
    assert!(mesh.put(&changed, &partial).await.unwrap());
    assert_eq!(mesh.snapshot().await.unwrap().systems.len(), 2);
}

async fn concurrent_pushes_take_turns(backend: Backend) {
    let f = Fixture::new(backend).await;
    let mesh = Arc::new(mesh(&f));
    // Every push was cleared with the catalogue before the race.
    let listing = Listing {
        checked: [ORDERS.to_owned(), SHOP.to_owned()].into(),
        listed: [
            (ORDERS.to_owned(), "orders".to_owned()),
            (SHOP.to_owned(), "shop".to_owned()),
        ]
        .into(),
    };
    let mut tasks = Vec::new();
    for n in 0..6 {
        let mesh = mesh.clone();
        let listing = listing.clone();
        tasks.push(tokio::spawn(async move {
            let document = if n % 2 == 0 {
                orders(&format!("v{n}"))
            } else {
                let mut shop = shop();
                shop.version = format!("v{n}");
                shop
            };
            mesh.put(&document, &listing).await.unwrap()
        }));
    }
    for task in tasks {
        assert!(task.await.unwrap());
    }
    let snapshot = mesh.snapshot().await.unwrap();
    assert_eq!(snapshot.systems.len(), 2);
    // Every shop version calls orders' default (most recent) version.
    assert_eq!(snapshot.edges.len(), 3);
    assert!(
        snapshot
            .edges
            .iter()
            .all(|e| e.status == EdgeStatus::Resolved)
    );
    assert_eq!(
        f.scalar("SELECT revision FROM mesh_state", &[]).await,
        Value::Int(6)
    );
}

async fn large_documents_round_trip(backend: Backend) {
    let f = Fixture::new(backend).await;
    let mesh = mesh(&f);
    let catalog = Catalog::with(&[(ORDERS, "orders")]);
    let interfaces: Vec<Json> = (0..20_000)
        .map(|n| json!({"kind":"http","identity":format!("GET /resource-{n}/{{}}"),"role":"serves","note":"x".repeat(40)}))
        .collect();
    let big = document(
        ORDERS,
        "orders",
        &"v".repeat(255),
        json!({"interfaces": interfaces}),
    );
    assert!(serde_json::to_vec(&big).unwrap().len() > 1_000_000);
    assert!(push(&mesh, &catalog, &big).await);
    assert_eq!(
        mesh.document(ORDERS, &big.version).await.unwrap(),
        Some(big)
    );
    assert_eq!(mesh.snapshot().await.unwrap().systems[0].interfaces, 20_000);
}

async fn grants_select_readable_systems(backend: Backend) {
    let f = Fixture::new(backend).await;
    let alice = f.alice("alice", &["platform"]).await;
    f.grants(&[
        rule("read", "team", "platform", &["mesh:read"], &[ORDERS]),
        rule("tasks", "user", "alice", &["task:read", "*:write"], &[SHOP]),
    ])
    .await;
    let readable = f
        .control
        .granted_projects(&alice, Module::Mesh, Action::Read, [ORDERS, SHOP])
        .await
        .unwrap();
    assert_eq!(readable.into_iter().collect::<Vec<_>>(), [ORDERS]);
    // The mesh is read-only: no grant gives a write on it.
    let write = f
        .control
        .granted_projects(&alice, Module::Mesh, Action::Write, [ORDERS, SHOP])
        .await
        .unwrap_err();
    assert_eq!(write.code, "invalid_operation");
}

async fn pushes_follow_registered_repositories(backend: Backend) {
    let f = Fixture::new(backend).await;
    let mesh = Mesh::new(f.control.clone(), Duration::from_secs(20));
    assert!(!mesh.indexed(ORDERS).await.unwrap());
    f.exec(
        "INSERT INTO indexing_repositories(id,name,url,host,provider,project_id,project_name,\
         default_branch,branch_include_json,branch_exclude_json,max_branches,\
         webhook_secret_ciphertext,submodules,partial_clone,enabled,revision,webhook_state,\
         created_by,created_at,updated_at) VALUES('01D39ZY06FGSCTVN4T2V9PKJ00','orders',\
         'git@git.example:orders.git','git.example','generic',$1,'orders','main','[]','[]',10,\
         'sealed',0,0,1,1,'manual','local|admin',1,1)",
        &[ORDERS.into()],
    )
    .await;
    assert!(mesh.indexed(ORDERS).await.unwrap());
    assert!(!mesh.indexed(SHOP).await.unwrap());
    // A repository being deleted no longer feeds the mesh.
    f.exec("UPDATE indexing_repositories SET deleting_at=5", &[])
        .await;
    assert!(!mesh.indexed(ORDERS).await.unwrap());
}
