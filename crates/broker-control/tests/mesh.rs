//! The mesh store on every backend: documents persist with their resolution, a recompute only
//! writes what changed, a document lives as long as its branch is indexed, the catalogue
//! decides which projects take part, concurrent pushes serialise, only the worker indexing a
//! branch pushes it, grants decide which systems a caller reads, resources keep their owners,
//! projects only others point at follow the catalogue, and every change stays readable.
use broker_control::{
    Action, Listing, Mesh, MeshCatalog, Module,
    db::Value,
    mesh::{
        From,
        history::{ChangeKind, SearchResult, parse_moment, search},
        view::VersionMode,
        wire::{EdgeStatus, MeshDocument, NodeType, Scope},
    },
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
    documents_follow_their_branches,
    the_catalogue_decides_which_projects_take_part,
    concurrent_pushes_take_turns,
    large_documents_round_trip,
    grants_select_readable_systems,
    pushes_need_the_branch_lease,
    resources_keep_their_owners,
    unmapped_projects_follow_the_catalogue,
    migration_6_drops_v1_documents,
    every_change_is_a_revision_and_the_past_stays_readable,
    migration_8_starts_the_history_from_the_stored_documents,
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
        "format": "graphit.mesh/v2", "project": {"id": id, "name": name}, "version": version,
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
            "target": {"project": ORDERS, "name": "orders"}, "note": "cart page",
            "evidence":[{"path":"src/client.rs","start_line":10,"end_line":12}]}]}),
    )
}
fn mesh(f: &Fixture) -> Mesh {
    Mesh::new(f.control.clone(), Duration::from_secs(30))
}
async fn push(mesh: &Mesh, catalog: &Catalog, document: &MeshDocument) -> bool {
    let listing = mesh.listing(catalog, Some(document)).await.unwrap();
    mesh.put(document, &listing).await.unwrap()
}
/// The repository id pinned to `project` by [`pin`].
fn repository(n: u8) -> String {
    format!("01D39ZY06FGSCTVN4T2V9PKJ{n:02}")
}
/// Registers repository `n` pinned to `project` with `branches` indexed, as the Broker's
/// indexing does.
async fn pin(f: &Fixture, n: u8, project: &str, branches: &[&str]) {
    f.exec(
        "INSERT INTO indexing_repositories(id,name,url,host,provider,project_id,project_name,\
         default_branch,branch_include_json,branch_exclude_json,max_branches,\
         webhook_secret_ciphertext,submodules,partial_clone,enabled,revision,webhook_state,\
         created_by,created_at,updated_at) VALUES($1,$2,$3,'git.example','generic',$4,'x',\
         'main','[]','[]',10,'sealed',0,0,1,1,'manual','local|admin',1,1)",
        &[
            repository(n).into(),
            format!("repo-{n}").into(),
            format!("git@git.example:team/repo-{n}.git").into(),
            project.into(),
        ],
    )
    .await;
    for branch in branches {
        f.exec(
            "INSERT INTO indexing_branches(repository_id,branch_hash,branch,head_sha,\
             indexed_sha,status,updated_at) VALUES($1,$2,$3,'a','a','indexed',1)",
            &[
                repository(n).into(),
                format!("{branch:0>64}").into(),
                (*branch).into(),
            ],
        )
        .await;
    }
}
async fn branch_status(f: &Fixture, branch: &str, status: &str) {
    f.exec(
        "UPDATE indexing_branches SET status=$2 WHERE branch=$1",
        &[branch.into(), status.into()],
    )
    .await;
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
    // orders has no document yet: shop's call points at it, unresolved, an unmapped project the
    // catalogue lists.
    assert_eq!(snapshot.edges[0].status, EdgeStatus::Unresolved);
    assert_eq!(snapshot.edges[0].to.as_ref().unwrap().system, ORDERS);
    assert_eq!(
        snapshot.systems[0].unmapped,
        [(ORDERS.to_owned(), Some("orders".to_owned()))].into()
    );
    assert_eq!(snapshot.systems[0].hints[0].name, "orders");
    assert_eq!(snapshot.projects(), [SHOP, ORDERS]);
    assert!(push(&mesh, &catalog, &orders("main")).await);
    let snapshot = mesh.snapshot().await.unwrap();
    assert_eq!(snapshot.systems.len(), 2);
    assert_eq!(snapshot.edges.len(), 1);
    let edge = &snapshot.edges[0];
    assert_eq!(edge.status, EdgeStatus::Resolved);
    assert_eq!(edge.to.as_ref().unwrap().system, ORDERS);
    assert_eq!(edge.evidence[0].path, "src/client.rs");
    assert_eq!(edge.note.as_deref(), Some("cart page"));
    assert!(snapshot.system(SHOP).unwrap().unmapped.is_empty());
    // An edge id names the project it points at, so the resolved edge updated the unresolved
    // one in place.
    assert_eq!(count(&f, "mesh_edges").await, 1);
    assert_eq!(count(&f, "mesh_system_details").await, 2);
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
    assert_eq!(count(&f, "mesh_documents").await, 3);
}

async fn resources_keep_their_owners(backend: Backend) {
    let f = Fixture::new(backend).await;
    let mesh = mesh(&f);
    let catalog = Catalog::with(&[(ORDERS, "orders"), (SHOP, "shop")]);
    let owner = document(
        ORDERS,
        "orders",
        "main",
        json!({"description": "Orders API",
            "interfaces": [{"kind":"resource","identity":"postgres://orders-db","role":"owns"}],
            "dependencies": [{"kind":"resource","identity":"postgres://orders-db/orders","role":"uses"}]}),
    );
    let user = document(
        SHOP,
        "shop",
        "main",
        json!({"dependencies": [
            {"kind":"resource","identity":"postgres://orders-db/orders","role":"uses"},
            {"kind":"http","identity":"GET /v1/charges","role":"calls","target":{"external":"stripe"}}
        ], "externals": [{"id":"stripe","name":"Stripe","aliases":["api.stripe.com"]}]}),
    );
    assert!(push(&mesh, &catalog, &owner).await);
    assert!(push(&mesh, &catalog, &user).await);
    assert_eq!(count(&f, "mesh_system_resources").await, 1);
    // Resource and outside nodes are no projects: `to_project` stays empty for them.
    assert_eq!(
        f.scalar(
            "SELECT COUNT(*) FROM mesh_edges WHERE to_project IS NULL",
            &[]
        )
        .await,
        Value::Int(3)
    );
    let snapshot = mesh.snapshot().await.unwrap();
    assert_eq!(
        snapshot.system(ORDERS).unwrap().owns,
        ["postgres://orders-db"]
    );
    let graph = snapshot.graph(&|_: &str| true, VersionMode::Default, None);
    let db = graph
        .systems
        .iter()
        .find(|s| s.id == "resource:postgres://orders-db")
        .unwrap();
    assert_eq!(db.node, NodeType::Resource);
    assert_eq!(db.labels["owner"], [ORDERS]);
    let stripe = graph
        .systems
        .iter()
        .find(|s| s.id == "external:stripe")
        .unwrap();
    assert_eq!(stripe.node, NodeType::External);
    assert_eq!(stripe.name.as_deref(), Some("Stripe"));
    assert_eq!(stripe.aliases, ["api.stripe.com"]);
    let orders = graph.systems.iter().find(|s| s.id == ORDERS).unwrap();
    assert_eq!(orders.description.as_deref(), Some("Orders API"));
    // An owner that stops owning leaves no row behind.
    let plain = document(
        ORDERS,
        "orders",
        "main",
        json!({"dependencies": [{"kind":"resource","identity":"postgres://orders-db/orders","role":"uses"}]}),
    );
    assert!(push(&mesh, &catalog, &plain).await);
    assert_eq!(count(&f, "mesh_system_resources").await, 0);
    let snapshot = mesh.snapshot().await.unwrap();
    assert!(snapshot.system(ORDERS).unwrap().owns.is_empty());
}

async fn documents_follow_their_branches(backend: Backend) {
    let f = Fixture::new(backend).await;
    let mesh = mesh(&f);
    let catalog = Catalog::with(&[(ORDERS, "orders"), (SHOP, "shop")]);
    pin(&f, 1, ORDERS, &["main", "release/1"]).await;
    pin(&f, 2, SHOP, &["main"]).await;
    push(&mesh, &catalog, &shop()).await;
    push(&mesh, &catalog, &orders("main")).await;
    push(&mesh, &catalog, &orders("release/1")).await;
    // Every branch is indexed: nothing to drop.
    assert!(!mesh.reconcile(&*catalog).await.unwrap());
    // A branch being indexed again keeps its document.
    branch_status(&f, "release/1", "pending").await;
    assert!(!mesh.reconcile(&*catalog).await.unwrap());
    // Deleted (before and after its retirement), retired or excluded, main's document goes and
    // release/1 becomes the default version shop's call resolves to.
    f.exec(
        "UPDATE indexing_branches SET status='deleted' WHERE branch='main' AND repository_id=$1",
        &[repository(1).into()],
    )
    .await;
    assert!(mesh.reconcile(&*catalog).await.unwrap());
    assert_eq!(mesh.document(ORDERS, "main").await.unwrap(), None);
    let snapshot = mesh.snapshot().await.unwrap();
    assert_eq!(snapshot.system(ORDERS).unwrap().versions, ["release/1"]);
    assert_eq!(snapshot.edges[0].to.as_ref().unwrap().version, "release/1");
    assert!(!mesh.reconcile(&*catalog).await.unwrap());
    for status in ["excluded", "no_marker", "ephemeral", "project_mismatch"] {
        push(&mesh, &catalog, &orders("release/1")).await;
        branch_status(&f, "release/1", status).await;
        assert!(mesh.reconcile(&*catalog).await.unwrap(), "{status}");
        assert_eq!(mesh.document(ORDERS, "release/1").await.unwrap(), None);
        branch_status(&f, "release/1", "indexed").await;
    }
    let snapshot = mesh.snapshot().await.unwrap();
    assert!(snapshot.system(ORDERS).is_none());
    assert_eq!(snapshot.edges[0].status, EdgeStatus::Unresolved);
    // A branch whose retirement finished is forgotten: its document goes too.
    push(&mesh, &catalog, &orders("release/1")).await;
    f.exec(
        "DELETE FROM indexing_branches WHERE branch='release/1'",
        &[],
    )
    .await;
    assert!(mesh.reconcile(&*catalog).await.unwrap());
    assert_eq!(count(&f, "mesh_documents").await, 1);
    // A repository being deleted takes every document of its project with it.
    f.exec(
        "UPDATE indexing_repositories SET deleting_at=5 WHERE id=$1",
        &[repository(2).into()],
    )
    .await;
    assert!(mesh.reconcile(&*catalog).await.unwrap());
    assert_eq!(count(&f, "mesh_documents").await, 0);
    assert_eq!(count(&f, "mesh_systems").await, 0);
    assert_eq!(count(&f, "mesh_system_details").await, 0);
    assert_eq!(count(&f, "mesh_edges").await, 0);
}

async fn the_catalogue_decides_which_projects_take_part(backend: Backend) {
    let f = Fixture::new(backend).await;
    let mesh = mesh(&f);
    let catalog = Catalog::with(&[(ORDERS, "orders"), (SHOP, "shop")]);
    pin(&f, 1, ORDERS, &["main"]).await;
    pin(&f, 2, SHOP, &["main"]).await;
    // orders is pushed before the catalogue lists it: kept, and in the mesh once listed.
    catalog.set(&[(SHOP, "shop")]);
    push(&mesh, &catalog, &orders("main")).await;
    push(&mesh, &catalog, &shop()).await;
    assert!(!mesh.reconcile(&*catalog).await.unwrap());
    assert!(mesh.snapshot().await.unwrap().system(ORDERS).is_none());
    catalog.set(&[(ORDERS, "orders"), (SHOP, "shop")]);
    assert!(mesh.reconcile(&*catalog).await.unwrap());
    assert!(mesh.snapshot().await.unwrap().system(ORDERS).is_some());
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

async fn unmapped_projects_follow_the_catalogue(backend: Backend) {
    let f = Fixture::new(backend).await;
    let mesh = mesh(&f);
    let catalog = Catalog::with(&[(SHOP, "shop")]);
    pin(&f, 2, SHOP, &["main"]).await;
    push(&mesh, &catalog, &shop()).await;
    // orders is unknown to the Broker: a reader of shop sees it by the name shop wrote.
    let snapshot = mesh.snapshot().await.unwrap();
    assert_eq!(
        snapshot.systems[0].unmapped,
        [(ORDERS.to_owned(), None)].into()
    );
    assert_eq!(snapshot.projects(), [SHOP]);
    let only_shop = |id: &str| id == SHOP;
    let graph = snapshot.graph(&only_shop, VersionMode::Default, None);
    let orders = graph.systems.iter().find(|s| s.id == ORDERS).unwrap();
    assert!(!orders.mapped && !orders.anonymous);
    assert_eq!(orders.name.as_deref(), Some("orders"));
    assert!(!mesh.reconcile(&*catalog).await.unwrap());
    // orders joins the catalogue, still without a document: the next reconciliation records
    // it, and grants decide who sees it.
    catalog.set(&[(SHOP, "shop"), (ORDERS, "orders-api")]);
    assert!(mesh.reconcile(&*catalog).await.unwrap());
    assert!(!mesh.reconcile(&*catalog).await.unwrap());
    let snapshot = mesh.snapshot().await.unwrap();
    assert_eq!(
        snapshot.systems[0].unmapped,
        [(ORDERS.to_owned(), Some("orders-api".to_owned()))].into()
    );
    assert_eq!(snapshot.projects(), [SHOP, ORDERS]);
    let graph = snapshot.graph(&only_shop, VersionMode::Default, None);
    assert!(!serde_json::to_string(&graph).unwrap().contains(ORDERS));
    let hidden = graph.systems.iter().find(|s| s.anonymous).unwrap();
    assert_eq!((hidden.id.as_str(), hidden.mapped), ("anon:1", false));
    let graph = snapshot.graph(&|_: &str| true, VersionMode::Default, None);
    let orders = graph.systems.iter().find(|s| s.id == ORDERS).unwrap();
    assert_eq!(orders.name.as_deref(), Some("orders"));
    // Leaving the catalogue is noticed too.
    catalog.set(&[(SHOP, "shop")]);
    assert!(mesh.reconcile(&*catalog).await.unwrap());
    assert_eq!(
        mesh.snapshot().await.unwrap().systems[0].unmapped,
        [(ORDERS.to_owned(), None)].into()
    );
}

async fn migration_6_drops_v1_documents(backend: Backend) {
    let f = Fixture::new(backend).await;
    // A Broker before 0.7.0 stored graphit.mesh/v1 documents and their resolution.
    let v1 = json!({"format": "graphit.mesh/v1", "project": {"id": SHOP, "name": "shop"},
        "version": "main", "generated_at": "2026-12-10T12:00:00Z", "digest": DIGEST,
        "dependencies": [{"kind":"http","identity":"GET /x","role":"calls","origin":"extracted",
            "confidence":"high","attributes":{"host":"orders"}}]});
    f.exec(
        "INSERT INTO mesh_documents(project_id,version,commit_sha,digest,document,updated_at) \
         VALUES($1,'main',NULL,$2,$3,1)",
        &[SHOP.into(), DIGEST.into(), v1.to_string().into()],
    )
    .await;
    f.exec(
        "INSERT INTO mesh_systems(project_id,name,default_version,versions_json,aliases_json,\
         interfaces,dependencies,generated_stamp) VALUES($1,'shop','main','[\"main\"]','[]',0,1,'x')",
        &[SHOP.into()],
    )
    .await;
    f.exec(
        "INSERT INTO mesh_system_resources(project_id,resources_json) VALUES($1,'[]')",
        &[SHOP.into()],
    )
    .await;
    f.exec(
        "INSERT INTO mesh_edges(edge_id,from_project,from_version,to_project,kind,status,edge) \
         VALUES('e1',$1,'main',NULL,'http','ambiguous','{}')",
        &[SHOP.into()],
    )
    .await;
    f.exec("DELETE FROM schema_migrations WHERE version>=6", &[])
        .await;
    let reopened = f.harness.open().await.unwrap();
    drop(reopened);
    for table in [
        "mesh_documents",
        "mesh_systems",
        "mesh_system_resources",
        "mesh_system_details",
        "mesh_edges",
    ] {
        assert_eq!(count(&f, table).await, 0, "{table}");
    }
    assert_eq!(
        f.scalar("SELECT MAX(version) FROM schema_migrations", &[])
            .await,
        Value::Int(10)
    );
    // The mesh starts over from the next v2 push.
    let mesh = mesh(&f);
    let catalog = Catalog::with(&[(ORDERS, "orders"), (SHOP, "shop")]);
    assert!(push(&mesh, &catalog, &shop()).await);
    assert_eq!(mesh.snapshot().await.unwrap().systems.len(), 1);
}

async fn every_change_is_a_revision_and_the_past_stays_readable(backend: Backend) {
    let f = Fixture::new(backend).await;
    let mesh = mesh(&f);
    let catalog = Catalog::with(&[(ORDERS, "orders"), (SHOP, "shop")]);
    pin(&f, 1, ORDERS, &["main"]).await;
    pin(&f, 2, SHOP, &["main"]).await;
    push(&mesh, &catalog, &shop()).await;
    push(&mesh, &catalog, &orders("main")).await;
    // The same mesh at another commit and time updates the document, not the history.
    let mut again = orders("main");
    again.generated_at = "2026-12-11T00:00:00Z".into();
    again.commit = Some("b".repeat(40));
    assert!(push(&mesh, &catalog, &again).await);
    assert_eq!(count(&f, "mesh_revisions").await, 2);
    // orders renames its route, which shop still calls; then orders' branch goes.
    let mut renamed = document(
        ORDERS,
        "orders",
        "main",
        json!({"interfaces": [{"kind":"http","identity":"GET /v2/orders/{}","role":"serves"}]}),
    );
    renamed.commit = Some("c".repeat(40));
    push(&mesh, &catalog, &renamed).await;
    f.exec(
        "UPDATE indexing_branches SET status='deleted' WHERE repository_id=$1",
        &[repository(1).into()],
    )
    .await;
    assert!(mesh.reconcile(&*catalog).await.unwrap());
    assert!(mesh.snapshot().await.unwrap().system(ORDERS).is_none());

    let history = mesh
        .history(ORDERS, None, None, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (history.version.as_str(), &history.versions[..]),
        ("main", &["main".to_owned()][..])
    );
    assert_eq!(history.system.name, "orders");
    assert_eq!(history.next, None);
    let shown: Vec<_> = history
        .revisions
        .iter()
        .map(|r| (r.revision, r.latest, r.retired, r.added, r.removed))
        .collect();
    assert_eq!(
        shown,
        [
            (3, true, true, 0, 1),
            (2, false, false, 1, 1),
            (1, false, false, 1, 0)
        ]
    );
    assert_eq!(history.revisions[1].commit, renamed.commit);
    let page = mesh.history(ORDERS, Some("main"), Some(3), Some(1)).await;
    let page = page.unwrap().unwrap();
    assert_eq!((page.revisions[0].revision, page.next), (2, Some(2)));
    assert!(
        mesh.history(ORDERS, Some("dev"), None, None)
            .await
            .unwrap()
            .is_none()
    );

    // Each moment answers with the mesh of then, edges resolved as they were.
    let time =
        |revision: usize| parse_moment(&history.revisions[3 - revision].recorded_at).unwrap();
    let status = async |at: i64| {
        let past = mesh.past(&*catalog, at).await.unwrap();
        assert!(past.snapshot.as_of.is_some());
        (
            past.snapshot.systems.len(),
            past.snapshot.edges[0].status,
            past.documents
                .get(&(ORDERS.to_owned(), "main".to_owned()))
                .map(|(at, _)| at.revision),
        )
    };
    assert_eq!(status(time(1) - 1).await, (1, EdgeStatus::Unresolved, None));
    assert_eq!(status(time(1)).await, (2, EdgeStatus::Resolved, Some(1)));
    assert_eq!(status(time(2)).await, (2, EdgeStatus::Drift, Some(2)));
    assert_eq!(status(time(3)).await, (1, EdgeStatus::Unresolved, None));
    assert!(
        mesh.past(&*catalog, 1)
            .await
            .unwrap()
            .snapshot
            .systems
            .is_empty()
    );
    // A project out of the catalogue that had a mesh is still one grants decide about.
    catalog.set(&[(SHOP, "shop")]);
    let past = mesh.past(&*catalog, time(3)).await.unwrap().snapshot;
    assert_eq!(past.projects(), [SHOP, ORDERS]);
    let graph = past.graph(&|id: &str| id == SHOP, VersionMode::Default, None);
    assert!(!serde_json::to_string(&graph).unwrap().contains(ORDERS));
    let past = mesh.past(&*catalog, time(1)).await.unwrap().snapshot;
    assert_eq!(past.system(ORDERS).unwrap().name, "orders");
    assert_eq!(
        mesh.revision_time(ORDERS, None, 2).await.unwrap(),
        Some(("main".to_owned(), time(2)))
    );
    assert_eq!(mesh.revision_time(ORDERS, None, 9).await.unwrap(), None);

    let compare = async |from: From, to: Option<u64>| mesh.compare(ORDERS, None, from, to).await;
    let changed = compare(From::Revision(1), Some(2)).await.unwrap().unwrap();
    assert_eq!(
        changed.changes.iter().map(|c| c.change).collect::<Vec<_>>(),
        [ChangeKind::Removed, ChangeKind::Added]
    );
    let last = compare(From::Previous, None).await.unwrap().unwrap();
    assert_eq!((last.from.revision, last.to.revision), (2, 3));
    let since = compare(From::At(time(1)), None).await.unwrap().unwrap();
    assert_eq!((since.from.revision, since.changes.len()), (1, 1));
    assert_eq!(
        compare(From::Revision(7), None).await.unwrap_err().code,
        "mesh_revision_not_found"
    );

    let find = async |query: &str| -> SearchResult {
        let timelines = mesh
            .timelines(&[ORDERS.to_owned(), SHOP.to_owned()].into())
            .await
            .unwrap();
        search(Scope::Broker, &timelines, query, None, 10)
    };
    let found = find("get /orders/:id").await;
    let of = |project: &str| found.hits.iter().find(|h| h.system.id == project).unwrap();
    assert!(of(SHOP).current);
    assert_eq!(of(ORDERS).removed.as_ref().unwrap().revision, 2);
    assert_eq!(mesh.recorded().await.unwrap(), [ORDERS, SHOP]);

    // The branch comes back: its numbers go on.
    catalog.set(&[(ORDERS, "orders"), (SHOP, "shop")]);
    push(&mesh, &catalog, &renamed).await;
    let at = mesh.latest_revision(ORDERS, "main").await.unwrap().unwrap();
    assert_eq!(at.revision, 4);
}

async fn migration_8_starts_the_history_from_the_stored_documents(backend: Backend) {
    let f = Fixture::new(backend).await;
    let catalog = Catalog::with(&[(ORDERS, "orders")]);
    push(&mesh(&f), &catalog, &orders("main")).await;
    // A Broker before 0.8.1 kept the documents alone.
    f.exec("DELETE FROM mesh_revisions", &[]).await;
    f.exec("UPDATE mesh_documents SET updated_at=5", &[]).await;
    for _ in 0..2 {
        f.exec("DELETE FROM schema_migrations WHERE version=8", &[])
            .await;
        drop(f.harness.open().await.unwrap());
        assert_eq!(count(&f, "mesh_revisions").await, 1);
    }
    let mesh = mesh(&f);
    let history = mesh
        .history(ORDERS, None, None, None)
        .await
        .unwrap()
        .unwrap();
    let first = &history.revisions[0];
    assert_eq!((first.revision, first.added, first.latest), (1, 1, true));
    assert_eq!(first.recorded_at, "1970-01-01T00:00:00.000005Z");
    let timelines = mesh.timelines(&[ORDERS.to_owned()].into()).await.unwrap();
    assert_eq!(timelines[0].revisions[0].1.len(), 1);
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

async fn pushes_need_the_branch_lease(backend: Backend) {
    let f = Fixture::new(backend).await;
    let mesh = Mesh::new(f.control.clone(), Duration::from_secs(20));
    let owner = "local|worker-subject";
    let leased =
        async |version: &str, subject: &str| mesh.leased(ORDERS, version, subject).await.unwrap();
    assert!(!leased("main", owner).await);
    pin(&f, 1, ORDERS, &["main"]).await;
    // A registered repository alone is not enough: a worker must hold the branch's index job.
    assert!(!leased("main", owner).await);
    f.exec(
        "INSERT INTO indexing_workers(worker_id,owner_subject,hostname,code_version,capacity,\
         active_jobs,ssh_public_keys_json,version_key,started_at,heartbeat_at) \
         VALUES('worker-1',$1,'host','0.5.0',1,1,'[]',1,1,1)",
        &[owner.into()],
    )
    .await;
    f.exec(
        "INSERT INTO indexing_jobs(id,repository_id,kind,branch,branch_hash,commit_sha,\
         force_rebuild,state,priority,run_after,attempts,max_attempts,lease_owner,\
         lease_expires_at,lock_key,trigger_source,requested_by,created_at) \
         VALUES('01D39ZY06FGSCTVN4T2V9PKK00',$1,'index','main',$2,'a',0,'leased',30,1,1,3,\
         'worker-1',$3,'lock','webhook','',1)",
        &[
            repository(1).into(),
            format!("{:0>64}", "main").into(),
            i64::MAX.into(),
        ],
    )
    .await;
    assert!(leased("main", owner).await);
    // Another branch, another credential's subject or another project is refused.
    assert!(!leased("release/1", owner).await);
    assert!(!leased("main", "local|someone-else").await);
    assert!(!mesh.leased(SHOP, "main", owner).await.unwrap());
    // So is an expired lease, a job of another kind or a finished one.
    f.exec("UPDATE indexing_jobs SET lease_expires_at=1", &[])
        .await;
    assert!(!leased("main", owner).await);
    f.exec(
        "UPDATE indexing_jobs SET lease_expires_at=$1,kind='retire'",
        &[i64::MAX.into()],
    )
    .await;
    assert!(!leased("main", owner).await);
    f.exec(
        "UPDATE indexing_jobs SET kind='index',state='succeeded'",
        &[],
    )
    .await;
    assert!(!leased("main", owner).await);
    f.exec("UPDATE indexing_jobs SET state='leased'", &[]).await;
    assert!(leased("main", owner).await);
    // A repository being deleted no longer feeds the mesh.
    f.exec("UPDATE indexing_repositories SET deleting_at=5", &[])
        .await;
    assert!(!leased("main", owner).await);
}
