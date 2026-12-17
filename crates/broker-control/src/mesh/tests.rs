//! The resolver, the views and validation, without a database.
use super::{
    resolve::{Resolution, SystemInput, VersionInput, default_version, edge_id, resolve},
    validate::{parse_document, repository_relative},
    view::{Snapshot, VersionMode},
    wire::{Edge, EdgeStatus, Endpoint, Kind, MeshDocument, MeshGraph, NodeType, Origin},
};
use serde_json::{Value, json};
use std::collections::BTreeSet;

const ORDERS: &str = "01D39ZY06FGSCTVN4T2V9PKHFZ";
const SHOP: &str = "01D39ZY06FGSCTVN4T2V9PKHG0";
const PAYMENTS: &str = "01D39ZY06FGSCTVN4T2V9PKHG1";
const REPORTS: &str = "01D39ZY06FGSCTVN4T2V9PKHG2";
/// Listed in the Hub catalogue, without a document.
const INVENTORY: &str = "01D39ZY06FGSCTVN4T2V9PKHG3";
/// Unknown to the Broker.
const LEGACY: &str = "01D39ZY06FGSCTVN4T2V9PKHG4";
const DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn document(id: &str, name: &str, version: &str, body: Value) -> MeshDocument {
    stamped(id, name, version, 0, body)
}
/// A document generated `second` seconds into the minute.
fn stamped(id: &str, name: &str, version: &str, second: i64, body: Value) -> MeshDocument {
    let mut value = json!({
        "format": "graphit.mesh/v2",
        "project": {"id": id, "name": name},
        "version": version,
        "generated_at": format!("2026-12-10T12:00:{second:02}Z"),
        "digest": DIGEST,
    });
    value
        .as_object_mut()
        .unwrap()
        .extend(body.as_object().unwrap().clone());
    serde_json::from_value(value).unwrap()
}
fn system(id: &str, name: &str, versions: Vec<(&str, i64, Value)>) -> SystemInput {
    SystemInput {
        id: id.into(),
        name: name.into(),
        versions: versions
            .into_iter()
            .map(|(version, second, body)| VersionInput {
                version: version.into(),
                document: stamped(id, name, version, second, body),
            })
            .collect(),
    }
}
fn serves(kind: &str, identity: &str) -> Value {
    json!({"kind": kind, "identity": identity, "role": "serves"})
}
fn calls(kind: &str, identity: &str, target: Value) -> Value {
    json!({"kind": kind, "identity": identity, "role": "calls", "target": target})
}
fn uses(identity: &str) -> Value {
    json!({"kind": "resource", "identity": identity, "role": "uses"})
}
fn edge<'a>(edges: &'a [Edge], from: &str, identity: &str) -> &'a Edge {
    edges
        .iter()
        .find(|e| e.from.system == from && e.identity == identity)
        .unwrap_or_else(|| panic!("no edge {identity} from {from}"))
}
fn at(system: &str, version: &str) -> Option<Endpoint> {
    Some(Endpoint {
        system: system.into(),
        version: version.into(),
    })
}
fn node<'g>(graph: &'g MeshGraph, id: &str) -> Option<&'g super::wire::SystemNode> {
    graph.systems.iter().find(|s| s.id == id)
}
/// The snapshot of `inputs`, with `INVENTORY` listed in the catalogue as `inventory`.
fn snapshot_of(inputs: &[SystemInput]) -> Snapshot {
    let mut resolution: Resolution = resolve(inputs);
    resolution.mark_unmapped(|id| (id == INVENTORY).then(|| "inventory".to_owned()));
    Snapshot {
        systems: resolution.systems,
        edges: resolution.edges,
        as_of: None,
    }
}

/// orders calls payments (resolved, and a refund route payments' default version lacks),
/// inventory (listed, unmapped), legacy (unknown, unmapped), Stripe (outside), itself and
/// nothing (no target); payments has a v2 version with the refund route; reports calls orders.
fn corpus() -> Vec<SystemInput> {
    vec![
        system(
            ORDERS,
            "orders",
            vec![(
                "main",
                1,
                json!({
                    "description": "Orders API",
                    "aliases": ["orders-svc"],
                    "interfaces": [serves("http", "GET /orders/{}"),
                        {"kind": "resource", "identity": "postgres://orders-db", "role": "owns"}],
                    "dependencies": [
                        {"kind": "http", "identity": "POST /pay", "role": "calls",
                         "target": {"project": PAYMENTS, "name": "payments"},
                         "evidence": [{"path": "src/pay.rs", "start_line": 3, "end_line": 3}],
                         "note": "checkout"},
                        calls("http", "POST /refunds", json!({"project": PAYMENTS})),
                        calls("http", "GET /stock", json!({"project": INVENTORY, "name": "stock"})),
                        calls("http", "GET /old", json!({"project": LEGACY, "name": "legacy", "version": "v1"})),
                        calls("http", "POST /v1/charges", json!({"external": "stripe"})),
                        calls("http", "GET /self", json!({"project": ORDERS})),
                        {"kind": "topic", "identity": "kafka:nowhere", "role": "subscribes"},
                        uses("postgres://orders-db/orders"),
                        uses("redis://local"),
                        uses("not a resource")
                    ],
                    "externals": [{"id": "stripe", "name": "Stripe", "aliases": ["api.stripe.com"], "note": "Payments SaaS"}]
                }),
            )],
        ),
        system(
            PAYMENTS,
            "payments",
            vec![
                (
                    "main",
                    1,
                    json!({
                        "interfaces": [serves("http", "POST /pay")],
                        "dependencies": [uses("postgres://orders-db/ledger"), uses("redis://local"),
                            calls("http", "GET /v2/charges", json!({"external": "stripe"}))],
                        "externals": [{"id": "stripe", "name": "Stripe Inc", "aliases": ["stripe.com"]}]
                    }),
                ),
                (
                    "v2",
                    2,
                    json!({"interfaces": [serves("http", "POST /pay"), serves("http", "POST /refunds")]}),
                ),
            ],
        ),
        system(
            REPORTS,
            "reports",
            vec![(
                "main",
                1,
                json!({"dependencies": [
                    {"kind": "http", "identity": "GET /orders/{}", "role": "calls",
                     "target": {"project": ORDERS, "name": "orders"},
                     "evidence": [{"path": "src/r.rs", "start_line": 1, "end_line": 2}]},
                    calls("http", "POST /refunds", json!({"project": PAYMENTS, "version": "v2"})),
                    calls("http", "GET /stock", json!({"project": INVENTORY}))
                ]}),
            )],
        ),
    ]
}

#[test]
fn targets_resolve_drift_stay_unmapped_or_go_outside() {
    let resolution = resolve(&corpus());
    let edges = &resolution.edges;
    let pay = edge(edges, ORDERS, "POST /pay");
    assert_eq!(
        (pay.status, pay.to.clone()),
        (EdgeStatus::Resolved, at(PAYMENTS, "main"))
    );
    assert_eq!(
        (pay.evidence[0].start_line, pay.note.as_deref()),
        (3, Some("checkout"))
    );
    assert_eq!(pay.origins, [Origin::Agent]);
    assert_eq!(
        pay.id,
        edge_id(ORDERS, "main", Kind::Http, "POST /pay", Some(PAYMENTS))
    );
    // payments' default version does not serve the refund route: one side is out of date.
    let refunds = edge(edges, ORDERS, "POST /refunds");
    assert_eq!(
        (refunds.status, refunds.to.clone()),
        (EdgeStatus::Drift, at(PAYMENTS, "main"))
    );
    // A pinned version that is pushed binds that version.
    let pinned = edge(edges, REPORTS, "POST /refunds");
    assert_eq!(
        (pinned.status, pinned.to.clone()),
        (EdgeStatus::Resolved, at(PAYMENTS, "v2"))
    );
    // A project without a document: unresolved, pointing at the project (pinned version kept).
    let stock = edge(edges, ORDERS, "GET /stock");
    assert_eq!(
        (stock.status, stock.to.clone()),
        (EdgeStatus::Unresolved, at(INVENTORY, ""))
    );
    assert_eq!(edge(edges, ORDERS, "GET /old").to, at(LEGACY, "v1"));
    let charges = edge(edges, ORDERS, "POST /v1/charges");
    assert_eq!(
        (charges.status, charges.to.clone()),
        (EdgeStatus::External, at("external:stripe", ""))
    );
    let nowhere = edge(edges, ORDERS, "kafka:nowhere");
    assert_eq!(
        (nowhere.status, nowhere.to.clone()),
        (EdgeStatus::Unresolved, None)
    );
    assert!(
        edges.iter().all(|e| e.identity != "GET /self"),
        "a system does not depend on itself"
    );
    assert!(edges.iter().all(|e| e.identity != "not a resource"));
    assert_eq!(
        edge(edges, REPORTS, "GET /orders/{}").status,
        EdgeStatus::Resolved
    );
    assert!(
        edges
            .iter()
            .all(|e| !matches!(e.status, EdgeStatus::Resolved) || e.to.is_some())
    );
    let orders = &resolution.systems[0];
    assert_eq!(orders.description.as_deref(), Some("Orders API"));
    assert_eq!(orders.externals[0].id, "stripe");
    assert_eq!(
        orders
            .hints
            .iter()
            .map(|h| (h.project.as_str(), h.name.as_str()))
            .collect::<Vec<_>>(),
        [
            (PAYMENTS, "payments"),
            (INVENTORY, "stock"),
            (LEGACY, "legacy")
        ]
    );
}

#[test]
fn the_graph_names_outside_systems_and_unmapped_projects() {
    let snapshot = snapshot_of(&corpus());
    assert_eq!(snapshot.projects(), [ORDERS, PAYMENTS, REPORTS, INVENTORY]);
    let all = |_: &str| true;
    let graph = snapshot.graph(&all, VersionMode::Default, None);
    let orders = node(&graph, ORDERS).unwrap();
    assert_eq!(
        (orders.description.as_deref(), orders.mapped),
        (Some("Orders API"), true)
    );
    let stripe = node(&graph, "external:stripe").unwrap();
    assert_eq!(stripe.node, NodeType::External);
    // The first registration (by system id) names it; aliases join.
    assert_eq!(stripe.name.as_deref(), Some("Stripe"));
    assert_eq!(stripe.aliases, ["api.stripe.com", "stripe.com"]);
    assert_eq!(stripe.description.as_deref(), Some("Payments SaaS"));
    let inventory = node(&graph, INVENTORY).unwrap();
    assert_eq!(inventory.node, NodeType::Project);
    assert!(!inventory.mapped && !inventory.anonymous);
    assert_eq!(inventory.name.as_deref(), Some("stock"));
    assert_eq!(
        (inventory.version.as_ref(), inventory.interfaces),
        (None, 0)
    );
    assert_eq!(
        node(&graph, LEGACY).unwrap().name.as_deref(),
        Some("legacy")
    );
    // Systems with a document first, then the other nodes by id.
    let ids: Vec<&str> = graph.systems.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(&ids[..3], [ORDERS, PAYMENTS, REPORTS]);
    assert_eq!(
        ids.len(),
        3 + 2 + 1 + 3,
        "two unmapped projects, stripe, a shared and two local resources"
    );
    // Graph order: consumer, kind, identity.
    let order: Vec<_> = graph
        .edges
        .iter()
        .map(|e| (&e.from, e.kind, &e.identity))
        .collect();
    let mut sorted = order.clone();
    sorted.sort();
    assert_eq!(order, sorted);
}

#[test]
fn resources_are_shared_nodes_unless_local_and_record_their_owners() {
    let snapshot = snapshot_of(&corpus());
    let shared = "resource:postgres://orders-db";
    let users: BTreeSet<&str> = snapshot
        .edges
        .iter()
        .filter(|e| e.to.as_ref().is_some_and(|t| t.system == shared))
        .map(|e| e.from.system.as_str())
        .collect();
    assert_eq!(users, BTreeSet::from([ORDERS, PAYMENTS]));
    assert_eq!(
        snapshot.systems[0].owns,
        ["postgres://orders-db".to_owned()]
    );
    let all = |_: &str| true;
    let graph = snapshot.graph(&all, VersionMode::Default, None);
    let db = node(&graph, shared).unwrap();
    assert_eq!(db.node, NodeType::Resource);
    assert_eq!(db.name.as_deref(), Some("postgres://orders-db"));
    assert_eq!(db.labels["engine"], ["postgres"]);
    assert_eq!(db.labels["owner"], [ORDERS]);
    assert_eq!((db.version.as_ref(), db.anonymous), (None, false));
    // A local host is a different cache for each system that names it.
    let cache = node(&graph, &format!("resource:redis://local@{ORDERS}")).unwrap();
    assert_eq!(cache.labels["local_to"], [ORDERS]);
    assert!(node(&graph, &format!("resource:redis://local@{PAYMENTS}")).is_some());
    // A resource kind filter keeps only resource edges and their nodes.
    let filtered = snapshot.graph(&all, VersionMode::Default, Some(Kind::Resource));
    assert_eq!(filtered.edges.len(), 4);
    assert!(
        snapshot
            .graph(&all, VersionMode::Default, Some(Kind::Topic))
            .systems
            .iter()
            .all(|s| s.node == NodeType::Project && s.mapped)
    );

    // Hiding orders keeps the shared database (payments reaches it) without orders as its
    // owner, and drops orders' local cache.
    let seen = snapshot.graph(&|id: &str| id != ORDERS, VersionMode::Default, None);
    let db = node(&seen, shared).unwrap();
    assert!(!db.labels.contains_key("owner"));
    assert!(node(&seen, &format!("resource:redis://local@{ORDERS}")).is_none());
    let anonymous = seen
        .edges
        .iter()
        .find(|e| e.from.system == "anon:1" && e.kind == Kind::Resource)
        .unwrap();
    assert_eq!(anonymous.to, at(shared, ""));
    assert!(!serde_json::to_string(&seen).unwrap().contains(ORDERS));
}

#[test]
fn graphs_anonymise_systems_and_their_notes() {
    let snapshot = snapshot_of(&corpus());
    let all = |_: &str| true;
    let every = snapshot.graph(&all, VersionMode::All, None);
    let payments = node(&every, PAYMENTS).unwrap();
    assert_eq!(payments.versions, ["main", "v2"]);
    assert_eq!(payments.version.as_deref(), Some("main"));

    // payments hidden: orders' call keeps its target as anon:1, without evidence or note.
    let seen = snapshot.graph(&|id: &str| id != PAYMENTS, VersionMode::Default, None);
    let pay = edge(&seen.edges, ORDERS, "POST /pay");
    assert_eq!(pay.to, at("anon:1", ""));
    assert!(pay.evidence.is_empty() && pay.note.is_none());
    let anon = node(&seen, "anon:1").unwrap();
    assert!(anon.anonymous && anon.mapped && anon.name.is_none() && anon.description.is_none());
    let json = serde_json::to_string(&seen).unwrap();
    assert!(!json.contains(PAYMENTS) && !json.contains("Stripe Inc"));
    // Stripe is reached by orders, so it stays, named by orders' registration alone.
    let stripe = node(&seen, "external:stripe").unwrap();
    assert_eq!(stripe.aliases, ["api.stripe.com"]);
    // payments' own local cache is no longer shown.
    assert!(node(&seen, &format!("resource:redis://local@{PAYMENTS}")).is_none());

    // Only reports visible: orders is anon:1, payments anon:2, then the listed unmapped
    // inventory anon:3; the unknown legacy, reached only by hidden orders, is gone.
    let only_reports = |id: &str| id == REPORTS;
    let seen = snapshot.graph(&only_reports, VersionMode::Default, None);
    let json = serde_json::to_string(&seen).unwrap();
    for hidden in [
        ORDERS,
        PAYMENTS,
        INVENTORY,
        LEGACY,
        "legacy",
        "checkout",
        "src/pay.rs",
    ] {
        assert!(!json.contains(hidden), "{hidden}");
    }
    let stock = edge(&seen.edges, REPORTS, "GET /stock");
    assert_eq!(stock.to, at("anon:3", ""));
    let inventory = node(&seen, "anon:3").unwrap();
    assert!(inventory.anonymous && !inventory.mapped);
    // Edges between hidden systems are dropped: orders -> payments, orders -> inventory.
    assert!(seen.edges.iter().all(|e| e.from.system == REPORTS));
    assert!(seen.systems.iter().all(|s| s.node == NodeType::Project));

    // The unknown legacy stays while a visible consumer reaches it, named as orders wrote it.
    let only_orders = snapshot.graph(&|id: &str| id == ORDERS, VersionMode::Default, None);
    let legacy = node(&only_orders, LEGACY).unwrap();
    assert!(!legacy.anonymous && !legacy.mapped);
    assert_eq!(legacy.name.as_deref(), Some("legacy"));
    // The listed inventory follows grants: hidden here.
    assert!(node(&only_orders, INVENTORY).is_none());
    assert_eq!(
        edge(&only_orders.edges, ORDERS, "GET /stock").to,
        at("anon:3", "")
    );
}

#[test]
fn impact_follows_every_edge_with_a_target() {
    let snapshot = snapshot_of(&corpus());
    let all = |_: &str| true;
    let at_main = |system: &str| Endpoint {
        system: system.into(),
        version: "main".into(),
    };
    let impact = snapshot.impact(&all, at_main(ORDERS), Kind::Http, "get /orders/:id", 3);
    let reached: Vec<_> = impact
        .systems
        .iter()
        .map(|e| (e.system.id.as_str(), e.depth))
        .collect();
    assert_eq!(reached, [(REPORTS, 1)]);
    assert_eq!(impact.identity, "get /orders/:id");
    assert_eq!(impact.edges.len(), 1);
    assert_eq!(impact.edges[0].evidence[0].path, "src/r.rs");
    // A drifted edge still carries the change: orders calls payments for refunds.
    let refunds = snapshot.impact(&all, at_main(PAYMENTS), Kind::Http, "POST /refunds", 3);
    let reached: Vec<_> = refunds
        .systems
        .iter()
        .map(|e| (e.system.id.as_str(), e.depth))
        .collect();
    assert_eq!(reached, [(ORDERS, 1), (REPORTS, 1)]);
    // An unmapped project's consumers are found through their unresolved edges.
    let stock = snapshot.impact(&all, at_main(INVENTORY), Kind::Http, "", 3);
    let reached: Vec<_> = stock.systems.iter().map(|e| e.system.id.as_str()).collect();
    assert_eq!(reached, [ORDERS, REPORTS]);
    // Depth: whoever calls a reached consumer follows, whatever the kind.
    let deep = snapshot.impact(&all, at_main(PAYMENTS), Kind::Http, "POST /pay", 3);
    let reached: Vec<_> = deep
        .systems
        .iter()
        .map(|e| (e.system.id.as_str(), e.depth, e.path.len()))
        .collect();
    assert_eq!(reached, [(ORDERS, 1, 1), (REPORTS, 2, 2)]);
    let shallow = snapshot.impact(&all, at_main(PAYMENTS), Kind::Http, "POST /pay", 1);
    assert_eq!(shallow.systems.len(), 1);
    // Hidden consumers are anonymous, without evidence.
    let hidden = snapshot.impact(
        &|id: &str| id == PAYMENTS,
        at_main(PAYMENTS),
        Kind::Http,
        "POST /pay",
        3,
    );
    assert!(hidden.systems.iter().all(|e| e.system.anonymous));
    let json = serde_json::to_string(&hidden).unwrap();
    assert!(!json.contains(ORDERS) && !json.contains("src/pay.rs") && !json.contains("checkout"));
}

#[test]
fn impact_never_walks_back_to_the_origin() {
    let orders = system(
        ORDERS,
        "orders",
        vec![(
            "main",
            1,
            json!({"interfaces": [serves("http", "GET /orders/{}")],
                "dependencies": [calls("http", "GET /invoices", json!({"project": PAYMENTS}))]}),
        )],
    );
    let payments = system(
        PAYMENTS,
        "payments",
        vec![(
            "main",
            1,
            json!({"interfaces": [serves("http", "GET /invoices")],
                "dependencies": [calls("http", "GET /orders/7", json!({"project": ORDERS}))]}),
        )],
    );
    let snapshot = snapshot_of(&[orders, payments]);
    let origin = Endpoint {
        system: ORDERS.into(),
        version: "main".into(),
    };
    let impact = snapshot.impact(&|_: &str| true, origin, Kind::Http, "GET /orders/{}", 3);
    let reached: Vec<_> = impact
        .systems
        .iter()
        .map(|e| (e.system.id.as_str(), e.depth))
        .collect();
    assert_eq!(reached, [(PAYMENTS, 1)]);
    assert_eq!(impact.edges.len(), 1);
}

#[test]
fn items_on_one_edge_merge_origins_evidence_and_notes() {
    let evidence = |n: u32| json!({"path": format!("src/f{n}.rs"), "start_line": n, "end_line": n});
    let shop = system(
        SHOP,
        "shop",
        vec![(
            "main",
            1,
            json!({"dependencies": [
                {"kind":"http","identity":"GET /o/{}","role":"calls","origin":"person",
                 "target": {"project": ORDERS},
                 "evidence": (0..6).map(evidence).collect::<Vec<_>>()},
                {"kind":"http","identity":"GET /o/{}","role":"calls",
                 "target": {"project": ORDERS, "name": "orders"}, "note": "second",
                 "evidence": (4..10).map(evidence).collect::<Vec<_>>()}
            ]}),
        )],
    );
    let edges = resolve(&[shop]).edges;
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].origins, [Origin::Agent, Origin::Person]);
    assert_eq!(edges[0].evidence.len(), 8);
    assert_eq!(edges[0].evidence[0].path, "src/f0.rs");
    assert_eq!(edges[0].note.as_deref(), Some("second"));
}

#[test]
fn default_versions_prefer_main_then_master_then_the_latest() {
    assert_eq!(
        default_version(&[("dev", "2"), ("main", "1"), ("master", "3")]),
        Some("main")
    );
    assert_eq!(
        default_version(&[("dev", "2"), ("master", "1")]),
        Some("master")
    );
    assert_eq!(default_version(&[("a", "1"), ("b", "2")]), Some("b"));
    assert_eq!(default_version(&[]), None);
    // A pinned version that is not pushed binds the default one.
    let orders = system(
        ORDERS,
        "orders",
        vec![
            (
                "dev",
                5,
                json!({"interfaces": [serves("grpc", "shop.v1.Orders/*")]}),
            ),
            ("release", 1, json!({})),
        ],
    );
    let shop = system(
        SHOP,
        "shop",
        vec![(
            "main",
            1,
            json!({"dependencies": [calls("grpc", "Orders/Get", json!({"project": ORDERS, "version": "gone"}))]}),
        )],
    );
    let edges = resolve(&[orders, shop]).edges;
    assert_eq!(
        (edges[0].status, edges[0].to.clone()),
        (EdgeStatus::Resolved, at(ORDERS, "dev"))
    );
}

#[test]
fn details_list_inbound_and_outbound_edges() {
    let snapshot = snapshot_of(&corpus());
    let all = |_: &str| true;
    let payments = snapshot.system(PAYMENTS).unwrap().clone();
    let main = document(PAYMENTS, "payments", "main", json!({"description": "Pays"}));
    let detail = snapshot.detail(&all, &payments, main, None);
    assert_eq!(detail.system.description.as_deref(), Some("Pays"));
    assert!(detail.system.mapped);
    assert_eq!(detail.outbound.len(), 3);
    // orders' pay and refund calls bind main; reports pins v2.
    assert_eq!(detail.inbound.len(), 2);
    assert_eq!(detail.inbound[0].note.as_deref(), Some("checkout"));
    let v2 = stamped(PAYMENTS, "payments", "v2", 2, json!({}));
    let detail = snapshot.detail(&all, &payments, v2, None);
    assert_eq!(detail.system.version.as_deref(), Some("v2"));
    assert_eq!(
        detail.system.updated_at.as_deref(),
        Some("2026-12-10T12:00:02Z")
    );
    assert_eq!(detail.inbound.len(), 1);
    assert_eq!(detail.inbound[0].from.system, REPORTS);
    assert!(detail.outbound.is_empty());
    assert_eq!(snapshot.find("ORDERS").unwrap().id, ORDERS);
}

#[test]
fn documents_are_validated() {
    let good = json!({
        "format": "graphit.mesh/v2", "project": {"id": ORDERS, "name": "orders"}, "version": "main",
        "generated_at": "2026-12-10T12:00:00Z", "digest": DIGEST, "description": "Orders",
        "externals": [{"id": "stripe", "name": "Stripe", "aliases": ["api.stripe.com"]}],
        "interfaces": [serves("http", "GET /x")],
        "dependencies": [{"kind":"http","identity":"GET /y","role":"calls",
            "target": {"project": SHOP, "name": "shop", "version": "main"}, "origin": "person",
            "evidence":[{"path":"src/a.rs","start_line":1,"end_line":3}], "note": "why"}]
    });
    let parse = |value: &Value| parse_document(value.to_string().as_bytes(), ORDERS, "main");
    parse(&good).unwrap();
    let broken = |path: &str, value: Value| {
        let mut doc = good.clone();
        let mut slot = &mut doc;
        for key in path.split('.') {
            slot = match key.parse::<usize>() {
                Ok(index) => &mut slot[index],
                Err(_) => &mut slot[key],
            };
        }
        *slot = value;
        doc
    };
    for (doc, field, reason) in [
        (
            broken("format", json!("graphit.mesh/v3")),
            "format",
            "unsupported",
        ),
        (broken("project.id", json!(SHOP)), "project.id", "mismatch"),
        (broken("version", json!("dev")), "version", "mismatch"),
        (broken("digest", json!("XYZ")), "digest", "invalid"),
        (
            broken("generated_at", json!("yesterday")),
            "generated_at",
            "invalid",
        ),
        (
            broken("interfaces.0.role", json!("calls")),
            "interfaces",
            "role",
        ),
        (
            broken("dependencies.0.evidence.0.path", json!("/etc/passwd")),
            "dependencies",
            "evidence_path",
        ),
        (
            broken("dependencies.0.evidence.0.path", json!("../x")),
            "dependencies",
            "evidence_path",
        ),
        (
            broken("dependencies.0.evidence.0.end_line", json!(0)),
            "dependencies",
            "evidence_lines",
        ),
        (broken("aliases", json!(["a b"])), "aliases", "invalid"),
        (
            broken(
                "dependencies.0.target",
                json!({"project": SHOP, "external": "stripe"}),
            ),
            "dependencies",
            "target",
        ),
        (
            broken("dependencies.0.target", json!({"name": "shop"})),
            "dependencies",
            "target",
        ),
        (
            broken("dependencies.0.target", json!({"project": "shop"})),
            "dependencies",
            "target",
        ),
        (
            broken("dependencies.0.target", json!({"external": "Stripe"})),
            "dependencies",
            "target",
        ),
        (
            broken("externals.0.id", json!("Stripe API")),
            "externals",
            "invalid",
        ),
        (
            broken(
                "externals",
                json!([{"id": "a", "name": "A"}, {"id": "a", "name": "B"}]),
            ),
            "externals",
            "duplicate",
        ),
        (
            broken("description", json!("d".repeat(4097))),
            "description",
            "invalid",
        ),
    ] {
        let error = parse(&doc).unwrap_err();
        assert_eq!(error.code, "invalid_mesh_document");
        let refused = error.field.unwrap();
        assert_eq!((refused.field, refused.reason), (field, reason));
    }
    // A graphit.mesh/v1 document is refused for its format, not for the fields it had.
    let v1 = json!({
        "format": "graphit.mesh/v1", "project": {"id": ORDERS, "name": "orders"}, "version": "main",
        "generated_at": "2026-12-10T12:00:00Z", "digest": DIGEST,
        "dependencies": [{"kind":"http","identity":"GET /y","role":"calls","confidence":"high",
            "attributes":{"host":"shop"},"origin":"extracted"}]
    });
    let refused = parse(&v1).unwrap_err().field.unwrap();
    assert_eq!((refused.field, refused.reason), ("format", "unsupported"));
    let unknown = broken("labels", json!({}));
    assert_eq!(
        parse(&unknown).unwrap_err().field.unwrap().reason,
        "invalid_json"
    );
    let extracted = broken("dependencies.0.origin", json!("extracted"));
    assert_eq!(
        parse(&extracted).unwrap_err().field.unwrap().reason,
        "invalid_json"
    );
    let long = "v".repeat(256);
    let mut doc = good.clone();
    doc["version"] = json!(long);
    assert!(parse_document(doc.to_string().as_bytes(), ORDERS, &long).is_err());
    let many: Vec<Value> = (0..100_001)
        .map(|n| serves("http", &format!("GET /{n}")))
        .collect();
    let crowded = broken("interfaces", json!(many));
    assert_eq!(
        parse(&crowded).unwrap_err().field.unwrap().reason,
        "too_many_items"
    );
    for path in ["src/a.rs", "a/b/c.txt", ".github/x.yml"] {
        assert!(repository_relative(path), "{path}");
    }
    for path in ["", "/a", "C:/a", "a\\b", "a/../b", "./a", "https://x/a"] {
        assert!(!repository_relative(path), "{path}");
    }
    assert_eq!(EdgeStatus::parse("drift"), Some(EdgeStatus::Drift));
    assert_eq!(EdgeStatus::parse("ambiguous"), None);
    let _: MeshDocument = serde_json::from_value(good).unwrap();
}

#[test]
fn history_compares_and_searches_like_graphit_code() {
    use super::history::{ChangeKind, Part, RevisionRef, Timeline, compare, parse_moment, search};
    use super::wire::Scope;
    let version = |body: Value| {
        system(ORDERS, "orders", vec![("main", 1, body)])
            .versions
            .remove(0)
            .document
    };
    let first = version(json!({"interfaces": [serves("http", "GET /orders/{}")],
        "dependencies": [calls("http", "POST /pay", json!({"project": PAYMENTS, "name": "payments"}))]}));
    let second = version(json!({"description": "Orders API", "interfaces": [
        {"kind": "http", "identity": "GET /orders/{}", "role": "serves", "note": "cached"}]}));
    let changes = compare(Some(&first), Some(&second));
    assert_eq!(
        changes
            .iter()
            .map(|c| (c.change, c.part, c.identity.as_str(), c.fields.join(",")))
            .collect::<Vec<_>>(),
        [
            (ChangeKind::Added, Part::Description, "", String::new()),
            (
                ChangeKind::Changed,
                Part::Interface,
                "GET /orders/{}",
                "note".to_owned()
            ),
            (
                ChangeKind::Removed,
                Part::Dependency,
                "POST /pay",
                String::new()
            ),
        ]
    );
    let at = |revision: u64| RevisionRef {
        revision,
        recorded_at: format!("2026-12-0{revision}T00:00:00.000000Z"),
    };
    let timeline = [Timeline {
        system: first.project.clone(),
        version: "main".into(),
        revisions: vec![(at(1), compare(None, Some(&first))), (at(2), changes)],
    }];
    let found = search(Scope::Broker, &timeline, "payments", None, 10);
    assert_eq!(found.total, 1);
    assert_eq!(
        (found.hits[0].current, &found.hits[0].removed),
        (false, &Some(at(2)))
    );
    assert!(
        search(
            Scope::Broker,
            &timeline,
            "get /orders/:id",
            Some(Kind::Http),
            10
        )
        .hits[0]
            .current
    );
    assert_eq!(parse_moment("2026-12-17"), Some(1_797_551_999_999_999));
    assert_eq!(parse_moment("later"), None);
}
