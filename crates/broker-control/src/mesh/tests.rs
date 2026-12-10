//! The resolver, the views and validation, without a database.
use super::{
    resolve::{SystemInput, VersionInput, default_version, edge_id, resolve},
    validate::{parse_document, repository_relative},
    view::{Snapshot, VersionMode},
    wire::{Edge, EdgeStatus, Endpoint, Kind, MeshDocument, NodeType, Origin},
};
use serde_json::{Value, json};

const ORDERS: &str = "01D39ZY06FGSCTVN4T2V9PKHFZ";
const SHOP: &str = "01D39ZY06FGSCTVN4T2V9PKHG0";
const BILLING: &str = "01D39ZY06FGSCTVN4T2V9PKHG1";
const BILLING2: &str = "01D39ZY06FGSCTVN4T2V9PKHG2";
const DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";

fn document(id: &str, name: &str, version: &str, body: Value) -> MeshDocument {
    stamped(id, name, version, 0, body)
}
/// A document generated `second` seconds into the minute.
fn stamped(id: &str, name: &str, version: &str, second: i64, body: Value) -> MeshDocument {
    let mut value = json!({
        "format": "graphit.mesh/v1",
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
fn calls(kind: &str, identity: &str) -> Value {
    json!({"kind": kind, "identity": identity, "role": "calls"})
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

#[test]
fn every_status_comes_from_the_rules() {
    let orders = system(
        ORDERS,
        "orders",
        vec![(
            "main",
            1,
            json!({
                "aliases": ["orders-svc"],
                "interfaces": [serves("http", "GET /orders/{}"), serves("grpc", "shop.v1.Orders/*"),
                    {"kind":"topic","identity":"kafka:orders.created","role":"publishes"},
                    {"kind":"database","identity":"sql:orders","role":"owns"}],
            }),
        )],
    );
    let billing = system(
        BILLING,
        "billing",
        vec![(
            "main",
            1,
            json!({"interfaces": [serves("graphql", "query.invoice")]}),
        )],
    );
    let billing2 = system(
        BILLING2,
        "billing-eu",
        vec![(
            "main",
            1,
            json!({"interfaces": [serves("graphql", "query.invoice")]}),
        )],
    );
    let shop = system(
        SHOP,
        "shop",
        vec![(
            "main",
            1,
            json!({
                "interfaces": [serves("http", "GET /cart")],
                "dependencies": [
                    calls("http", "GET /orders/{}"),
                    {"kind":"http","identity":"POST /orders","role":"calls","attributes":{"host":"orders-svc"}},
                    {"kind":"http","identity":"GET /status","role":"calls","attributes":{"host":"api.stripe.com"}},
                    calls("grpc", "Orders/Get"),
                    {"kind":"topic","identity":"topic:orders.created","role":"subscribes"},
                    {"kind":"topic","identity":"nats:payments","role":"subscribes"},
                    calls("graphql", "query.invoice"),
                    {"kind":"package","identity":"npm:left-pad","role":"links","version":"^1"},
                    {"kind":"database","identity":"sql:sessions","role":"reads"},
                    {"kind":"database","identity":"sql:orders","role":"reads"},
                    calls("http", "GET /cart"),
                    {"kind":"graphql","identity":"query.order","role":"calls","target":{"project":"ORDERS"}},
                    {"kind":"http","identity":"GET /orders/{}/items","role":"calls","target":{"project":ORDERS,"version":"release/9"}}
                ],
            }),
        )],
    );
    let resolution = resolve(&[shop, orders, billing, billing2]);
    let snapshot = Snapshot {
        systems: resolution.systems.clone(),
        edges: resolution.edges.clone(),
    };
    let edges = &resolution.edges;
    let get = |identity: &str| edge(edges, SHOP, identity);

    let plain = edges
        .iter()
        .find(|e| e.identity == "GET /orders/{}" && e.status == EdgeStatus::Resolved)
        .unwrap();
    assert_eq!(plain.to, at(ORDERS, "main"));
    assert_eq!(
        plain.from,
        Endpoint {
            system: SHOP.into(),
            version: "main".into()
        }
    );
    assert_eq!(
        plain.id,
        edge_id(SHOP, "main", Kind::Http, "GET /orders/{}", Some(ORDERS))
    );
    // A host that names an alias keeps that system; it lacks POST /orders, so drift.
    let post = get("POST /orders");
    assert_eq!(
        (post.status, post.to.clone()),
        (EdgeStatus::Drift, at(ORDERS, "main"))
    );
    // A host no system answers to is outside the mesh, a node of its own.
    let stripe = get("GET /status");
    assert_eq!(stripe.status, EdgeStatus::External);
    assert_eq!(
        (stripe.to.clone(), stripe.target.as_deref()),
        (at("external:api.stripe.com", ""), Some("api.stripe.com"))
    );
    assert_eq!(
        stripe.id,
        edge_id(
            SHOP,
            "main",
            Kind::Http,
            "GET /status",
            Some("external:api.stripe.com")
        )
    );
    assert_eq!(get("Orders/Get").status, EdgeStatus::Resolved);
    // The generic topic broker matches any broker of the same name.
    assert_eq!(get("topic:orders.created").to, at(ORDERS, "main"));
    let nats = get("nats:payments");
    assert_eq!(
        (nats.status, nats.target.as_deref()),
        (EdgeStatus::Unresolved, None)
    );
    let invoice = get("query.invoice");
    assert_eq!(invoice.status, EdgeStatus::Ambiguous);
    assert_eq!(invoice.to, at(BILLING, "main"));
    assert_eq!(
        invoice.candidates,
        [at(BILLING, "main").unwrap(), at(BILLING2, "main").unwrap()]
    );
    let pad = get("npm:left-pad");
    assert_eq!(
        (pad.status, pad.target.as_deref()),
        (EdgeStatus::External, None)
    );
    assert_eq!(pad.version.as_deref(), Some("^1"));
    // A table nobody owns is no finding; one another system owns resolves.
    assert!(edges.iter().all(|e| e.identity != "sql:sessions"));
    assert_eq!(get("sql:orders").to, at(ORDERS, "main"));
    // The system's own interface satisfies its own dependency.
    assert!(edges.iter().all(|e| e.identity != "GET /cart"));
    // A target by case-insensitive name keeps that system even when it lacks the interface;
    // the edge's target is the project the declaration named.
    let order = get("query.order");
    assert_eq!(
        (order.status, order.to.clone()),
        (EdgeStatus::Drift, at(ORDERS, "main"))
    );
    assert_eq!(order.target.as_deref(), Some("ORDERS"));
    // A targeted version that was never pushed falls back to the provider version.
    let pinned = get("GET /orders/{}/items");
    assert_eq!(
        (pinned.status, pinned.to.clone()),
        (EdgeStatus::Drift, at(ORDERS, "main"))
    );
    // A host's edge names the host even when it resolves.
    assert_eq!(post.target.as_deref(), Some("orders-svc"));
    assert_eq!(resolution.systems[0].id, ORDERS, "systems are in id order");
    assert_eq!(
        resolution
            .systems
            .iter()
            .find(|s| s.id == SHOP)
            .unwrap()
            .dependencies,
        13
    );
    // The graph lists the projects, then the outside host the edges reach.
    let graph = snapshot.graph(&|_: &str| true, VersionMode::Default, None);
    let nodes: Vec<_> = graph
        .systems
        .iter()
        .map(|s| (s.id.as_str(), s.node, s.name.as_deref()))
        .collect();
    assert_eq!(nodes.len(), 5);
    assert_eq!(
        nodes[4],
        (
            "external:api.stripe.com",
            NodeType::External,
            Some("api.stripe.com")
        )
    );
    assert!(nodes[..4].iter().all(|n| n.1 == NodeType::Project));
}

#[test]
fn hosts_match_names_aliases_and_first_labels_and_targets_win() {
    let orders = system(
        ORDERS,
        "orders",
        vec![("main", 1, json!({"interfaces": [serves("http", "GET /x")]}))],
    );
    let billing = system(
        BILLING,
        "billing",
        vec![("main", 1, json!({"interfaces": [serves("http", "GET /x")]}))],
    );
    let shop = system(
        SHOP,
        "shop",
        vec![(
            "main",
            1,
            json!({"dependencies": [
                {"kind":"http","identity":"GET /x","role":"calls","attributes":{"host":"Orders.internal.example"}},
                {"kind":"grpc","identity":"a.B/C","role":"calls","attributes":{"host":"nowhere.example"}},
                {"kind":"http","identity":"* /x","role":"calls","target":{"project":"billing"}},
                {"kind":"topic","identity":"kafka:t","role":"subscribes","target":{"project":"unknown"}},
                {"kind":"database","identity":"sql:t","role":"reads","target":{"project":"unknown"}},
                {"kind":"http","identity":"GET /self","role":"calls","attributes":{"host":"shop"}},
                {"kind":"http","identity":"GET /y","role":"calls","attributes":{"host":"both.example"}}
            ]}),
        )],
    );
    let both = |id: &str, name: &str| {
        system(
            id,
            name,
            vec![(
                "main",
                1,
                json!({"aliases": ["both"], "interfaces": [serves("http", "GET /x")]}),
            )],
        )
    };
    let edges = resolve(&[orders, billing, shop]).edges;
    let by_host = edge(&edges, SHOP, "GET /x");
    assert_eq!(
        (by_host.status, by_host.to.clone()),
        (EdgeStatus::Resolved, at(ORDERS, "main"))
    );
    assert_eq!(edge(&edges, SHOP, "a.B/C").status, EdgeStatus::External);
    let targeted = edge(&edges, SHOP, "* /x");
    assert_eq!(
        (targeted.status, targeted.to.clone()),
        (EdgeStatus::Resolved, at(BILLING, "main"))
    );
    let unknown = edge(&edges, SHOP, "kafka:t");
    assert_eq!(
        (unknown.status, unknown.to.clone()),
        (EdgeStatus::Unresolved, None)
    );
    assert_eq!(unknown.target.as_deref(), Some("unknown"));
    // An unknown target is unresolved even for a table.
    assert_eq!(edge(&edges, SHOP, "sql:t").status, EdgeStatus::Unresolved);
    // A host naming the consumer itself needs no edge.
    assert!(edges.iter().all(|e| e.identity != "GET /self"));
    // A host several systems answer to pins the first by id, here as drift.
    let shared = vec![
        both(BILLING2, "eu"),
        both(BILLING, "us"),
        system(
            SHOP,
            "shop",
            vec![(
                "main",
                1,
                json!({"dependencies": [
                    {"kind":"http","identity":"GET /y","role":"calls","attributes":{"host":"both.example"}}
                ]}),
            )],
        ),
    ];
    let pinned = &resolve(&shared).edges[0];
    assert_eq!(
        (pinned.status, pinned.to.clone()),
        (EdgeStatus::Drift, at(BILLING, "main"))
    );
}

#[test]
fn provider_versions_follow_defaults_and_semver_constraints() {
    let t = |s: &'static str| s;
    assert_eq!(
        default_version(&[("dev", t("9")), ("main", "1"), ("master", "5")]),
        Some("main")
    );
    assert_eq!(
        default_version(&[("dev", t("9")), ("master", "5")]),
        Some("master")
    );
    assert_eq!(
        default_version(&[("a", t("3")), ("b", "9"), ("c", "1")]),
        Some("b")
    );
    assert_eq!(
        default_version(&[("a", t("3")), ("b", "3")]),
        Some("b"),
        "the last on a tie"
    );
    assert_eq!(default_version(&[]), None);
    let lib = system(
        ORDERS,
        "orders-client",
        vec![
            (
                "main",
                5,
                json!({"interfaces": [{"kind":"package","identity":"cargo:orders-client","role":"exports","version":"3.0.0"}]}),
            ),
            (
                "release/1",
                1,
                json!({"interfaces": [{"kind":"package","identity":"cargo:orders-client","role":"exports","version":"1.2.0"}]}),
            ),
            (
                "release/1.4",
                2,
                json!({"interfaces": [{"kind":"package","identity":"cargo:orders-client","role":"exports","version":"1.4.1"}]}),
            ),
            (
                "dev",
                9,
                json!({"interfaces": [serves("http", "GET /dev")]}),
            ),
        ],
    );
    let shop = system(
        SHOP,
        "shop",
        vec![
            (
                "main",
                1,
                json!({"dependencies": [
                    {"kind":"package","identity":"cargo:orders-client","role":"links","version":"^1.2"},
                    calls("http", "GET /dev")
                ]}),
            ),
            (
                "old",
                1,
                json!({"dependencies": [
                    {"kind":"package","identity":"cargo:orders-client","role":"links","version":"^9"}
                ]}),
            ),
            (
                "loose",
                1,
                json!({"dependencies": [
                    {"kind":"package","identity":"cargo:orders-client","role":"links"}
                ]}),
            ),
        ],
    );
    let edges = resolve(&[lib, shop]).edges;
    let find = |version: &str, identity: &str| {
        edges
            .iter()
            .find(|e| e.from.version == version && e.identity == identity)
            .unwrap()
    };
    // The highest 1.x the constraint accepts.
    assert_eq!(
        find("main", "cargo:orders-client").to,
        at(ORDERS, "release/1.4")
    );
    // No version satisfies ^9: the default version, which still exports the package.
    assert_eq!(find("old", "cargo:orders-client").to, at(ORDERS, "main"));
    assert_eq!(find("loose", "cargo:orders-client").to, at(ORDERS, "main"));
    // Only the default version (main) is resolved against for other kinds: dev's route is not.
    assert_eq!(find("main", "GET /dev").status, EdgeStatus::Unresolved);
}

#[test]
fn items_on_one_edge_merge_origins_and_evidence() {
    let orders = system(
        ORDERS,
        "orders",
        vec![(
            "main",
            1,
            json!({"interfaces": [serves("http", "GET /o/{}")]}),
        )],
    );
    let evidence = |n: u32| json!({"path": format!("src/f{n}.rs"), "start_line": n, "end_line": n});
    let shop = system(
        SHOP,
        "shop",
        vec![(
            "main",
            1,
            json!({"dependencies": [
                {"kind":"http","identity":"GET /o/{}","role":"calls","origin":"agent",
                 "evidence": (0..6).map(evidence).collect::<Vec<_>>()},
                {"kind":"http","identity":"GET /o/{}","role":"calls","origin":"extracted",
                 "evidence": (4..10).map(evidence).collect::<Vec<_>>()}
            ]}),
        )],
    );
    let edges = resolve(&[orders, shop]).edges;
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0].origins, [Origin::Extracted, Origin::Agent]);
    assert_eq!(edges[0].evidence.len(), 8);
    assert_eq!(edges[0].evidence[0].path, "src/f0.rs");
}

fn snapshot() -> Snapshot {
    let orders = system(
        ORDERS,
        "orders",
        vec![
            (
                "main",
                1,
                json!({"aliases":["o"],"interfaces": [serves("http", "GET /orders/{}")], "dependencies": [calls("http", "GET /invoices")]}),
            ),
            (
                "dev",
                2,
                json!({"interfaces": [serves("http", "GET /orders/{}")], "dependencies": [calls("http", "GET /dev-only")]}),
            ),
        ],
    );
    let billing = system(
        BILLING,
        "billing",
        vec![(
            "main",
            1,
            json!({"interfaces": [serves("http", "GET /invoices")], "dependencies": [
                {"kind":"http","identity":"GET /orders/7","role":"calls","evidence":[{"path":"src/b.rs","start_line":1,"end_line":2}],"attributes":{"host":"o"}}
            ]}),
        )],
    );
    let shop = system(
        SHOP,
        "shop",
        vec![(
            "main",
            1,
            json!({"dependencies": [calls("http", "GET /orders/{}")]}),
        )],
    );
    let resolution = resolve(&[orders, billing, shop]);
    Snapshot {
        systems: resolution.systems,
        edges: resolution.edges,
    }
}

#[test]
fn graphs_anonymise_systems_the_caller_cannot_read() {
    let snapshot = snapshot();
    let all = |_: &str| true;
    let full = snapshot.graph(&all, VersionMode::Default, None);
    assert_eq!(full.systems.len(), 3);
    assert!(full.edges.iter().all(|e| e.identity != "GET /dev-only"));
    let every = snapshot.graph(&all, VersionMode::All, None);
    assert!(every.edges.iter().any(|e| e.identity == "GET /dev-only"));
    let orders = full.systems.iter().find(|s| s.id == ORDERS).unwrap();
    assert_eq!(orders.versions, ["dev", "main"]);
    assert_eq!(orders.version.as_deref(), Some("main"));

    let only_shop = |id: &str| id == SHOP;
    let seen = snapshot.graph(&only_shop, VersionMode::Default, Some(Kind::Http));
    // Edges between orders and billing, both hidden, are dropped, and billing with them: no
    // remaining edge names it. Orders stays, as anon:1 (hidden systems count in id order).
    assert_eq!(seen.edges.len(), 1);
    let ids: Vec<_> = seen.systems.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(ids, ["anon:1", SHOP]);
    let anonymous: Vec<_> = seen.systems.iter().filter(|s| s.anonymous).collect();
    assert_eq!(anonymous.len(), 1);
    for node in &anonymous {
        assert!(node.id.starts_with("anon:"));
        assert_eq!((node.name.as_ref(), node.version.as_ref()), (None, None));
        assert!(node.versions.is_empty() && node.aliases.is_empty() && node.labels.is_empty());
    }
    let json = serde_json::to_string(&seen).unwrap();
    assert!(!json.contains(ORDERS) && !json.contains(BILLING));
    assert!(!json.contains(r#""name":"orders""#) && !json.contains(r#""o""#));
    let shop_edge = &seen.edges[0];
    assert_eq!(shop_edge.from.system, SHOP);
    assert_eq!(shop_edge.to, at("anon:1", ""));

    // With billing alone hidden, its edges to and from orders stay, stripped of evidence and
    // target.
    let not_billing = |id: &str| id != BILLING;
    let seen = snapshot.graph(&not_billing, VersionMode::Default, None);
    assert_eq!(seen.systems.len(), 3);
    let json = serde_json::to_string(&seen).unwrap();
    assert!(!json.contains(BILLING) && !json.contains("src/b.rs"));
    let from_billing = seen
        .edges
        .iter()
        .find(|e| e.identity == "GET /orders/7")
        .unwrap();
    assert_eq!(
        from_billing.from,
        Endpoint {
            system: "anon:1".into(),
            version: String::new()
        }
    );
    assert!(from_billing.target.is_none() && from_billing.evidence.is_empty());
    let into_billing = seen
        .edges
        .iter()
        .find(|e| e.identity == "GET /invoices")
        .unwrap();
    assert_eq!(into_billing.to, at("anon:1", ""));
    assert!(
        snapshot
            .graph(&all, VersionMode::Default, Some(Kind::Grpc))
            .edges
            .is_empty()
    );
}

#[test]
fn impact_walks_consumers_nearest_first() {
    let snapshot = snapshot();
    let all = |_: &str| true;
    let origin = Endpoint {
        system: ORDERS.into(),
        version: "main".into(),
    };
    let impact = snapshot.impact(&all, origin.clone(), Kind::Http, "GET /orders/{}", 3);
    let reached: Vec<_> = impact
        .systems
        .iter()
        .map(|e| (e.system.id.as_str(), e.depth, e.path.len()))
        .collect();
    // shop and billing call the route directly (by depth, then id); orders, which calls
    // billing, is the origin.
    assert_eq!(reached, [(SHOP, 1, 1), (BILLING, 1, 1)]);
    // The edges on the paths come along, with the consumers' evidence.
    let mut on_path: Vec<_> = impact.edges.iter().map(|e| e.id.clone()).collect();
    on_path.sort();
    let mut paths: Vec<_> = impact.systems.iter().flat_map(|e| e.path.clone()).collect();
    paths.sort();
    assert_eq!(on_path, paths);
    assert!(
        impact
            .edges
            .iter()
            .any(|e| e.evidence.first().is_some_and(|ev| ev.path == "src/b.rs"))
    );
    // An empty identity is every interface of the kind; a caller's identity is normalised.
    let any = snapshot.impact(&all, origin.clone(), Kind::Http, "", 3);
    assert_eq!(any.systems.len(), 2);
    let loose = snapshot.impact(&all, origin.clone(), Kind::Http, "get /orders/:id", 3);
    assert_eq!(loose.systems.len(), 2);
    assert_eq!(loose.identity, "get /orders/:id");
    assert!(
        snapshot
            .impact(&all, origin.clone(), Kind::Grpc, "", 3)
            .systems
            .is_empty()
    );
    let through = snapshot.impact(
        &all,
        Endpoint {
            system: BILLING.into(),
            version: "main".into(),
        },
        Kind::Http,
        "GET /invoices",
        3,
    );
    let reached: Vec<_> = through
        .systems
        .iter()
        .map(|e| (e.system.id.as_str(), e.depth))
        .collect();
    assert_eq!(reached, [(ORDERS, 1), (SHOP, 2)]);
    assert_eq!(through.edges.len(), 2);
    let shallow = snapshot.impact(
        &all,
        Endpoint {
            system: BILLING.into(),
            version: "main".into(),
        },
        Kind::Http,
        "GET /invoices",
        1,
    );
    assert_eq!(shallow.systems.len(), 1);
    let hidden = snapshot.impact(
        &|id: &str| id == BILLING,
        Endpoint {
            system: BILLING.into(),
            version: "main".into(),
        },
        Kind::Http,
        "GET /invoices",
        3,
    );
    assert!(hidden.systems.iter().all(|e| e.system.anonymous));
    let json = serde_json::to_string(&hidden).unwrap();
    assert!(!json.contains(ORDERS) && !json.contains(SHOP) && !json.contains("src/b.rs"));
}

#[test]
fn resources_are_shared_nodes_unless_local_and_record_their_owners() {
    let uses = |identity: &str| json!({"kind": "resource", "identity": identity, "role": "uses"});
    let orders = system(
        ORDERS,
        "orders",
        vec![(
            "main",
            1,
            json!({
                "interfaces": [{"kind": "resource", "identity": "postgres://orders-db", "role": "owns"}],
                "dependencies": [uses("postgres://orders-db/orders"), uses("redis://local")],
            }),
        )],
    );
    let shop = system(
        SHOP,
        "shop",
        vec![(
            "main",
            1,
            json!({"dependencies": [uses("postgres://orders-db/orders"), uses("redis://local"),
                uses("not a resource")]}),
        )],
    );
    let resolution = resolve(&[orders, shop]);
    let to = |from: &str, identity: &str| {
        let edge = edge(&resolution.edges, from, identity);
        assert_eq!(edge.status, EdgeStatus::Resolved);
        let to = edge.to.clone().unwrap();
        assert_eq!(to.version, "");
        to.system
    };
    // The owner uses its own database too: resources are never provided to oneself.
    assert_eq!(
        to(ORDERS, "postgres://orders-db/orders"),
        "resource:postgres://orders-db"
    );
    assert_eq!(
        to(SHOP, "postgres://orders-db/orders"),
        "resource:postgres://orders-db"
    );
    assert_eq!(
        to(SHOP, "redis://local"),
        format!("resource:redis://local@{SHOP}")
    );
    // An identity that is no resource reaches nothing.
    assert!(
        resolution
            .edges
            .iter()
            .all(|e| e.identity != "not a resource")
    );
    assert_eq!(
        resolution.systems[0].owns,
        ["postgres://orders-db".to_owned()]
    );
    let snapshot = Snapshot {
        systems: resolution.systems,
        edges: resolution.edges,
    };
    let all = |_: &str| true;
    let graph = snapshot.graph(&all, VersionMode::Default, None);
    let node = |graph: &super::wire::MeshGraph, id: &str| {
        graph.systems.iter().find(|s| s.id == id).cloned()
    };
    let db = node(&graph, "resource:postgres://orders-db").unwrap();
    assert_eq!(db.node, NodeType::Resource);
    assert_eq!(db.name.as_deref(), Some("postgres://orders-db"));
    assert_eq!(db.labels["engine"], ["postgres"]);
    assert_eq!(db.labels["owner"], [ORDERS]);
    assert_eq!((db.version, db.interfaces, db.anonymous), (None, 0, false));
    let cache = node(&graph, &format!("resource:redis://local@{ORDERS}")).unwrap();
    assert_eq!(cache.name.as_deref(), Some("redis://local"));
    assert_eq!(cache.labels["local_to"], [ORDERS]);
    assert!(!cache.labels.contains_key("owner"));
    assert_eq!(graph.systems.len(), 5);
    // Projects first, then the synthetic nodes by id.
    assert_eq!(graph.systems[0].id, ORDERS);
    assert_eq!(graph.systems[2].id, "resource:postgres://orders-db");

    // Hiding orders keeps the shared database (shop reaches it), without orders as its owner,
    // and drops orders' local cache.
    let seen = snapshot.graph(&|id: &str| id == SHOP, VersionMode::Default, None);
    let db = node(&seen, "resource:postgres://orders-db").unwrap();
    assert!(!db.labels.contains_key("owner"));
    assert!(node(&seen, &format!("resource:redis://local@{ORDERS}")).is_none());
    let json = serde_json::to_string(&seen).unwrap();
    assert!(!json.contains(ORDERS));
    // The hidden owner's edge to the shared database stays, anonymous and without evidence.
    let anonymous = seen
        .edges
        .iter()
        .find(|e| e.from.system == "anon:1")
        .unwrap();
    assert_eq!(anonymous.to, at("resource:postgres://orders-db", ""));
    assert_eq!(seen.edges.len(), 3);
    // A resource kind filter keeps only resource edges and their nodes.
    let filtered = snapshot.graph(&all, VersionMode::Default, Some(Kind::Resource));
    assert_eq!(filtered.edges.len(), 4);
    assert!(
        snapshot
            .graph(&all, VersionMode::Default, Some(Kind::Http))
            .systems
            .iter()
            .all(|s| s.node == NodeType::Project)
    );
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
                "dependencies": [calls("http", "GET /invoices")]}),
        )],
    );
    let billing = system(
        BILLING,
        "billing",
        vec![(
            "main",
            1,
            json!({"interfaces": [serves("http", "GET /invoices")],
                "dependencies": [calls("http", "GET /orders/7")]}),
        )],
    );
    let resolution = resolve(&[orders, billing]);
    let snapshot = Snapshot {
        systems: resolution.systems,
        edges: resolution.edges,
    };
    let all = |_: &str| true;
    let origin = Endpoint {
        system: ORDERS.into(),
        version: "main".into(),
    };
    let impact = snapshot.impact(&all, origin, Kind::Http, "GET /orders/{}", 3);
    let reached: Vec<_> = impact
        .systems
        .iter()
        .map(|e| (e.system.id.as_str(), e.depth))
        .collect();
    // billing calls orders, and orders calls billing back: the origin is never reached again.
    assert_eq!(reached, [(BILLING, 1)]);
    assert_eq!(impact.edges.len(), 1);
    assert_eq!(impact.edges[0].from.system, BILLING);
}

#[test]
fn details_list_inbound_and_outbound_edges() {
    let snapshot = snapshot();
    let orders = snapshot.system(ORDERS).unwrap().clone();
    let document = document(ORDERS, "orders", "main", json!({}));
    let detail = snapshot.detail(&|_: &str| true, &orders, document);
    assert_eq!(detail.outbound.len(), 1);
    assert_eq!(detail.inbound.len(), 2);
    // Another version: the node describes it; only edges binding that version come in.
    let dev = stamped(
        ORDERS,
        "orders",
        "dev",
        2,
        json!({"interfaces": [serves("http", "GET /orders/{}")]}),
    );
    let detail = snapshot.detail(&|_: &str| true, &orders, dev);
    assert_eq!(detail.system.version.as_deref(), Some("dev"));
    assert_eq!(
        (detail.system.interfaces, detail.system.dependencies),
        (1, 0)
    );
    assert_eq!(
        detail.system.updated_at.as_deref(),
        Some("2026-12-10T12:00:02Z")
    );
    assert_eq!(detail.outbound[0].identity, "GET /dev-only");
    assert!(detail.inbound.is_empty());
    assert_eq!(snapshot.find("ORDERS").unwrap().id, ORDERS);
}

#[test]
fn documents_are_validated() {
    let good = json!({
        "format": "graphit.mesh/v1", "project": {"id": ORDERS, "name": "orders"}, "version": "main",
        "generated_at": "2026-12-10T12:00:00Z", "digest": DIGEST,
        "interfaces": [serves("http", "GET /x")],
        "dependencies": [{"kind":"http","identity":"GET /y","role":"calls","evidence":[{"path":"src/a.rs","start_line":1,"end_line":3}]}]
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
    for (doc, field) in [
        (broken("format", json!("graphit.mesh/v2")), "format"),
        (broken("project.id", json!(SHOP)), "project.id"),
        (broken("version", json!("dev")), "version"),
        (broken("digest", json!("XYZ")), "digest"),
        (broken("generated_at", json!("yesterday")), "generated_at"),
        (broken("interfaces.0.role", json!("calls")), "interfaces"),
        (
            broken("dependencies.0.evidence.0.path", json!("/etc/passwd")),
            "dependencies",
        ),
        (
            broken("dependencies.0.evidence.0.path", json!("../x")),
            "dependencies",
        ),
        (
            broken("dependencies.0.evidence.0.end_line", json!(0)),
            "dependencies",
        ),
        (broken("aliases", json!(["a b"])), "aliases"),
    ] {
        let error = parse(&doc).unwrap_err();
        assert_eq!(error.code, "invalid_mesh_document");
        assert_eq!(error.field.unwrap().field, field);
    }
    let unknown = broken("labels", json!({}));
    assert_eq!(
        parse(&unknown).unwrap_err().field.unwrap().reason,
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
    let _: MeshDocument = serde_json::from_value(good).unwrap();
}
