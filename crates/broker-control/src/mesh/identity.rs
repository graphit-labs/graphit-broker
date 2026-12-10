//! How a dependency's identity matches an interface's. Graphit Code applies the same rules
//! locally, so both sides resolve a mesh to the same edges.
use super::wire::{Item, Kind};
use std::collections::{HashMap, HashSet};

/// A path parameter in an `http` identity.
pub const PARAM: &str = "{}";

/// Whether a dependency's identity is satisfied by an interface's identity of the same kind.
pub fn matches(kind: Kind, dependency: &str, interface: &str) -> bool {
    match kind {
        Kind::Http => http_matches(dependency, interface),
        Kind::Grpc => grpc_matches(dependency, interface),
        Kind::Topic => topic_matches(dependency, interface),
        Kind::Graphql | Kind::Package | Kind::Database => dependency == interface,
        Kind::Resource => resource_matches(dependency, interface),
    }
}

/// `engine://host[/name]`: equal, or the interface names the server and the dependency one
/// database on it. An owner names the server, or one database on it.
fn resource_matches(dependency: &str, interface: &str) -> bool {
    dependency == interface
        || dependency
            .strip_prefix(interface)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// `METHOD /path`: the methods are equal or either is `*`; the paths have as many segments and
/// each segment is equal or either side is `{}`.
fn http_matches(dependency: &str, interface: &str) -> bool {
    let (Some((dm, dp)), Some((im, ip))) = (dependency.split_once(' '), interface.split_once(' '))
    else {
        return false;
    };
    if dm != im && dm != "*" && im != "*" {
        return false;
    }
    let ds = segments(dp);
    let is = segments(ip);
    ds.len() == is.len()
        && ds
            .iter()
            .zip(&is)
            .all(|(d, i)| d == i || *d == PARAM || *i == PARAM)
}
fn segments(path: &str) -> Vec<&str> {
    path.split('/').filter(|s| !s.is_empty()).collect()
}

/// `package.Service/Method`: equal; or an unqualified service matching the last segment of a
/// qualified one; with `*` for every method of a service.
fn grpc_matches(dependency: &str, interface: &str) -> bool {
    if dependency == interface {
        return true;
    }
    let (Some((d_service, d_method)), Some((i_service, i_method))) =
        (dependency.split_once('/'), interface.split_once('/'))
    else {
        return false;
    };
    let method = d_method == i_method || i_method == "*" || d_method == "*";
    let service = d_service == i_service
        || (!d_service.contains('.') && i_service.rsplit('.').next() == Some(d_service))
        || (!i_service.contains('.') && d_service.rsplit('.').next() == Some(i_service));
    method && service
}

/// `<broker>:<name>`: the names are equal and the brokers are equal or either is the generic
/// `topic` broker.
fn topic_matches(dependency: &str, interface: &str) -> bool {
    let (Some((db, dn)), Some((ib, iname))) =
        (dependency.split_once(':'), interface.split_once(':'))
    else {
        return dependency == interface;
    };
    dn == iname && (db == ib || db == "topic" || ib == "topic")
}

/// An identity as a caller wrote it, in the normalised form documents use: `http` gets an
/// upper-case method (`*` when missing, `ALL` or `ANY`) and every path parameter written `{}`;
/// `database` gets a lower-case table without schema or quotes; `resource` a connection URL or
/// `engine host[/name]` as `engine://host[/name]` (see [`resource`]), else the identity in lower
/// case. Other kinds are kept as given.
pub fn normalise(kind: Kind, identity: &str) -> String {
    let identity = identity.trim();
    match kind {
        Kind::Http => match identity.split_once(char::is_whitespace) {
            Some((method, path)) => http(method, path.trim()),
            None => http("*", identity),
        },
        Kind::Database => identity
            .split_once(':')
            .and_then(|(engine, table)| self::table(Some(engine), table))
            .or_else(|| self::table(None, identity))
            .unwrap_or_else(|| identity.to_owned()),
        Kind::Resource => resource_url(identity)
            .or_else(|| {
                let (engine, rest) = identity.split_once(char::is_whitespace)?;
                let rest = rest.trim();
                let (host, name) = rest
                    .split_once('/')
                    .map_or((rest, None), |(h, n)| (h, Some(n)));
                resource(engine, Some(host), name)
            })
            .unwrap_or_else(|| identity.to_ascii_lowercase()),
        _ => identity.to_owned(),
    }
}

/// The host a resource identity uses when it is local to the system that names it: a loopback
/// address, a template placeholder or no host at all.
pub const LOCAL_HOST: &str = "local";

/// The engine names resource identities use, from a URL scheme or product name.
pub fn resource_engine(name: &str) -> Option<&'static str> {
    let name = name.trim().to_ascii_lowercase();
    let name = name.strip_prefix("jdbc:").unwrap_or(&name);
    let name = name.split(['+', ':']).next().unwrap_or(name);
    Some(match name {
        "postgres" | "postgresql" | "pgsql" | "pg" | "cockroachdb" | "cockroach" => "postgres",
        "mysql" | "mysqlx" => "mysql",
        "mariadb" => "mariadb",
        "sqlserver" | "mssql" => "sqlserver",
        "oracle" => "oracle",
        "mongodb" | "mongo" => "mongodb",
        "redis" | "rediss" | "valkey" => "redis",
        "memcached" | "memcache" => "memcached",
        "amqp" | "amqps" | "rabbitmq" => "rabbitmq",
        "kafka" => "kafka",
        "nats" => "nats",
        "elasticsearch" | "elastic" => "elasticsearch",
        "opensearch" => "opensearch",
        "clickhouse" => "clickhouse",
        "cassandra" | "scylla" | "scylladb" => "cassandra",
        "neo4j" | "bolt" => "neo4j",
        "influxdb" | "influx" => "influxdb",
        "couchdb" => "couchdb",
        "s3" | "minio" => "s3",
        "gs" | "gcs" => "gcs",
        "dynamodb" => "dynamodb",
        "sqs" => "sqs",
        "pulsar" => "pulsar",
        _ => return None,
    })
}

/// A resource identity: `<engine>://<host>[/<name>]`, lower case, without user, port, query or
/// credentials. A loopback, placeholder or missing host becomes [`LOCAL_HOST`]. `name` is the
/// database, bucket or index; numeric names (Redis database numbers) are dropped.
pub fn resource(engine: &str, host: Option<&str>, name: Option<&str>) -> Option<String> {
    let engine = resource_engine(engine)?;
    let host = host
        .map(|h| h.trim().trim_matches(['[', ']']).to_ascii_lowercase())
        .filter(|h| !h.is_empty() && !is_local_host(h) && !is_placeholder(h))
        .unwrap_or_else(|| LOCAL_HOST.to_owned());
    if !host
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
    {
        return None;
    }
    let name = name
        .map(|n| n.trim().trim_matches('/').to_ascii_lowercase())
        .filter(|n| {
            !n.is_empty()
                && !is_placeholder(n)
                && !n.chars().all(|c| c.is_ascii_digit())
                && n.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        });
    Some(match name {
        Some(name) => format!("{engine}://{host}/{name}"),
        None => format!("{engine}://{host}"),
    })
}

/// A resource identity from a connection URL (`postgres://user:pw@db:5432/orders?ssl=1`,
/// `jdbc:sqlserver://db:1433;databaseName=orders`, `mongodb+srv://a,b/app`, `s3://bucket/key`).
pub fn resource_url(url: &str) -> Option<String> {
    let url = url.trim().trim_matches(['"', '\'', '`']);
    let (scheme, rest) = url.split_once("://")?;
    let engine = resource_engine(scheme)?;
    let (rest, sqlserver_name) = match rest.split_once(';') {
        Some((head, options)) => (
            head,
            options.split(';').find_map(|option| {
                let (key, value) = option.split_once('=')?;
                matches!(
                    key.trim().to_ascii_lowercase().as_str(),
                    "databasename" | "database"
                )
                .then_some(value)
            }),
        ),
        None => (rest, None),
    };
    let rest = rest.split(['?', '#']).next().unwrap_or("");
    let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let first = authority.split(',').next().unwrap_or("");
    let host = match first.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => first.split(':').next().unwrap_or(""),
    };
    // Object stores name the bucket as the host; the key is not part of the identity.
    let name = match engine {
        "s3" | "gcs" => None,
        _ => sqlserver_name.or_else(|| path.split('/').next()),
    };
    resource(engine, Some(host), name)
}

/// Splits a resource identity into its engine, host and optional name.
pub fn resource_parts(identity: &str) -> Option<(&str, &str, Option<&str>)> {
    let (engine, rest) = identity.split_once("://")?;
    Some(match rest.split_once('/') {
        Some((host, name)) => (engine, host, Some(name)),
        None => (engine, rest, None),
    })
}

/// A loopback address, or a one-label host named after a product or role (`db`, `redis`,
/// `kafka`): Compose and examples use those everywhere, so they say nothing about which server.
fn is_local_host(host: &str) -> bool {
    matches!(
        host,
        "localhost" | "127.0.0.1" | "0.0.0.0" | "::1" | "host.docker.internal" | "local"
    ) || host.ends_with(".localhost")
        || (!host.contains('.')
            && (resource_engine(host).is_some() || GENERIC_HOSTS.contains(&host)))
}

const GENERIC_HOSTS: &[&str] = &[
    "db",
    "database",
    "postgresql",
    "pg",
    "mongo",
    "cache",
    "rabbit",
    "mq",
    "broker",
    "queue",
    "zookeeper",
    "es",
    "elastic",
    "search",
    "storage",
    "localstack",
    "sql",
    "sqldb",
];

fn is_placeholder(text: &str) -> bool {
    text.contains('$')
        || text.contains('{')
        || text.contains('%')
        || text.contains('<')
        || text.contains('*')
}

fn http(method: &str, path: &str) -> String {
    let method = method.trim().to_ascii_uppercase();
    let method = if method.is_empty() || method == "ALL" || method == "ANY" {
        "*".to_owned()
    } else {
        method
    };
    format!("{method} {}", http_path(path))
}

fn http_path(path: &str) -> String {
    let path = path.split(['?', '#']).next().unwrap_or("");
    let segments: Vec<&str> = path
        .split('/')
        .map(str::trim)
        .filter(|segment| !segment.is_empty())
        .map(|segment| if is_param(segment) { PARAM } else { segment })
        .collect();
    format!("/{}", segments.join("/"))
}

fn is_param(segment: &str) -> bool {
    segment.starts_with([':', '{', '<', '[', '$', '%', '#'])
        || segment.contains('{')
        || segment == "*"
        || segment == "**"
        || segment.chars().all(|c| c.is_ascii_digit())
        || (segment.len() == 36
            && segment.chars().filter(|c| *c == '-').count() == 4
            && segment.chars().all(|c| c.is_ascii_hexdigit() || c == '-'))
}

fn table(engine: Option<&str>, name: &str) -> Option<String> {
    let name = name
        .trim_matches(|c| matches!(c, '`' | '"' | '[' | ']' | '\'' | ';' | ',' | '(' | ')'))
        .rsplit('.')
        .next()?
        .trim_matches(|c| matches!(c, '`' | '"' | '[' | ']'))
        .to_ascii_lowercase();
    if name.is_empty()
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        || name.chars().all(|c| c.is_ascii_digit())
        || SQL_WORDS.contains(&name.as_str())
    {
        return None;
    }
    Some(format!("{}:{name}", engine.unwrap_or("sql")))
}

const SQL_WORDS: &[&str] = &[
    "select",
    "from",
    "where",
    "set",
    "values",
    "table",
    "into",
    "join",
    "dual",
    "lateral",
    "unnest",
    "only",
    "information_schema",
    "pg_catalog",
    "sqlite_master",
    "the",
    "a",
    "an",
    "this",
    "that",
    "and",
    "or",
    "not",
    "as",
    "on",
    "in",
    "if",
    "exists",
    "using",
    "with",
];

/// One document's interfaces, indexed so a dependency is matched without scanning them all.
#[derive(Default)]
pub(crate) struct Provided<'a> {
    exact: HashSet<(Kind, &'a str)>,
    /// `http` identities by path segment count.
    http: HashMap<usize, Vec<&'a str>>,
    grpc: Vec<&'a str>,
    /// `topic` brokers by topic name.
    topics: HashMap<&'a str, Vec<&'a str>>,
    resources: Vec<&'a str>,
}
impl<'a> Provided<'a> {
    pub(crate) fn new(interfaces: &'a [Item]) -> Self {
        let mut provided = Self::default();
        for item in interfaces {
            let identity = item.identity.as_str();
            if !item.role.provides() {
                continue;
            }
            provided.exact.insert((item.kind, identity));
            match item.kind {
                Kind::Http => {
                    if let Some((_, path)) = identity.split_once(' ') {
                        provided
                            .http
                            .entry(segments(path).len())
                            .or_default()
                            .push(identity);
                    }
                }
                Kind::Grpc => provided.grpc.push(identity),
                Kind::Topic => {
                    if let Some((broker, name)) = identity.split_once(':') {
                        provided.topics.entry(name).or_default().push(broker);
                    }
                }
                Kind::Resource => provided.resources.push(identity),
                Kind::Graphql | Kind::Package | Kind::Database => {}
            }
        }
        provided
    }
    /// Whether an interface satisfies a dependency of `kind` and `identity`.
    pub(crate) fn provides(&self, kind: Kind, identity: &str) -> bool {
        // An `http` identity without a method never matches, not even itself.
        if self.exact.contains(&(kind, identity)) && (kind != Kind::Http || identity.contains(' '))
        {
            return true;
        }
        match kind {
            Kind::Http => identity.split_once(' ').is_some_and(|(_, path)| {
                self.http
                    .get(&segments(path).len())
                    .is_some_and(|all| all.iter().any(|i| http_matches(identity, i)))
            }),
            Kind::Grpc => self.grpc.iter().any(|i| grpc_matches(identity, i)),
            Kind::Topic => identity.split_once(':').is_some_and(|(broker, name)| {
                self.topics.get(name).is_some_and(|brokers| {
                    brokers
                        .iter()
                        .any(|b| *b == broker || broker == "topic" || *b == "topic")
                })
            }),
            Kind::Resource => self.resources.iter().any(|i| resource_matches(identity, i)),
            Kind::Graphql | Kind::Package | Kind::Database => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caller_identities_are_normalised_like_documents() {
        assert_eq!(
            normalise(Kind::Http, "get /orders/:id?x=1"),
            "GET /orders/{}"
        );
        assert_eq!(normalise(Kind::Http, "/orders/42/"), "* /orders/{}");
        assert_eq!(normalise(Kind::Http, "any /x/{id}"), "* /x/{}");
        assert_eq!(normalise(Kind::Database, "public.\"Orders\""), "sql:orders");
        assert_eq!(
            normalise(Kind::Database, "postgres:`items`"),
            "postgres:items"
        );
        assert_eq!(
            normalise(Kind::Grpc, " shop.v1.Orders/Get "),
            "shop.v1.Orders/Get"
        );
    }

    #[test]
    fn identities_match_by_kind_rules() {
        assert!(matches(Kind::Http, "GET /orders/{}", "GET /orders/{}"));
        assert!(matches(Kind::Http, "* /orders/7", "GET /orders/{}"));
        assert!(matches(Kind::Http, "GET /orders/{}", "* /orders/{}"));
        assert!(!matches(Kind::Http, "POST /orders/{}", "GET /orders/{}"));
        assert!(!matches(Kind::Http, "GET /orders", "GET /orders/{}"));
        assert!(!matches(Kind::Http, "GET /orders/{}", "GET /items/{}"));
        assert!(matches(
            Kind::Grpc,
            "shop.v1.Orders/Get",
            "shop.v1.Orders/Get"
        ));
        assert!(matches(Kind::Grpc, "Orders/Get", "shop.v1.Orders/Get"));
        assert!(matches(
            Kind::Grpc,
            "shop.v1.Orders/Get",
            "shop.v1.Orders/*"
        ));
        assert!(matches(Kind::Grpc, "Orders/Get", "shop.v1.Orders/*"));
        assert!(!matches(Kind::Grpc, "Order/Get", "shop.v1.Orders/*"));
        assert!(!matches(
            Kind::Grpc,
            "shop.v2.Orders/Get",
            "shop.v1.Orders/Get"
        ));
        assert!(matches(Kind::Topic, "topic:orders", "kafka:orders"));
        assert!(matches(Kind::Topic, "kafka:orders", "topic:orders"));
        assert!(matches(Kind::Topic, "kafka:orders", "kafka:orders"));
        assert!(!matches(Kind::Topic, "nats:orders", "kafka:orders"));
        assert!(!matches(Kind::Topic, "kafka:orders", "kafka:payments"));
        assert!(matches(Kind::Package, "npm:x", "npm:x"));
        assert!(!matches(Kind::Package, "npm:x", "npm:y"));
        assert!(matches(Kind::Graphql, "query.order", "query.order"));
        assert!(!matches(Kind::Database, "sql:orders", "postgres:orders"));
        assert!(matches(Kind::Resource, "postgres://db", "postgres://db"));
        assert!(matches(
            Kind::Resource,
            "postgres://db/orders",
            "postgres://db"
        ));
        assert!(!matches(
            Kind::Resource,
            "postgres://db",
            "postgres://db/orders"
        ));
        assert!(!matches(
            Kind::Resource,
            "postgres://db2/x",
            "postgres://db"
        ));
    }

    #[test]
    fn resource_urls_normalise() {
        for (url, expected) in [
            (
                "postgresql://u:p@Orders-DB:5432/orders?ssl=1",
                Some("postgres://orders-db/orders"),
            ),
            (
                "jdbc:postgresql://db.internal/app",
                Some("postgres://db.internal/app"),
            ),
            (
                "jdbc:sqlserver://sql1:1433;databaseName=Sales",
                Some("sqlserver://sql1/sales"),
            ),
            (
                "mongodb+srv://u:p@a.mongo.net,b.mongo.net/app",
                Some("mongodb://a.mongo.net/app"),
            ),
            ("redis://localhost:6379/0", Some("redis://local")),
            (
                "postgres://${DB_HOST}:5432/orders",
                Some("postgres://local/orders"),
            ),
            ("s3://my-bucket/some/key.json", Some("s3://my-bucket")),
            ("amqps://mq.example.com", Some("rabbitmq://mq.example.com")),
            ("https://example.com", None),
        ] {
            assert_eq!(resource_url(url).as_deref(), expected, "{url}");
        }
        assert_eq!(
            normalise(Kind::Resource, "postgres orders-db/orders"),
            "postgres://orders-db/orders"
        );
        assert_eq!(
            normalise(Kind::Resource, "Postgres://Orders-DB"),
            "postgres://orders-db"
        );
        // A one-label host named after a product or role says nothing about which server.
        assert_eq!(
            normalise(Kind::Resource, "Postgres://DB"),
            "postgres://local"
        );
        assert_eq!(
            normalise(Kind::Resource, "redis://redis:6379"),
            "redis://local"
        );
        assert_eq!(normalise(Kind::Resource, "Unknown-Thing"), "unknown-thing");
        assert_eq!(
            resource_parts("postgres://db/orders"),
            Some(("postgres", "db", Some("orders")))
        );
    }

    #[test]
    fn the_index_answers_like_the_rules() {
        let items: Vec<Item> = serde_json::from_value(serde_json::json!([
            {"kind":"http","identity":"GET /orders/{}","role":"serves"},
            {"kind":"grpc","identity":"shop.v1.Orders/*","role":"serves"},
            {"kind":"topic","identity":"kafka:orders.created","role":"publishes"},
            {"kind":"package","identity":"cargo:orders-client","role":"exports","version":"1.4.0"},
            {"kind":"resource","identity":"postgres://orders-db","role":"owns"}
        ]))
        .unwrap();
        let provided = Provided::new(&items);
        for (kind, identity, expected) in [
            (Kind::Http, "GET /orders/{}", true),
            (Kind::Http, "* /orders/{}", true),
            (Kind::Http, "GET /orders/{}/items", false),
            (Kind::Http, "malformed", false),
            (Kind::Grpc, "Orders/Get", true),
            (Kind::Grpc, "shop.v1.Payments/Get", false),
            (Kind::Topic, "topic:orders.created", true),
            (Kind::Topic, "nats:orders.created", false),
            (Kind::Package, "cargo:orders-client", true),
            (Kind::Package, "cargo:other", false),
            (Kind::Database, "sql:orders", false),
            (Kind::Resource, "postgres://orders-db/orders", true),
            (Kind::Resource, "postgres://orders-db", true),
            (Kind::Resource, "postgres://other-db", false),
        ] {
            assert_eq!(provided.provides(kind, identity), expected, "{identity}");
        }
    }
}
