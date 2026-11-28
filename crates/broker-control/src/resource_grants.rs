//! The resource grant rules as stored: plain rows assembled into one snapshot in Rust.
use crate::{
    ControlError,
    db::{self, Row, Sql, Tx},
    error::Error,
};
use broker_store::time::TimestampMicros;
use std::{collections::BTreeMap, fmt};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceGrantReadError {
    MalformedStored,
    Control(ControlError),
}
impl From<ControlError> for ResourceGrantReadError {
    fn from(value: ControlError) -> Self {
        Self::Control(value)
    }
}
impl From<Error> for ResourceGrantReadError {
    fn from(value: Error) -> Self {
        if value.code == "corrupt_row" {
            Self::MalformedStored
        } else {
            Self::Control(value.into())
        }
    }
}
impl fmt::Display for ResourceGrantReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedStored => f.write_str("malformed resource grant snapshot"),
            Self::Control(error) => fmt::Display::fmt(error, f),
        }
    }
}
impl std::error::Error for ResourceGrantReadError {}

/// One stored rule. Raw selectors and capabilities only mean something once compiled.
pub struct ResourceGrantRule {
    id: String,
    name: String,
    access_kind: String,
    principal: String,
    s3_route: String,
    capabilities: Vec<String>,
    projects: Vec<String>,
    s3_operations: Vec<String>,
    s3_prefixes: Vec<String>,
    created_at: TimestampMicros,
    updated_at: TimestampMicros,
}
impl ResourceGrantRule {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn access_kind(&self) -> &str {
        &self.access_kind
    }
    pub fn principal(&self) -> &str {
        &self.principal
    }
    pub fn s3_route(&self) -> &str {
        &self.s3_route
    }
    pub fn capabilities(&self) -> &[String] {
        &self.capabilities
    }
    pub fn projects(&self) -> &[String] {
        &self.projects
    }
    pub fn s3_operations(&self) -> &[String] {
        &self.s3_operations
    }
    pub fn s3_prefixes(&self) -> &[String] {
        &self.s3_prefixes
    }
    pub fn created_at(&self) -> TimestampMicros {
        self.created_at
    }
    pub fn updated_at(&self) -> TimestampMicros {
        self.updated_at
    }
}
/// Every rule at one revision, ordered by id with each value list sorted.
pub struct ResourceGrantSnapshot {
    revision: i64,
    updated_at: TimestampMicros,
    rules: Vec<ResourceGrantRule>,
}
impl ResourceGrantSnapshot {
    pub fn revision(&self) -> i64 {
        self.revision
    }
    pub fn updated_at(&self) -> TimestampMicros {
        self.updated_at
    }
    pub fn rules(&self) -> &[ResourceGrantRule] {
        &self.rules
    }
}
broker_security::redacted!(ResourceGrantRule, ResourceGrantSnapshot);

const STATE: &str = "SELECT revision,updated_at FROM resource_acl_state WHERE id=1";
const RULES: &str =
    "SELECT id,name,access_kind,principal,s3_route,created_at,updated_at FROM resource_grants";
const CHILDREN: [&str; 4] = [
    "SELECT grant_id,value FROM grant_capabilities",
    "SELECT grant_id,value FROM grant_projects",
    "SELECT grant_id,value FROM grant_s3_operations",
    "SELECT grant_id,value FROM grant_s3_prefixes",
];
static STATE_SQL: Sql = Sql::new(STATE);
static RULES_SQL: Sql = Sql::new(RULES);
static CHILDREN_SQL: [Sql; 4] = [
    Sql::new(CHILDREN[0]),
    Sql::new(CHILDREN[1]),
    Sql::new(CHILDREN[2]),
    Sql::new(CHILDREN[3]),
];

/// The current grants revision; every grant write increments it.
pub(crate) async fn revision(tx: &mut Tx) -> Result<i64, Error> {
    let row = tx
        .one(&STATE_SQL, &[])
        .await?
        .ok_or_else(|| db::corrupt(()))?;
    row.int(0)
}
/// Every rule, read in the caller's transaction.
pub(crate) async fn read(tx: &mut Tx) -> Result<ResourceGrantSnapshot, Error> {
    let state = tx
        .one(&STATE_SQL, &[])
        .await?
        .ok_or_else(|| db::corrupt(()))?;
    let rules = tx.all(&RULES_SQL, &[]).await?;
    let mut children: [Vec<Row>; 4] = Default::default();
    for (rows, sql) in children.iter_mut().zip(&CHILDREN_SQL) {
        *rows = tx.all(sql, &[]).await?;
    }
    assemble(state, rules, children)
}
/// Every rule, in a read transaction of its own.
pub(crate) async fn read_db(
    db: &db::Db,
    deadline: std::time::Instant,
) -> Result<ResourceGrantSnapshot, ResourceGrantReadError> {
    let mut tx = db.read(deadline).await?;
    let snapshot = read(&mut tx).await?;
    tx.commit().await?;
    Ok(snapshot)
}
/// Reads the grants on a PostgreSQL connection held by a flow not yet on [`Tx`].
pub(crate) async fn read_pg(
    conn: &mut sqlx_postgres::PgConnection,
) -> Result<ResourceGrantSnapshot, ResourceGrantReadError> {
    let state = db::pg_select(conn, STATE).await?.into_iter().next();
    let rules = db::pg_select(conn, RULES).await?;
    let mut children: [Vec<Row>; 4] = Default::default();
    for (rows, sql) in children.iter_mut().zip(CHILDREN) {
        *rows = db::pg_select(conn, sql).await?;
    }
    Ok(assemble(
        state.ok_or(ResourceGrantReadError::MalformedStored)?,
        rules,
        children,
    )?)
}
/// Reads the grants on a SQLite connection held by a flow not yet on [`Tx`].
pub(crate) fn read_sqlite(
    conn: &rusqlite::Connection,
) -> Result<ResourceGrantSnapshot, ResourceGrantReadError> {
    let state = db::sqlite_select(conn, STATE)?.into_iter().next();
    let rules = db::sqlite_select(conn, RULES)?;
    let mut children: [Vec<Row>; 4] = Default::default();
    for (rows, sql) in children.iter_mut().zip(CHILDREN) {
        *rows = db::sqlite_select(conn, sql)?;
    }
    Ok(assemble(
        state.ok_or(ResourceGrantReadError::MalformedStored)?,
        rules,
        children,
    )?)
}

fn timestamp(value: i64) -> Result<TimestampMicros, Error> {
    TimestampMicros::new(value).map_err(db::corrupt)
}
fn assemble(
    state: Row,
    rules: Vec<Row>,
    children: [Vec<Row>; 4],
) -> Result<ResourceGrantSnapshot, Error> {
    let revision = state.int(0)?;
    if revision < 1 {
        return Err(db::corrupt(()));
    }
    let mut by_id = BTreeMap::new();
    for mut row in rules {
        let id = row.take_text(0)?;
        let rule = ResourceGrantRule {
            name: row.take_text(1)?,
            access_kind: row.take_text(2)?,
            principal: row.take_text(3)?,
            s3_route: row.take_text(4)?,
            created_at: timestamp(row.int(5)?)?,
            updated_at: timestamp(row.int(6)?)?,
            id: id.clone(),
            capabilities: Vec::new(),
            projects: Vec::new(),
            s3_operations: Vec::new(),
            s3_prefixes: Vec::new(),
        };
        by_id.insert(id, rule);
    }
    let [capabilities, projects, operations, prefixes] = children;
    for (rows, field) in [
        (capabilities, 0),
        (projects, 1),
        (operations, 2),
        (prefixes, 3),
    ] {
        for mut row in rows {
            let rule = by_id.get_mut(row.text(0)?).ok_or_else(|| db::corrupt(()))?;
            let list = match field {
                0 => &mut rule.capabilities,
                1 => &mut rule.projects,
                2 => &mut rule.s3_operations,
                _ => &mut rule.s3_prefixes,
            };
            list.push(row.take_text(1)?);
        }
    }
    let rules = by_id
        .into_values()
        .map(|mut rule| {
            for list in [
                &mut rule.capabilities,
                &mut rule.projects,
                &mut rule.s3_operations,
                &mut rule.s3_prefixes,
            ] {
                list.sort_unstable();
            }
            rule
        })
        .collect();
    Ok(ResourceGrantSnapshot {
        revision,
        updated_at: timestamp(state.int(1)?)?,
        rules,
    })
}

/// Builds a snapshot from JSON rules, for policy unit tests.
#[cfg(test)]
pub(crate) fn snapshot_from_json(
    revision: i64,
    rules: &serde_json::Value,
) -> ResourceGrantSnapshot {
    use crate::db::Value;
    let text = |v: &serde_json::Value| Value::Text(v.as_str().unwrap().to_owned());
    let mut rows = Vec::new();
    let mut children: [Vec<Row>; 4] = Default::default();
    for rule in rules.as_array().unwrap() {
        rows.push(Row(vec![
            text(&rule["id"]),
            text(&rule["name"]),
            text(&rule["access_kind"]),
            text(&rule["principal"]),
            text(&rule["s3_route"]),
            Value::Int(0),
            Value::Int(0),
        ]));
        for (rows, key) in
            children
                .iter_mut()
                .zip(["capabilities", "projects", "s3_operations", "s3_prefixes"])
        {
            for value in rule[key].as_array().unwrap() {
                rows.push(Row(vec![text(&rule["id"]), text(value)]));
            }
        }
    }
    assemble(
        Row(vec![Value::Int(revision), Value::Int(0)]),
        rows,
        children,
    )
    .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Value;
    #[test]
    fn rows_assemble_sorted_rules_and_reject_orphans() {
        let state = || Row(vec![Value::Int(3), Value::Int(9)]);
        let rule = |id: &str| {
            Row(vec![
                Value::Text(id.into()),
                Value::Text("n".into()),
                Value::Text("user".into()),
                Value::Text("alice".into()),
                Value::Text("".into()),
                Value::Int(1),
                Value::Int(2),
            ])
        };
        let child = |id: &str, v: &str| Row(vec![Value::Text(id.into()), Value::Text(v.into())]);
        let snapshot = assemble(
            state(),
            vec![rule("b"), rule("a")],
            [
                vec![child("a", "z"), child("a", "b"), child("b", "x")],
                vec![],
                vec![],
                vec![child("b", "p")],
            ],
        )
        .unwrap();
        assert_eq!(
            (snapshot.revision(), snapshot.updated_at().as_i64()),
            (3, 9)
        );
        let ids: Vec<_> = snapshot.rules().iter().map(|r| r.id()).collect();
        assert_eq!(ids, ["a", "b"]);
        assert_eq!(snapshot.rules()[0].capabilities(), ["b", "z"]);
        assert_eq!(snapshot.rules()[1].s3_prefixes(), ["p"]);
        assert_eq!(format!("{snapshot:?}"), "ResourceGrantSnapshot([REDACTED])");
        assert!(
            assemble(
                state(),
                vec![],
                [vec![child("x", "y")], vec![], vec![], vec![]]
            )
            .is_err()
        );
        assert!(
            assemble(
                Row(vec![Value::Int(0), Value::Int(0)]),
                vec![],
                Default::default()
            )
            .is_err()
        );
        let mut bad = rule("a");
        bad.0[5] = Value::Int(-1);
        assert!(assemble(state(), vec![bad], Default::default()).is_err());
    }
}
