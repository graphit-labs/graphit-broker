//! Resource grant writes. Each write bumps the grants revision and is checked against the
//! whole resulting rule set before it commits.
pub(crate) mod validation;
use crate::{
    Control, ResourceGrantSnapshot,
    db::{self, Sql, Tx},
    error::Error,
    flow::now,
    identity::safe_identity_segment,
    resource_grants,
};
use serde::Deserialize;
use std::{collections::BTreeSet, fmt};
use validation::{normalized, validate_snapshot};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminGrantInput {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub access: String,
    #[serde(default)]
    pub principal: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub projects: Vec<String>,
    #[serde(default)]
    pub s3_operations: Vec<String>,
    #[serde(default)]
    pub s3_prefixes: Vec<String>,
    #[serde(default)]
    pub s3_route: String,
}
impl fmt::Debug for AdminGrantInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdminGrantInput([REDACTED])")
    }
}
pub enum AdminGrantRequest<'a> {
    Create(&'a AdminGrantInput),
    Update {
        id: &'a str,
        grant: &'a AdminGrantInput,
    },
    Delete {
        id: &'a str,
    },
}

/// The storage route names the server configures; grants may only name these.
pub struct AdminGrantRoutes {
    pub(crate) names: BTreeSet<String>,
    pub(crate) default: String,
}
impl AdminGrantRoutes {
    pub fn new(names: impl IntoIterator<Item = String>, default: String) -> Result<Self, Error> {
        let names: BTreeSet<_> = names.into_iter().collect();
        if names.iter().any(|name| !safe_identity_segment(name, 128))
            || (!default.is_empty() && !names.contains(&default))
        {
            return Err(Error::invalid("configuration", "invalid storage routes"));
        }
        Ok(Self { names, default })
    }
    /// The configured route names, sorted.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.names.iter().map(String::as_str)
    }
    /// The route grants use when they name none; empty when there is no default.
    pub fn default_route(&self) -> &str {
        &self.default
    }
}
impl fmt::Debug for AdminGrantRoutes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdminGrantRoutes([REDACTED])")
    }
}

pub(crate) fn invalid_grant() -> Error {
    Error::invalid("invalid_grant", "Invalid resource grant")
}
fn write_failed() -> Error {
    Error::invalid("grant_write_failed", "Resource grant write failed")
}
fn taken() -> Error {
    write_failed()
        .on_field("id", "taken")
        .saying("A grant with this id already exists")
}
fn missing() -> Error {
    write_failed()
        .on_field("id", "not_found")
        .saying("The grant no longer exists")
}
static LOCK_STATE: Sql = Sql::new("SELECT revision FROM resource_acl_state WHERE id=1 FOR UPDATE");
static INSERT: Sql = Sql::new(
    "INSERT INTO resource_grants(id,name,access_kind,principal,s3_route,created_at,updated_at) \
     VALUES($1,$2,$3,$4,$5,$6,$6)",
);
static UPDATE: Sql = Sql::new(
    "UPDATE resource_grants SET name=$2,access_kind=$3,principal=$4,s3_route=$5,updated_at=$6 \
     WHERE id=$1",
);
static DELETE: Sql = Sql::new("DELETE FROM resource_grants WHERE id=$1");
static MANAGED: Sql =
    Sql::new("SELECT managed_by FROM resource_grant_management WHERE grant_id=$1");
static INSERT_MANAGED: Sql =
    Sql::new("INSERT INTO resource_grant_management(grant_id,managed_by) VALUES($1,$2)");
static DELETE_MANAGED: Sql = Sql::new("DELETE FROM resource_grant_management WHERE grant_id=$1");
static BUMP: Sql = Sql::new("UPDATE resource_acl_state SET revision=$1,updated_at=$2 WHERE id=1");
static CHILDREN: [(Sql, Sql); 4] = [
    (
        Sql::new("DELETE FROM grant_capabilities WHERE grant_id=$1"),
        Sql::new("INSERT INTO grant_capabilities(grant_id,value) VALUES($1,$2)"),
    ),
    (
        Sql::new("DELETE FROM grant_projects WHERE grant_id=$1"),
        Sql::new("INSERT INTO grant_projects(grant_id,value) VALUES($1,$2)"),
    ),
    (
        Sql::new("DELETE FROM grant_s3_operations WHERE grant_id=$1"),
        Sql::new("INSERT INTO grant_s3_operations(grant_id,value) VALUES($1,$2)"),
    ),
    (
        Sql::new("DELETE FROM grant_s3_prefixes WHERE grant_id=$1"),
        Sql::new("INSERT INTO grant_s3_prefixes(grant_id,value) VALUES($1,$2)"),
    ),
];

impl Control {
    /// Applies one grant write and returns the resulting rules; the last write wins.
    pub async fn write_grant(
        &self,
        request: AdminGrantRequest<'_>,
        routes: &AdminGrantRoutes,
    ) -> Result<ResourceGrantSnapshot, Error> {
        let mut tx = self.db().write(self.deadline()).await?;
        let revision = tx
            .one(&LOCK_STATE, &[])
            .await?
            .ok_or_else(|| db::corrupt(()))?
            .int(0)?;
        if revision < 1 {
            return Err(db::corrupt(()));
        }
        let now = now()?;
        let target = match &request {
            AdminGrantRequest::Create(input) => input.id.trim(),
            AdminGrantRequest::Update { id, .. } | AdminGrantRequest::Delete { id } => id.trim(),
        }
        .to_owned();
        let written =
            (!matches!(request, AdminGrantRequest::Delete { .. })).then_some(target.as_str());
        if tx.one(&MANAGED, &[target.as_str().into()]).await?.is_some() {
            return Err(write_failed()
                .on_field("id", "managed")
                .saying("The Broker maintains this grant; change its repository instead"));
        }
        match request {
            AdminGrantRequest::Create(input) => {
                write_rule(&mut tx, &INSERT, &normalized(input, &input.id)?, now, taken).await?
            }
            AdminGrantRequest::Update { id, grant } => {
                write_rule(&mut tx, &UPDATE, &normalized(grant, id)?, now, missing).await?
            }
            AdminGrantRequest::Delete { id } => {
                let id = id.trim();
                if !safe_identity_segment(id, 128) {
                    return Err(invalid_grant().on_field("id", "invalid"));
                }
                for (delete, _) in &CHILDREN {
                    tx.exec(delete, &[id.into()]).await?;
                }
                if tx.exec(&DELETE, &[id.into()]).await? != 1 {
                    return Err(missing());
                }
            }
        }
        tx.exec(&BUMP, &[(revision + 1).into(), now.into()]).await?;
        let snapshot = resource_grants::read(&mut tx).await?;
        validate_snapshot(&snapshot, routes, written)?;
        tx.commit().await?;
        Ok(snapshot)
    }
}

/// Replaces (or with `grant: None` removes) the grant `id` that `managed_by` maintains, in the
/// caller's transaction, and checks the resulting rule set.
pub(crate) async fn write_managed(
    tx: &mut Tx,
    id: &str,
    grant: Option<&AdminGrantInput>,
    managed_by: &str,
    routes: &AdminGrantRoutes,
) -> Result<(), Error> {
    let revision = tx
        .one(&LOCK_STATE, &[])
        .await?
        .ok_or_else(|| db::corrupt(()))?
        .int(0)?;
    let now = now()?;
    for (delete, _) in &CHILDREN {
        tx.exec(delete, &[id.into()]).await?;
    }
    tx.exec(&DELETE_MANAGED, &[id.into()]).await?;
    tx.exec(&DELETE, &[id.into()]).await?;
    if let Some(grant) = grant {
        write_rule(tx, &INSERT, &normalized(grant, id)?, now, taken).await?;
        tx.exec(&INSERT_MANAGED, &[id.into(), managed_by.into()])
            .await?;
    }
    tx.exec(&BUMP, &[(revision + 1).into(), now.into()]).await?;
    let snapshot = resource_grants::read(tx).await?;
    validate_snapshot(&snapshot, routes, grant.is_some().then_some(id))
}

async fn write_rule(
    tx: &mut Tx,
    statement: &'static Sql,
    grant: &AdminGrantInput,
    now: i64,
    failed: fn() -> Error,
) -> Result<(), Error> {
    let changed = tx
        .exec(
            statement,
            &[
                grant.id.as_str().into(),
                grant.name.as_str().into(),
                grant.access.as_str().into(),
                grant.principal.as_str().into(),
                grant.s3_route.as_str().into(),
                now.into(),
            ],
        )
        .await
        .map_err(|e| if e.code == "duplicate" { taken() } else { e })?;
    if changed != 1 {
        return Err(failed());
    }
    for ((delete, insert), values) in CHILDREN.iter().zip([
        &grant.capabilities,
        &grant.projects,
        &grant.s3_operations,
        &grant.s3_prefixes,
    ]) {
        tx.exec(delete, &[grant.id.as_str().into()]).await?;
        for value in values {
            tx.exec(insert, &[grant.id.as_str().into(), value.as_str().into()])
                .await?;
        }
    }
    Ok(())
}
