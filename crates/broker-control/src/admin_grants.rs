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
use axum::http::StatusCode;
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
fn precondition_required() -> Error {
    Error::invalid(
        "precondition_required",
        "A positive policy revision is required",
    )
    .with_status(StatusCode::PRECONDITION_REQUIRED)
}

/// An absent `If-Match` means last write wins; a present one must name a positive revision.
pub fn parse_grant_if_match(value: Option<&str>) -> Result<Option<u64>, Error> {
    let Some(value) = value.map(str::trim) else {
        return Ok(None);
    };
    let value = value.strip_prefix("W/").unwrap_or(value);
    let value = match value.strip_prefix('"') {
        Some(value) => value.strip_suffix('"').ok_or_else(precondition_required)?,
        None => value,
    };
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(precondition_required());
    }
    value
        .parse()
        .ok()
        .filter(|revision| *revision > 0)
        .map(Some)
        .ok_or_else(precondition_required)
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
    /// Applies one grant write and returns the resulting rules. With `expected`, the write
    /// fails with `revision_conflict` unless the current revision matches.
    pub async fn write_grant(
        &self,
        request: AdminGrantRequest<'_>,
        expected: Option<u64>,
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
        if expected.is_some_and(|expected| u64::try_from(revision).ok() != Some(expected)) {
            return Err(Error::conflict(
                "revision_conflict",
                "Policy revision changed",
            ));
        }
        let now = now()?;
        match request {
            AdminGrantRequest::Create(input) => {
                write_rule(&mut tx, &INSERT, &normalized(input, &input.id)?, now).await?
            }
            AdminGrantRequest::Update { id, grant } => {
                write_rule(&mut tx, &UPDATE, &normalized(grant, id)?, now).await?
            }
            AdminGrantRequest::Delete { id } => {
                let id = id.trim();
                if !safe_identity_segment(id, 128) {
                    return Err(invalid_grant());
                }
                for (delete, _) in &CHILDREN {
                    tx.exec(delete, &[id.into()]).await?;
                }
                if tx.exec(&DELETE, &[id.into()]).await? != 1 {
                    return Err(write_failed());
                }
            }
        }
        tx.exec(&BUMP, &[(revision + 1).into(), now.into()]).await?;
        let snapshot = resource_grants::read(&mut tx).await?;
        validate_snapshot(&snapshot, routes)?;
        tx.commit().await?;
        Ok(snapshot)
    }
}

async fn write_rule(
    tx: &mut Tx,
    statement: &'static Sql,
    grant: &AdminGrantInput,
    now: i64,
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
        .map_err(|e| {
            if e.code == "duplicate" {
                write_failed()
            } else {
                e
            }
        })?;
    if changed != 1 {
        return Err(write_failed());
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
