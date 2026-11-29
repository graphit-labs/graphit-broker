//! Installation registration and the stored inventories Now channels check.
use crate::{
    Control, InstanceInventory, InstanceOwner, InstanceProjectVersions, PresenceOp, Principal,
    db::{self, Db, Row, Sql, Tx},
    error::Error,
    flow::now_micros,
    instance_registry::{
        canonical_project_id, canonical_version, owner_conflict, valid_owner_value,
    },
    resource_policy::{Policy, Who},
};
use std::time::Instant;

/// One installation as stored, with its owner.
pub(crate) struct StoredInstanceInventory {
    pub(crate) owner: InstanceOwner,
    pub(crate) inventory: InstanceInventory,
}

static PARENT: Sql =
    Sql::new("SELECT owner_issuer,owner_subject FROM broker_instances WHERE instance_id=$1");
static PARENT_FOR_UPDATE: Sql = Sql::new(
    "SELECT owner_issuer,owner_subject,created_at,updated_at FROM broker_instances WHERE instance_id=$1 FOR UPDATE",
);
static VERSIONS: Sql = Sql::new(
    "SELECT project_id,position,version FROM broker_instance_project_versions WHERE instance_id=$1",
);
static INSERT_PARENT: Sql = Sql::with_mysql(
    "INSERT INTO broker_instances(instance_id,owner_issuer,owner_subject,created_at,updated_at) VALUES($1,$2,$3,$4,$4) ON CONFLICT(instance_id) DO NOTHING",
    "INSERT INTO broker_instances(instance_id,owner_issuer,owner_subject,created_at,updated_at) VALUES($1,$2,$3,$4,$4) ON DUPLICATE KEY UPDATE instance_id=VALUES(instance_id)",
);
static DELETE_VERSIONS: Sql =
    Sql::new("DELETE FROM broker_instance_project_versions WHERE instance_id=$1");
static INSERT_VERSION: Sql = Sql::new(
    "INSERT INTO broker_instance_project_versions(instance_id,project_id,position,version) VALUES($1,$2,$3,$4)",
);
static TOUCH: Sql = Sql::new("UPDATE broker_instances SET updated_at=$2 WHERE instance_id=$1");

fn parse_owner(row: &Row) -> Result<InstanceOwner, Error> {
    let (issuer, subject) = (row.text(0)?, row.text(1)?);
    if !valid_owner_value(issuer, 1024) || !valid_owner_value(subject, 512) {
        return Err(db::corrupt(()));
    }
    InstanceOwner::new(issuer, subject).map_err(db::corrupt)
}
fn timestamp(value: i64) -> Result<i64, Error> {
    if value < 0 {
        return Err(db::corrupt(()));
    }
    Ok(value)
}
/// Groups `(project_id, position, version)` rows into a validated inventory.
fn inventory(id: &str, mut rows: Vec<(String, i64, String)>) -> Result<InstanceInventory, Error> {
    rows.sort_unstable_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
    let mut projects: Vec<InstanceProjectVersions> = Vec::new();
    let mut current: Option<(String, Vec<String>)> = None;
    for (project, position, version) in rows {
        if !canonical_project_id(&project) || !canonical_version(&version) {
            return Err(db::corrupt(()));
        }
        if current.as_ref().is_some_and(|(p, _)| *p != project)
            && let Some((p, versions)) = current.take()
        {
            projects.push(InstanceProjectVersions::new(p, versions).map_err(db::corrupt)?);
        }
        let (_, versions) = current.get_or_insert_with(|| (project, Vec::new()));
        if usize::try_from(position).ok() != Some(versions.len() + 1)
            || versions.last().is_some_and(|v| *v >= version)
        {
            return Err(db::corrupt(()));
        }
        versions.push(version);
    }
    if let Some((p, versions)) = current {
        projects.push(InstanceProjectVersions::new(p, versions).map_err(db::corrupt)?);
    }
    InstanceInventory::new(id.to_owned(), projects).map_err(db::corrupt)
}
fn version_row(mut row: Row) -> Result<(String, i64, String), Error> {
    Ok((row.take_text(0)?, row.int(1)?, row.take_text(2)?))
}
async fn read(tx: &mut Tx, id: &str) -> Result<Option<StoredInstanceInventory>, Error> {
    let Some(parent) = tx.one(&PARENT, &[id.into()]).await? else {
        return Ok(None);
    };
    let rows = tx.all(&VERSIONS, &[id.into()]).await?;
    let rows = rows
        .into_iter()
        .map(version_row)
        .collect::<Result<_, _>>()?;
    Ok(Some(StoredInstanceInventory {
        owner: parse_owner(&parent)?,
        inventory: inventory(id, rows)?,
    }))
}
/// Replaces the stored inventory of `inventory.instance_id`, creating it for `owner`.
async fn replace(
    db: &Db,
    owner: &InstanceOwner,
    inventory: &InstanceInventory,
    deadline: Instant,
) -> Result<(), Error> {
    let id = inventory.instance_id();
    let mut tx = db.write(deadline).await?;
    let stamp = now_micros().map_err(|_| Error::internal("clock", "invalid system clock"))?;
    let mut parent = tx.one(&PARENT_FOR_UPDATE, &[id.into()]).await?;
    let mut created = false;
    if parent.is_none() {
        let params = [
            id.into(),
            owner.issuer().into(),
            owner.subject().into(),
            stamp.into(),
        ];
        tx.exec(&INSERT_PARENT, &params).await?;
        parent = tx.one(&PARENT_FOR_UPDATE, &[id.into()]).await?;
        created = true;
    }
    let parent = parent.ok_or_else(Error::storage)?;
    let current = parse_owner(&parent)?;
    if current.issuer() != owner.issuer() || current.subject() != owner.subject() {
        return Err(owner_conflict());
    }
    let created_at = timestamp(parent.int(2)?)?;
    let mut updated_at = timestamp(parent.int(3)?)?;
    // Another registrant may have created the row between the two reads.
    created &= created_at == stamp;
    let rows = tx.all(&VERSIONS, &[id.into()]).await?;
    let rows = rows
        .into_iter()
        .map(version_row)
        .collect::<Result<_, _>>()?;
    let same = self::inventory(id, rows)? == *inventory;
    if !same {
        tx.exec(&DELETE_VERSIONS, &[id.into()]).await?;
        for project in inventory.projects() {
            for (position, version) in (1i64..).zip(project.versions()) {
                let params = [
                    id.into(),
                    project.project_id().into(),
                    position.into(),
                    version.into(),
                ];
                tx.exec(&INSERT_VERSION, &params).await?;
            }
        }
        if !created {
            updated_at = stamp.max(updated_at);
            tx.exec(&TOUCH, &[id.into(), updated_at.into()]).await?;
        }
    }
    tx.commit().await
}

/// Every listed project (or, for an empty inventory, every project) allows `op`.
fn allows_all(
    policy: &Policy,
    who: Who<'_>,
    op: PresenceOp,
    inventory: &InstanceInventory,
) -> Result<bool, Error> {
    if inventory.projects().is_empty() {
        return Ok(policy.allows(who, op.as_str(), None)?);
    }
    for project in inventory.projects() {
        if !policy.allows(who, op.as_str(), Some(project.project_id()))? {
            return Ok(false);
        }
    }
    Ok(true)
}

impl Control {
    /// Registers the caller's installation: every project needs Presence publish (an empty
    /// inventory needs it on every project), and an existing installation must be theirs.
    pub async fn register_instance(
        &self,
        principal: &Principal,
        inventory: &InstanceInventory,
    ) -> Result<(), Error> {
        let policy = self.policy().await?;
        if !allows_all(&policy, principal.who(), PresenceOp::Publish, inventory)? {
            return Err(Error::denied());
        }
        let owner = InstanceOwner::new(principal.issuer(), principal.subject())?;
        replace(self.db(), &owner, inventory, self.deadline())
            .await
            .map_err(|e| e.context("registration_unavailable"))
    }

    /// One stored installation; failures keep their generic codes for the caller to name.
    pub(crate) async fn read_instance(
        &self,
        instance_id: &str,
    ) -> Result<Option<StoredInstanceInventory>, Error> {
        let mut tx = self.db().read(self.deadline()).await?;
        let snapshot = read(&mut tx, instance_id).await?;
        tx.commit().await?;
        Ok(snapshot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: &str = "01D39ZY06FGSCTVN4T2V9PKHFZ";
    const B: &str = "01D39ZY06FGSCTVN4T2V9PKHG0";
    fn row(p: &str, n: i64, v: &str) -> (String, i64, String) {
        (p.into(), n, v.into())
    }
    #[test]
    fn stored_rows_group_into_a_canonical_inventory() {
        let inv = inventory(
            "station",
            vec![row(B, 1, "界😀"), row(A, 2, "release"), row(A, 1, "main")],
        )
        .unwrap();
        assert_eq!(inv.projects().len(), 2);
        assert_eq!(inv.projects()[0].versions(), ["main", "release"]);
        assert!(inventory("station", vec![]).unwrap().projects().is_empty());
        for rows in [
            vec![row(A, 0, "main")],
            vec![row(A, 2, "main")],
            vec![row(A, 1, "main"), row(A, 3, "release")],
            vec![row(A, 1, "release"), row(A, 2, "main")],
            vec![row(A, 1, "main"), row(A, 2, "main")],
            vec![row("friendly", 1, "main")],
            vec![row(&A.to_lowercase(), 1, "main")],
            vec![row(A, 1, " main")],
            vec![row(A, 1, "")],
        ] {
            assert!(inventory("station", rows).is_err());
        }
    }
}
