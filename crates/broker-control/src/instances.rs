//! Installation registration, own-inventory reads and the authorized listing.
use crate::{
    Control, InstanceInventory, InstanceOwner, InstanceProjectVersions, PresenceOp, Principal,
    RegistrationChange, RegistrationResult,
    db::{self, Db, Row, Sql, Tx},
    error::Error,
    flow::now_micros,
    instance_registry::{
        canonical_instance_id, canonical_project_id, canonical_version, invalid_inventory,
        owner_conflict, valid_owner_value,
    },
    resource_policy::{Policy, Who},
};
use std::{num::NonZeroUsize, time::Instant};

/// One installation as stored, with its owner.
pub struct StoredInstanceInventory {
    pub owner: InstanceOwner,
    pub inventory: InstanceInventory,
    pub created_at: i64,
    pub updated_at: i64,
}
broker_security::redacted!(StoredInstanceInventory);

static PARENT: Sql = Sql::new(
    "SELECT owner_issuer,owner_subject,created_at,updated_at FROM broker_instances WHERE instance_id=$1",
);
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
static PAGE: Sql = Sql::new(
    "SELECT instance_id,owner_issuer,owner_subject,created_at,updated_at FROM broker_instances WHERE instance_id>$1 ORDER BY instance_id LIMIT $2",
);
static PAGE_VERSIONS: Sql = Sql::new(
    "SELECT v.instance_id,v.project_id,v.position,v.version FROM broker_instance_project_versions v \
     JOIN (SELECT instance_id FROM broker_instances WHERE instance_id>$1 ORDER BY instance_id LIMIT $2) p \
     ON p.instance_id=v.instance_id",
);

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
fn stored(
    id: &str,
    parent: &Row,
    rows: Vec<(String, i64, String)>,
) -> Result<StoredInstanceInventory, Error> {
    Ok(StoredInstanceInventory {
        owner: parse_owner(parent)?,
        inventory: inventory(id, rows)?,
        created_at: timestamp(parent.int(2)?)?,
        updated_at: timestamp(parent.int(3)?)?,
    })
}
fn version_row(mut row: Row, offset: usize) -> Result<(String, i64, String), Error> {
    Ok((
        row.take_text(offset)?,
        row.int(offset + 1)?,
        row.take_text(offset + 2)?,
    ))
}
async fn read(tx: &mut Tx, id: &str) -> Result<Option<StoredInstanceInventory>, Error> {
    let Some(parent) = tx.one(&PARENT, &[id.into()]).await? else {
        return Ok(None);
    };
    let rows = tx.all(&VERSIONS, &[id.into()]).await?;
    let rows = rows
        .into_iter()
        .map(|row| version_row(row, 0))
        .collect::<Result<_, _>>()?;
    stored(id, &parent, rows).map(Some)
}
/// Up to `limit` installations after `after`, in the database's order of their ids.
async fn page(
    tx: &mut Tx,
    after: &str,
    limit: usize,
) -> Result<Vec<StoredInstanceInventory>, Error> {
    let params = [
        after.into(),
        i64::try_from(limit).unwrap_or(i64::MAX).into(),
    ];
    let parents = tx.all(&PAGE, &params).await?;
    let mut versions: std::collections::HashMap<String, Vec<_>> = Default::default();
    for mut row in tx.all(&PAGE_VERSIONS, &params).await? {
        let id = row.take_text(0)?;
        versions.entry(id).or_default().push(version_row(row, 1)?);
    }
    parents
        .into_iter()
        .map(|mut parent| {
            let id = parent.take_text(0)?;
            let rest = Row(parent.into_values().split_off(1));
            stored(&id, &rest, versions.remove(&id).unwrap_or_default())
        })
        .collect()
}

/// Replaces the stored inventory of `inventory.instance_id`, creating it for `owner`.
async fn replace(
    db: &Db,
    owner: &InstanceOwner,
    inventory: &InstanceInventory,
    deadline: Instant,
) -> Result<RegistrationResult, Error> {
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
        .map(|row| version_row(row, 0))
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
    tx.commit().await?;
    Ok(RegistrationResult {
        change: if created {
            RegistrationChange::Created
        } else if same {
            RegistrationChange::Unchanged
        } else {
            RegistrationChange::Updated
        },
        instance_id: id.to_owned(),
        created_at,
        updated_at,
    })
}

/// Filters for the installation listing.
pub struct InstanceListQuery {
    pub limit: NonZeroUsize,
    pub after: Option<String>,
    pub instance_id: Option<String>,
    pub project_id: Option<String>,
    pub version: Option<String>,
}
broker_security::redacted!(InstanceListQuery);
impl InstanceListQuery {
    pub const MAX_LIMIT: usize = 100;
    pub fn new(
        limit: NonZeroUsize,
        after: Option<String>,
        instance_id: Option<String>,
        project_id: Option<String>,
        version: Option<String>,
    ) -> Result<Self, Error> {
        if limit.get() > Self::MAX_LIMIT
            || after.as_deref().is_some_and(|v| !canonical_instance_id(v))
            || instance_id
                .as_deref()
                .is_some_and(|v| !canonical_instance_id(v))
            || project_id
                .as_deref()
                .is_some_and(|v| !canonical_project_id(v))
            || version.as_deref().is_some_and(|v| !canonical_version(v))
        {
            return Err(Error::invalid("INVALID_QUERY", "invalid list query"));
        }
        Ok(Self {
            limit,
            after,
            instance_id,
            project_id,
            version,
        })
    }
}
/// One installation as the caller may see it: only the projects and versions it can read.
pub struct InstanceListItem {
    pub inventory: InstanceInventory,
    pub created_at: i64,
    pub updated_at: i64,
}
pub struct InstanceList {
    pub items: Vec<InstanceListItem>,
    /// Set when more items follow the last one returned.
    pub next_after: Option<String>,
}

fn presence_read(policy: &Policy, who: Who<'_>, project: Option<&str>) -> Result<bool, Error> {
    Ok(policy.allows(who, PresenceOp::Read.as_str(), project)?)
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
fn owns(principal: &Principal, owner: &InstanceOwner) -> bool {
    owner.issuer() == principal.issuer() && owner.subject() == principal.subject()
}

impl Control {
    /// Registers the caller's installation: every project needs Presence publish (an empty
    /// inventory needs it on every project), and an existing installation must be theirs.
    pub async fn register_instance(
        &self,
        principal: &Principal,
        inventory: &InstanceInventory,
    ) -> Result<RegistrationResult, Error> {
        let policy = self.policy().await?;
        if !allows_all(&policy, principal.who(), PresenceOp::Publish, inventory)? {
            return Err(Error::denied());
        }
        let owner = InstanceOwner::new(principal.issuer(), principal.subject())?;
        replace(self.db(), &owner, inventory, self.deadline())
            .await
            .map_err(|e| e.context("registration_unavailable"))
    }

    /// The caller's own installation, when they may read every project in it.
    pub async fn instance_inventory(
        &self,
        principal: &Principal,
        instance_id: &str,
    ) -> Result<StoredInstanceInventory, Error> {
        if !canonical_instance_id(instance_id) {
            return Err(invalid_inventory());
        }
        let snapshot = self
            .read_instance(instance_id)
            .await
            .map_err(|e| e.context("inventory_unavailable"))?
            .ok_or_else(|| Error::not_found("not_found", "no such installation"))?;
        if !owns(principal, &snapshot.owner) {
            return Err(owner_conflict());
        }
        let policy = self.policy().await?;
        if !allows_all(
            &policy,
            principal.who(),
            PresenceOp::Read,
            &snapshot.inventory,
        )? {
            return Err(Error::denied());
        }
        Ok(snapshot)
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

    /// The installations the caller may see, each reduced to its readable projects.
    /// An empty inventory is visible only to its owner with Presence read on every project.
    pub async fn list_instances(
        &self,
        principal: &Principal,
        query: &InstanceListQuery,
    ) -> Result<InstanceList, Error> {
        let policy = self.policy().await?;
        let mut items = Vec::new();
        let mut more = false;
        if let Some(id) = query.instance_id.as_deref() {
            if !query.after.as_deref().is_some_and(|after| after >= id)
                && let Some(snapshot) = self
                    .read_instance(id)
                    .await
                    .map_err(|e| e.context("inventory_unavailable"))?
                && let Some(item) = project(&snapshot, principal, &policy, query)?
            {
                items.push(item);
            }
        } else {
            // One more than requested tells whether another item follows a full page.
            let page_size = query.limit.get() + 1;
            let mut cursor = query.after.clone().unwrap_or_default();
            'pages: loop {
                let rows = async {
                    let mut tx = self.db().read(self.deadline()).await?;
                    let rows = page(&mut tx, &cursor, page_size).await?;
                    tx.commit().await?;
                    Ok(rows)
                };
                let rows = rows
                    .await
                    .map_err(|e: Error| e.context("inventory_unavailable"))?;
                let Some(last) = rows.last() else {
                    break;
                };
                cursor = last.inventory.instance_id().to_owned();
                for snapshot in &rows {
                    if let Some(item) = project(snapshot, principal, &policy, query)? {
                        if items.len() == query.limit.get() {
                            more = true;
                            break 'pages;
                        }
                        items.push(item);
                    }
                }
                if rows.len() < page_size {
                    break;
                }
            }
        }
        let next_after = more
            .then(|| items.last().map(|i| i.inventory.instance_id().to_owned()))
            .flatten();
        Ok(InstanceList { items, next_after })
    }
}

fn project(
    snapshot: &StoredInstanceInventory,
    principal: &Principal,
    policy: &Policy,
    query: &InstanceListQuery,
) -> Result<Option<InstanceListItem>, Error> {
    let who = principal.who();
    let inventory = &snapshot.inventory;
    let mut projects = Vec::new();
    if inventory.projects().is_empty() {
        if query.project_id.is_some()
            || query.version.is_some()
            || !owns(principal, &snapshot.owner)
            || !presence_read(policy, who, None)?
        {
            return Ok(None);
        }
    } else {
        for stored in inventory.projects() {
            if query
                .project_id
                .as_deref()
                .is_some_and(|id| id != stored.project_id())
                || !presence_read(policy, who, Some(stored.project_id()))?
            {
                continue;
            }
            let versions: Vec<String> = stored
                .versions()
                .iter()
                .filter(|v| query.version.as_deref().is_none_or(|q| q == v.as_str()))
                .cloned()
                .collect();
            if !versions.is_empty() {
                projects.push(
                    InstanceProjectVersions::new(stored.project_id().to_owned(), versions)
                        .map_err(db::corrupt)?,
                );
            }
        }
        if projects.is_empty() {
            return Ok(None);
        }
    }
    Ok(Some(InstanceListItem {
        inventory: InstanceInventory::new(inventory.instance_id().to_owned(), projects)
            .map_err(db::corrupt)?,
        created_at: snapshot.created_at,
        updated_at: snapshot.updated_at,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: &str = "01D39ZY06FGSCTVN4T2V9PKHFZ";
    const B: &str = "01D39ZY06FGSCTVN4T2V9PKHG0";
    fn n(v: usize) -> NonZeroUsize {
        NonZeroUsize::new(v).unwrap()
    }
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
    #[test]
    fn list_query_rejects_invalid_filters_without_normalizing() {
        assert!(InstanceListQuery::new(n(1), None, None, None, None).is_ok());
        assert!(
            InstanceListQuery::new(
                n(100),
                Some("A-0".into()),
                Some("station".into()),
                Some(A.into()),
                Some("界😀".into())
            )
            .is_ok()
        );
        assert_eq!(
            InstanceListQuery::new(n(101), None, None, None, None)
                .unwrap_err()
                .code,
            "INVALID_QUERY"
        );
        for id in ["", " station", "station-", "é", "x/1", &"z".repeat(129)] {
            assert!(InstanceListQuery::new(n(1), Some(id.into()), None, None, None).is_err());
            assert!(InstanceListQuery::new(n(1), None, Some(id.into()), None, None).is_err());
        }
        for project in ["", "friendly", "00000000000000000000000000"] {
            assert!(InstanceListQuery::new(n(1), None, None, Some(project.into()), None).is_err());
        }
        for version in ["", " main", "main ", "main\nnext", "main\0"] {
            assert!(InstanceListQuery::new(n(1), None, None, None, Some(version.into())).is_err());
        }
    }
}
