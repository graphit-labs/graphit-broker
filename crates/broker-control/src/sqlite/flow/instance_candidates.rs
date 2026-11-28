use super::SqliteControlStore;
use crate::{
    ControlError, InstanceReadError as Error, StoredInstanceInventory,
    instance_read::decode_inventory, instance_registry::canonical_instance_id,
};
use rusqlite::params;
use std::{fmt, num::NonZeroUsize, time::Instant};
const SELECT_CANDIDATE: &str = r#"
WITH candidate AS MATERIALIZED (
 SELECT instance_id,owner_issuer,owner_subject,created_at,updated_at FROM broker_instances
 WHERE (?1 IS NULL OR instance_id COLLATE BINARY > ?1 COLLATE BINARY)
 ORDER BY instance_id COLLATE BINARY LIMIT ?3
), inventory AS MATERIALIZED (
 SELECT i.instance_id,json_object(
  'instance_id',CASE WHEN typeof(i.instance_id)='text' THEN i.instance_id END,
  'owner_issuer',CASE WHEN typeof(i.owner_issuer)='text' THEN i.owner_issuer END,
  'owner_subject',CASE WHEN typeof(i.owner_subject)='text' THEN i.owner_subject END,
  'created_at',CASE WHEN typeof(i.created_at)='integer' THEN i.created_at END,
  'updated_at',CASE WHEN typeof(i.updated_at)='integer' THEN i.updated_at END,
  'versions',json(COALESCE((
    SELECT json_group_array(json_object(
      'project_id',CASE WHEN typeof(v.project_id)='text' THEN v.project_id END,
      'position',CASE WHEN typeof(v.position)='integer' THEN v.position END,
      'version',CASE WHEN typeof(v.version)='text' THEN v.version END
    ) ORDER BY v.project_id COLLATE BINARY,v.position)
    FROM broker_instance_project_versions v WHERE v.instance_id=i.instance_id
  ),'[]'))
 ) AS payload FROM candidate i
)
SELECT length(CAST(payload AS BLOB)),
 CASE WHEN length(CAST(payload AS BLOB))<=?2 THEN payload END,
 CASE WHEN length(CAST(payload AS BLOB))<=?2 THEN instance_id END
FROM inventory ORDER BY instance_id COLLATE BINARY
"#;
/// One bounded durable candidate; no identity, authorization or HTTP cursor.
pub struct SqliteInstanceInventoryCandidates<'a> {
    owner: &'a SqliteControlStore,
    json_bytes: i64,
}
impl fmt::Debug for SqliteInstanceInventoryCandidates<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SqliteInstanceInventoryCandidates([REDACTED])")
    }
}
impl SqliteControlStore {
    pub fn instance_inventory_candidates(
        &self,
        json_bytes: NonZeroUsize,
    ) -> Result<SqliteInstanceInventoryCandidates<'_>, Error> {
        isize::try_from(json_bytes.get()).map_err(|_| Error::InvalidLimits)?;
        let json_bytes = i64::try_from(json_bytes.get()).map_err(|_| Error::InvalidLimits)?;
        Ok(SqliteInstanceInventoryCandidates {
            owner: self,
            json_bytes,
        })
    }
}
impl SqliteInstanceInventoryCandidates<'_> {
    /// Up to `limit` binary IDs strictly after the optional canonical key, whether
    /// present or not. An empty page is the end of the listing.
    pub async fn read_page(
        &self,
        after: Option<&str>,
        limit: NonZeroUsize,
        original: Instant,
    ) -> Result<Vec<StoredInstanceInventory>, Error> {
        if after.is_some_and(|id| !canonical_instance_id(id)) {
            return Err(Error::InvalidInstanceId);
        }
        let end = self
            .owner
            .executor
            .deadline(original)
            .map_err(ControlError::from)?;
        let after = after.map(str::to_owned);
        let cap = self.json_bytes;
        let limit = i64::try_from(limit.get()).unwrap_or(i64::MAX);
        self.owner
            .executor
            .execute(end, move |owner, work| {
                Ok((|| -> Result<_, Error> {
                    let tx = owner.begin_read(work).map_err(ControlError::from)?;
                    let mut page = Vec::new();
                    {
                        let mut statement = tx
                            .prepare(SELECT_CANDIDATE)
                            .map_err(|e| ControlError::from(work.sql(e)))?;
                        let mut rows = statement
                            .query(params![after, cap, limit])
                            .map_err(|e| ControlError::from(work.sql(e)))?;
                        let mut previous = after.clone();
                        while let Some(row) =
                            rows.next().map_err(|e| ControlError::from(work.sql(e)))?
                        {
                            let bytes: i64 = row.get(0).map_err(|_| Error::MalformedStored)?;
                            if bytes < 0 {
                                return Err(Error::MalformedStored);
                            }
                            if bytes > cap {
                                return Err(Error::ReadLimitExceeded);
                            }
                            let payload: Option<String> =
                                row.get(1).map_err(|_| Error::MalformedStored)?;
                            let id: Option<String> =
                                row.get(2).map_err(|_| Error::MalformedStored)?;
                            let id = id.ok_or(Error::MalformedStored)?;
                            if !canonical_instance_id(&id)
                                || previous
                                    .as_deref()
                                    .is_some_and(|before| id.as_str() <= before)
                            {
                                return Err(Error::MalformedStored);
                            }
                            let payload = payload.ok_or(Error::MalformedStored)?;
                            page.push(decode_inventory(&id, &payload)?);
                            previous = Some(id);
                        }
                    }
                    work.finish_read(tx).map_err(ControlError::from)?;
                    Ok(page)
                })())
            })
            .await
            .map_err(ControlError::from)?
    }
}
