//! The job queue: enqueue with coalescing, compare-and-set leasing, heartbeats, completion
//! with the scan diff, retries with backoff and the reaper.
use super::{
    Indexing, branch_artifact_id, new_id, sha12, sha256_hex, tokens,
    wire::{
        BranchFilters, CompleteRequest, GcResult, HeartbeatRequest, HeartbeatResponse, IndexResult,
        JobLease, LeaseRequest, LeasedJob, LeasedProject, LeasedRepository, PERMANENT_ERRORS,
        ProbeResult, Publication, RetireResult, ScanResult, ScannedBranch, Snapshot, Unpublished,
        WorkerRegistration,
    },
};
use crate::{
    Capability, Principal,
    admin_read::rfc3339,
    db::{Row, Sql, Tx, Value},
    error::Error,
    flow::now,
};
use backon::{BackoffBuilder, ExponentialBuilder};
use std::time::{Duration, Instant};

/// Every job kind; workers run them all.
pub(crate) const KINDS: &[&str] = &["probe", "scan", "index", "retire", "prune", "gc"];
/// Kinds that change one branch's Hub artifacts and carry a job token.
const BRANCH_KINDS: &[&str] = &["index", "retire", "prune", "gc"];
/// The Hub artifact that follows the repository's default branch.
pub(crate) const DEFAULT_ALIAS: &str = "branch/default";
/// Snapshots one `gc` job purges at most.
const PURGE_BATCH: i64 = 200;
pub(crate) const MAX_WAIT: Duration = Duration::from_millis(25_000);
/// Other replicas enqueue without waking this one; re-check this often.
const RECHECK: Duration = Duration::from_secs(5);
const LOG_TAIL_BYTES: usize = 64 * 1024;

/// One job to queue.
pub(crate) struct Enqueue<'a> {
    pub(crate) repository: &'a str,
    pub(crate) kind: &'static str,
    pub(crate) branch: Option<&'a str>,
    pub(crate) commit: Option<&'a str>,
    pub(crate) force: bool,
    pub(crate) trigger: &'static str,
    pub(crate) requested_by: &'a str,
    pub(crate) run_after: i64,
    pub(crate) priority: i64,
}
fn pending_key(repository: &str, kind: &str, branch_hash: Option<&str>) -> String {
    match branch_hash {
        Some(hash) => format!("{kind}:{repository}:{hash}"),
        None => format!("{kind}:{repository}"),
    }
}
/// One leased writer per repository scan or probe, and per branch for branch jobs.
fn running_key(repository: &str, kind: &str, branch_hash: Option<&str>) -> String {
    match branch_hash {
        Some(hash) => format!("branch:{repository}:{hash}"),
        None => format!("{kind}:{repository}"),
    }
}

static INSERT_JOB: Sql = Sql::with_mysql(
    "INSERT INTO indexing_jobs(id,repository_id,kind,branch,branch_hash,commit_sha,force_rebuild,\
     state,priority,run_after,attempts,max_attempts,pending_key,trigger_source,requested_by,\
     created_at,lock_key,min_indexer_key) \
     VALUES($1,$2,$3,$4,$5,$6,$7,'queued',$8,$9,0,$10,$11,$12,$13,$14,$15,$16) \
     ON CONFLICT DO NOTHING",
    "INSERT INTO indexing_jobs(id,repository_id,kind,branch,branch_hash,commit_sha,force_rebuild,\
     state,priority,run_after,attempts,max_attempts,pending_key,trigger_source,requested_by,\
     created_at,lock_key,min_indexer_key) \
     VALUES($1,$2,$3,$4,$5,$6,$7,'queued',$8,$9,0,$10,$11,$12,$13,$14,$15,$16) \
     ON DUPLICATE KEY UPDATE id=id",
);
static PENDING: Sql = Sql::new("SELECT id FROM indexing_jobs WHERE pending_key=$1");
static QUEUED: Sql = Sql::new("SELECT COUNT(*) FROM indexing_jobs WHERE state='queued'");
/// Takes a queued job out of the queue, as when a branch's retirement replaces its indexing.
static DROP_PENDING: Sql = Sql::new(
    "UPDATE indexing_jobs SET state='cancelled',pending_key=NULL,finished_at=$2 \
     WHERE pending_key=$1 AND state='queued'",
);
/// A newer commit or a forced rebuild replaces what a queued index job will build, and the
/// newest indexer online fences it again.
static REFRESH_PENDING: Sql = Sql::new(
    "UPDATE indexing_jobs SET commit_sha=$2,force_rebuild=$3,min_indexer_key=$4 \
     WHERE id=$1 AND state='queued'",
);
/// The newest indexer among workers seen since `$1`.
static NEWEST_INDEXER: Sql =
    Sql::new("SELECT MAX(version_key) FROM indexing_workers WHERE heartbeat_at>=$1");

impl Indexing {
    /// Queues `job` unless an equivalent job is already queued; returns the queued job.
    /// A new job beyond `max_queued_jobs` is refused with `queue_full`.
    pub(crate) async fn enqueue(&self, tx: &mut Tx, job: Enqueue<'_>) -> Result<String, Error> {
        let hash = job.branch.map(sha256_hex);
        let key = pending_key(job.repository, job.kind, hash.as_deref());
        if tx.one(&PENDING, &[key.as_str().into()]).await?.is_none() {
            let queued = tx
                .one(&QUEUED, &[])
                .await?
                .map(|row| row.int(0))
                .transpose()?
                .unwrap_or(0);
            if u64::try_from(queued).unwrap_or(u64::MAX) >= self.config.max_queued_jobs {
                return Err(Error::unavailable(
                    "queue_full",
                    "the indexing queue is full; try again later",
                ));
            }
        }
        let id = new_id()?;
        // Index jobs are fenced to the newest indexer online, so an older worker does not
        // build a snapshot a newer one would rebuild (rolling upgrades).
        let min_indexer = if job.kind == "index" {
            let since = now()?.saturating_sub(micros(self.online_window()));
            tx.one(&NEWEST_INDEXER, &[since.into()])
                .await?
                .and_then(|row| row.opt_int(0).ok().flatten())
                .filter(|key| *key > 0)
        } else {
            None
        };
        let lock = running_key(job.repository, job.kind, hash.as_deref());
        tx.exec(
            &INSERT_JOB,
            &[
                id.as_str().into(),
                job.repository.into(),
                job.kind.into(),
                job.branch.into(),
                hash.as_deref().into(),
                job.commit.into(),
                job.force.into(),
                job.priority.into(),
                job.run_after.into(),
                i64::from(self.config.max_attempts).into(),
                key.as_str().into(),
                job.trigger.into(),
                job.requested_by.into(),
                now()?.into(),
                lock.into(),
                min_indexer.into(),
            ],
        )
        .await?;
        let queued = tx
            .one(&PENDING, &[key.into()])
            .await?
            .ok_or_else(|| Error::conflict("busy", "the job could not be queued"))?
            .take_text(0)?;
        if queued != id && job.kind == "index" {
            tx.exec(
                &REFRESH_PENDING,
                &[
                    queued.as_str().into(),
                    job.commit.into(),
                    job.force.into(),
                    min_indexer.into(),
                ],
            )
            .await?;
        }
        Ok(queued)
    }
    /// Cancels the queued job of `kind` for `branch`, if any.
    pub(crate) async fn drop_pending(
        &self,
        tx: &mut Tx,
        repository: &str,
        kind: &str,
        branch: &str,
        now: i64,
    ) -> Result<(), Error> {
        let key = pending_key(repository, kind, Some(&sha256_hex(branch)));
        tx.exec(&DROP_PENDING, &[key.into(), now.into()]).await?;
        Ok(())
    }
    /// Wakes long polls in this process once a queued job is committed.
    pub(crate) fn queued(&self) {
        self.wake.notify_waiters();
    }

    /// The delay before retry `attempt` (1-based): exponential from `base_delay` to
    /// `max_delay`, with jitter.
    pub(crate) fn backoff(&self, attempt: i64) -> Duration {
        let mut delays = ExponentialBuilder::default()
            .with_min_delay(self.config.base_delay)
            .with_max_delay(self.config.max_delay)
            .with_jitter()
            .with_max_times(usize::try_from(self.config.max_attempts).unwrap_or(5))
            .build();
        let steps = usize::try_from(attempt.max(1) - 1).unwrap_or(0);
        delays
            .nth(steps)
            .unwrap_or(self.config.max_delay)
            .min(self.config.max_delay * 2)
    }
}

fn micros(duration: Duration) -> i64 {
    i64::try_from(duration.as_micros()).unwrap_or(i64::MAX)
}
fn time(value: i64) -> Result<String, Error> {
    rfc3339(value).ok_or_else(Error::clock)
}
pub(crate) fn lease_lost() -> Error {
    Error::conflict("lease_lost", "the job lease is no longer held")
}
fn cancelled() -> Error {
    Error::conflict("cancelled", "the job was cancelled")
}
fn invalid_request() -> Error {
    Error::invalid("invalid_request", "invalid indexing request")
}

// ---- workers ----

static WORKER_OWNER: Sql =
    Sql::new("SELECT owner_subject FROM indexing_workers WHERE worker_id=$1");
static INSERT_WORKER: Sql = Sql::new(
    "INSERT INTO indexing_workers(worker_id,owner_subject,hostname,code_version,capacity,\
     active_jobs,ssh_public_keys_json,last_error_code,scip_sandbox,version_key,started_at,\
     heartbeat_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11)",
);
static UPDATE_WORKER: Sql = Sql::new(
    "UPDATE indexing_workers SET hostname=$2,code_version=$3,capacity=$4,active_jobs=$5,\
     ssh_public_keys_json=$6,last_error_code=$7,scip_sandbox=$8,version_key=$9,heartbeat_at=$10 \
     WHERE worker_id=$1",
);
static CLEAR_HOSTS: Sql = Sql::new("DELETE FROM indexing_worker_hosts WHERE worker_id=$1");
static ADD_HOST: Sql = Sql::new("INSERT INTO indexing_worker_hosts(worker_id,host) VALUES($1,$2)");
static TOUCH_WORKER: Sql =
    Sql::new("UPDATE indexing_workers SET last_lease_at=$2,heartbeat_at=$2 WHERE worker_id=$1");
static WORKER_LEASE: Sql =
    Sql::new("SELECT scip_sandbox,version_key FROM indexing_workers WHERE worker_id=$1");
static WORKER_VERSION: Sql =
    Sql::new("SELECT code_version FROM indexing_workers WHERE worker_id=$1");
static RECENT_VERSIONS: Sql =
    Sql::new("SELECT code_version FROM indexing_workers WHERE heartbeat_at>=$1");
static PINNED: Sql =
    Sql::new("SELECT id FROM indexing_repositories WHERE enabled=1 AND project_id IS NOT NULL");

/// The newest of `versions` that parses as semver.
pub(crate) fn newest_version<'a>(versions: impl IntoIterator<Item = &'a str>) -> Option<String> {
    versions
        .into_iter()
        .filter_map(|v| semver::Version::parse(v).ok())
        .max()
        .map(|v| v.to_string())
}
/// A version as one ordered integer for SQL comparisons: `major.minor.patch`, with a
/// pre-release just below its release. Versions that do not parse as semver are 0, the
/// oldest.
pub(crate) fn version_key(version: &str) -> i64 {
    let Ok(version) = semver::Version::parse(version) else {
        return 0;
    };
    let part = |n: u64| i64::try_from(n.min(99_999)).unwrap_or(99_999);
    let release =
        (part(version.major) * 100_000 + part(version.minor)) * 100_000 + part(version.patch);
    release * 2 + i64::from(version.pre.is_empty())
}
/// SCIP sandboxes a worker may declare.
pub(crate) const SANDBOXES: &[&str] = &["gvisor", "rootless"];
/// Whether `indexed` was built by an indexer older than `newest`. Unknown or unparsable
/// versions never ask for a rebuild.
pub(crate) fn outdated(indexed: Option<&str>, newest: Option<&str>) -> bool {
    match (
        indexed.and_then(|v| semver::Version::parse(v).ok()),
        newest.and_then(|v| semver::Version::parse(v).ok()),
    ) {
        (Some(indexed), Some(newest)) => indexed < newest,
        _ => false,
    }
}

fn valid_worker_id(id: &str) -> bool {
    crate::identity::safe_identity_segment(id, 128)
}
/// The worker exists and belongs to the caller.
async fn owned_worker(tx: &mut Tx, worker: &str, principal: &Principal) -> Result<(), Error> {
    let owner = tx
        .one(&WORKER_OWNER, &[worker.into()])
        .await?
        .ok_or_else(|| Error::not_found("worker_not_registered", "register the worker first"))?;
    if owner.text(0)? != principal.canonical_subject() {
        return Err(Error::denied());
    }
    Ok(())
}

impl Indexing {
    /// The caller may run indexing jobs.
    pub async fn authorize_worker(&self, principal: &Principal) -> Result<(), Error> {
        self.control
            .authorize(principal, None, Capability::IndexingWork)
            .await
            .map(|_| ())
    }

    /// Registers the worker or refreshes it. A worker ID belongs to the credential that
    /// registered it first.
    pub async fn register_worker(
        &self,
        principal: &Principal,
        worker: &str,
        input: &WorkerRegistration,
    ) -> Result<(), Error> {
        self.authorize_worker(principal).await?;
        let text_ok = |s: &str, cap: usize| s.len() <= cap && !s.chars().any(char::is_control);
        if !valid_worker_id(worker)
            || !text_ok(&input.hostname, 255)
            || !text_ok(&input.code_version, 64)
            || input.ssh_public_keys.len() > 16
            || input.ssh_public_keys.iter().any(|key| {
                !text_ok(&key.key_type, 64)
                    || !text_ok(&key.fingerprint, 128)
                    || !text_ok(&key.comment, 256)
            })
            || input
                .last_error_code
                .as_deref()
                .is_some_and(|code| !text_ok(code, 64))
            || input
                .scip_sandbox
                .as_deref()
                .is_some_and(|sandbox| !SANDBOXES.contains(&sandbox))
            || input.hosts.len() > 64
            || input.hosts.iter().any(|host| {
                host.is_empty()
                    || host.len() > 255
                    || !host
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
            })
        {
            return Err(invalid_request());
        }
        let keys = serde_json::to_string(&input.ssh_public_keys).map_err(crate::db::corrupt)?;
        let hosts: std::collections::BTreeSet<String> = input
            .hosts
            .iter()
            .map(|host| host.to_ascii_lowercase())
            .collect();
        let now = now()?;
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        // A worker newer than every recent one asks for a reconcile of every repository, so
        // branches built by an older indexer are rebuilt.
        let recent = now.saturating_sub(micros(self.online_window()));
        let newest = newest_version(
            tx.all(&RECENT_VERSIONS, &[recent.into()])
                .await?
                .iter()
                .filter_map(|row| row.text(0).ok()),
        );
        let upgrade = newest.is_some() && outdated(newest.as_deref(), Some(&input.code_version));
        let params = [
            worker.into(),
            input.hostname.as_str().into(),
            input.code_version.as_str().into(),
            i64::from(input.capacity).into(),
            i64::from(input.active_jobs).into(),
            keys.into(),
            input.last_error_code.as_deref().into(),
            input.scip_sandbox.as_deref().into(),
            version_key(&input.code_version).into(),
            now.into(),
        ];
        match tx.one(&WORKER_OWNER, &[worker.into()]).await? {
            Some(row) if row.text(0)? != principal.canonical_subject() => {
                return Err(Error::denied());
            }
            Some(_) => {
                tx.exec(&UPDATE_WORKER, &params).await?;
            }
            None => {
                let [id, rest @ ..] = params;
                let mut values = vec![id, principal.canonical_subject().into()];
                values.extend(rest);
                tx.exec(&INSERT_WORKER, &values).await?;
            }
        }
        tx.exec(&CLEAR_HOSTS, &[worker.into()]).await?;
        for host in &hosts {
            tx.exec(&ADD_HOST, &[worker.into(), host.as_str().into()])
                .await?;
        }
        let mut queued = false;
        if upgrade {
            for row in tx.all(&PINNED, &[]).await? {
                match self.queue_reconcile(&mut tx, row.text(0)?, now).await {
                    Ok(_) => queued = true,
                    Err(error) if error.code == "queue_full" => break,
                    Err(error) => return Err(error),
                }
            }
        }
        tx.commit().await?;
        if queued {
            self.queued();
        }
        Ok(())
    }

    /// Workers seen within this window count as online.
    pub(crate) fn online_window(&self) -> Duration {
        (self.config.lease_ttl * 2).max(Duration::from_secs(300))
    }

    /// Queues a reconcile scan of `repository`.
    pub(crate) async fn queue_reconcile(
        &self,
        tx: &mut Tx,
        repository: &str,
        now: i64,
    ) -> Result<String, Error> {
        self.enqueue(
            tx,
            Enqueue {
                repository,
                kind: "scan",
                branch: None,
                commit: None,
                force: false,
                trigger: "reconcile",
                requested_by: "",
                run_after: now,
                priority: 50,
            },
        )
        .await
    }
}

// ---- leasing ----

/// The runnable jobs this worker can take, in queue order. Every filter is SQL, so a long
/// queue of jobs for other hosts, busy branches, SCIP repositories or newer indexers never
/// hides the jobs behind them:
///
/// - `$2..$7`: the worker's kinds (the list repeats its first kind to fill six places);
/// - `$8`: the worker; with declared hosts it takes only repositories on them;
/// - `$9`: 1 when the worker has a SCIP sandbox; `index` jobs of SCIP repositories need one;
/// - the job's branch or repository has no leased job (its lock key is free);
/// - `$10`, `$11`: the worker's indexer key and the online window. A job fenced to a newer
///   indexer waits for one, unless no worker that new is online.
static CANDIDATES: Sql = Sql::new(
    "SELECT j.id FROM indexing_jobs j JOIN indexing_repositories r ON r.id=j.repository_id \
     WHERE j.state='queued' AND j.run_after<=$1 AND j.kind IN ($2,$3,$4,$5,$6,$7) \
     AND (NOT EXISTS (SELECT 1 FROM indexing_worker_hosts h WHERE h.worker_id=$8) \
       OR EXISTS (SELECT 1 FROM indexing_worker_hosts h WHERE h.worker_id=$8 AND h.host=r.host)) \
     AND (j.kind<>'index' OR r.scip_enabled=0 OR $9=1) \
     AND NOT EXISTS (SELECT 1 FROM indexing_jobs b WHERE b.running_key=j.lock_key) \
     AND (j.min_indexer_key IS NULL OR j.min_indexer_key<=$10 \
       OR NOT EXISTS (SELECT 1 FROM indexing_workers w WHERE w.heartbeat_at>=$11 \
         AND w.version_key>=j.min_indexer_key)) \
     ORDER BY j.priority,j.run_after,j.id LIMIT 8",
);
/// Locks one queued job for its claim. A job another worker is claiming right now is
/// skipped instead of waited for (PostgreSQL, MySQL 8 and MariaDB 10.6+); SQLite has one
/// writer and drops the clause.
static CLAIMABLE: Sql =
    Sql::new("SELECT id FROM indexing_jobs WHERE id=$1 AND state='queued' FOR UPDATE SKIP LOCKED");
static CLAIM: Sql = Sql::new(
    "UPDATE indexing_jobs SET state='leased',lease_owner=$2,lease_expires_at=$3,heartbeat_at=$4,\
     attempts=attempts+1,pending_key=NULL,running_key=$5,started_at=$4,deadline_at=$6,\
     progress=NULL WHERE id=$1 AND state='queued'",
);
macro_rules! job_select {
    ($where:literal) => {
        concat!(
            "SELECT j.id,j.repository_id,j.kind,j.branch,j.branch_hash,j.commit_sha,",
            "j.force_rebuild,j.attempts,j.max_attempts,j.lease_expires_at,j.deadline_at,",
            "j.state,j.lease_owner,j.trigger_source FROM indexing_jobs j ",
            $where
        )
    };
}
static JOB: Sql = Sql::new(job_select!("WHERE j.id=$1"));
static JOB_LOCKED: Sql = Sql::new(job_select!("WHERE j.id=$1 FOR UPDATE"));
static EXPIRED: Sql = Sql::new(job_select!(
    "WHERE j.state='leased' AND j.lease_expires_at<$1 LIMIT 64"
));
static REPOSITORY: Sql = Sql::new(
    "SELECT url,provider,default_branch,branch_include_json,branch_exclude_json,max_branches,\
     project_id,project_name,scip_enabled,submodules,partial_clone FROM indexing_repositories \
     WHERE id=$1",
);
static PURGE: Sql = Sql::new(
    "SELECT artifact_type,artifact_id,version FROM indexing_unpublished \
     WHERE repository_id=$1 AND branch_hash=$2 AND unpublished_at<=$3 \
     ORDER BY unpublished_at,artifact_id,artifact_type,version LIMIT $4",
);
static BRANCH_VERSION: Sql =
    Sql::new("SELECT ast_version FROM indexing_branches WHERE repository_id=$1 AND branch_hash=$2");
static SCAN_STARTED: Sql = Sql::new("UPDATE indexing_repositories SET last_scan_at=$2 WHERE id=$1");

/// What a lease needs to know about the polling worker.
struct WorkerProfile<'a> {
    id: &'a str,
    kinds: &'a [&'a str],
    sandbox: bool,
    indexer: i64,
}

/// One `indexing_jobs` row.
pub(crate) struct JobRow {
    pub(crate) id: String,
    pub(crate) repository: String,
    pub(crate) kind: String,
    pub(crate) branch: Option<String>,
    pub(crate) branch_hash: Option<String>,
    pub(crate) commit: Option<String>,
    pub(crate) force: bool,
    pub(crate) attempts: i64,
    pub(crate) max_attempts: i64,
    pub(crate) lease_expires_at: Option<i64>,
    pub(crate) deadline_at: Option<i64>,
    pub(crate) state: String,
    pub(crate) lease_owner: Option<String>,
    pub(crate) trigger: String,
}
impl JobRow {
    fn decode(mut row: Row) -> Result<Self, Error> {
        Ok(Self {
            id: row.take_text(0)?,
            repository: row.take_text(1)?,
            kind: row.take_text(2)?,
            branch: row.opt_text(3)?.map(str::to_owned),
            branch_hash: row.opt_text(4)?.map(str::to_owned),
            commit: row.opt_text(5)?.map(str::to_owned),
            force: row.bool(6)?,
            attempts: row.int(7)?,
            max_attempts: row.int(8)?,
            lease_expires_at: row.opt_int(9)?,
            deadline_at: row.opt_int(10)?,
            state: row.take_text(11)?,
            lease_owner: row.opt_text(12)?.map(str::to_owned),
            trigger: row.take_text(13)?,
        })
    }
    pub(crate) fn pending_key(&self) -> String {
        pending_key(&self.repository, &self.kind, self.branch_hash.as_deref())
    }
}
pub(crate) async fn job(tx: &mut Tx, id: &str, lock: bool) -> Result<Option<JobRow>, Error> {
    let sql = if lock { &JOB_LOCKED } else { &JOB };
    tx.one(sql, &[id.into()])
        .await?
        .map(JobRow::decode)
        .transpose()
}

/// A lease poll's result.
pub enum LeaseOutcome {
    Job(Box<LeasedJob>),
    Empty,
}

impl Indexing {
    /// Leases the next runnable job of `kinds`, waiting up to `wait_ms` for one.
    pub async fn lease(
        &self,
        principal: &Principal,
        request: &LeaseRequest,
    ) -> Result<LeaseOutcome, Error> {
        self.authorize_worker(principal).await?;
        let kinds: Vec<&str> = request
            .kinds
            .iter()
            .map(String::as_str)
            .filter(|kind| KINDS.contains(kind))
            .collect();
        if !valid_worker_id(&request.worker_id) || kinds.is_empty() {
            return Err(invalid_request());
        }
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        owned_worker(&mut tx, &request.worker_id, principal).await?;
        tx.exec(
            &TOUCH_WORKER,
            &[request.worker_id.as_str().into(), now()?.into()],
        )
        .await?;
        let worker = tx
            .one(&WORKER_LEASE, &[request.worker_id.as_str().into()])
            .await?
            .ok_or_else(|| crate::db::corrupt(()))?;
        let profile = WorkerProfile {
            id: &request.worker_id,
            kinds: &kinds,
            sandbox: worker.opt_text(0)?.is_some(),
            indexer: worker.int(1)?,
        };
        tx.commit().await?;
        let end = Instant::now() + Duration::from_millis(request.wait_ms).min(MAX_WAIT);
        loop {
            let notified = self.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(job) = self.try_lease(&profile).await? {
                return Ok(LeaseOutcome::Job(Box::new(job)));
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(LeaseOutcome::Empty);
            }
            let _ = tokio::time::timeout(left.min(RECHECK), notified).await;
        }
    }

    /// Leases the first runnable job this worker can take.
    async fn try_lease(&self, worker: &WorkerProfile<'_>) -> Result<Option<LeasedJob>, Error> {
        let now = now()?;
        let mut params: Vec<Value> = vec![now.into()];
        params.extend((0..6).map(|i| (*worker.kinds.get(i).unwrap_or(&worker.kinds[0])).into()));
        params.extend([
            worker.id.into(),
            worker.sandbox.into(),
            worker.indexer.into(),
            now.saturating_sub(micros(self.online_window())).into(),
        ]);
        let mut tx = self.control.db().read(self.control.deadline()).await?;
        let candidates = tx.all(&CANDIDATES, &params).await?;
        tx.commit().await?;
        for row in candidates {
            match self.claim(worker.id, row.text(0)?).await {
                Ok(Some(job)) => return Ok(Some(job)),
                Ok(None) => {}
                // The branch or repository is busy: its running key is taken.
                Err(error) if error.code == "duplicate" => {}
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    /// Claims one queued job; `None` when another worker won it first.
    async fn claim(&self, worker: &str, id: &str) -> Result<Option<LeasedJob>, Error> {
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        if tx.one(&CLAIMABLE, &[id.into()]).await?.is_none() {
            return Ok(None);
        }
        let Some(job) = job(&mut tx, id, false).await? else {
            return Ok(None);
        };
        if job.state != "queued" {
            return Ok(None);
        }
        let now = now()?;
        let lease_ttl = micros(self.config.lease_ttl);
        let deadline = now.saturating_add(micros(self.config.job_timeout));
        let expires = now.saturating_add(lease_ttl).min(deadline);
        let running = running_key(&job.repository, &job.kind, job.branch_hash.as_deref());
        let claimed = tx
            .exec(
                &CLAIM,
                &[
                    id.into(),
                    worker.into(),
                    expires.into(),
                    now.into(),
                    running.into(),
                    deadline.into(),
                ],
            )
            .await?;
        if claimed != 1 {
            return Ok(None);
        }
        let attempt = job.attempts + 1;
        let repository = tx
            .one(&REPOSITORY, &[job.repository.as_str().into()])
            .await?
            .ok_or_else(|| crate::db::corrupt(()))?;
        let url = repository.text(0)?.to_owned();
        let provider = repository.text(1)?.to_owned();
        let default_branch = repository.opt_text(2)?.map(str::to_owned);
        let branches = BranchFilters {
            include: serde_json::from_str(repository.text(3)?).map_err(crate::db::corrupt)?,
            exclude: serde_json::from_str(repository.text(4)?).map_err(crate::db::corrupt)?,
            max: u32::try_from(repository.int(5)?).map_err(crate::db::corrupt)?,
        };
        let project_id = repository.opt_text(6)?.map(str::to_owned);
        let project_name = repository.opt_text(7)?.map(str::to_owned);
        let scip = repository.bool(8)?;
        let submodules = repository.bool(9)?;
        let partial_clone = repository.bool(10)?;
        if job.kind == "scan" {
            tx.exec(&SCAN_STARTED, &[job.repository.as_str().into(), now.into()])
                .await?;
        }
        let mut leased = LeasedJob {
            job: JobLease {
                id: job.id.clone(),
                kind: job.kind.clone(),
                attempt,
                lease_expires_at: time(expires)?,
                deadline: time(deadline)?,
                lease_ttl_ms: u64::try_from(self.config.lease_ttl.as_millis()).unwrap_or(0),
            },
            repository: LeasedRepository {
                id: job.repository.clone(),
                url,
                provider,
                default_branch: default_branch.clone(),
                branches,
                submodules,
                partial_clone,
            },
            branch: job.branch.clone(),
            commit: job.commit.clone(),
            project: None,
            publication: None,
            token: None,
            purge: Vec::new(),
        };
        if BRANCH_KINDS.contains(&job.kind.as_str()) {
            let (Some(project_id), Some(project_name), Some(branch)) =
                (project_id, project_name, job.branch.as_deref())
            else {
                return Err(crate::db::corrupt(()));
            };
            let (version, description, tags) = match (job.kind.as_str(), job.commit.as_deref()) {
                ("index", Some(commit)) => {
                    let previous = tx
                        .one(
                            &BRANCH_VERSION,
                            &[
                                job.repository.as_str().into(),
                                job.branch_hash.as_deref().into(),
                            ],
                        )
                        .await?
                        .and_then(|row| row.opt_text(0).ok().flatten().map(str::to_owned));
                    (
                        snapshot_version(commit, job.force, previous.as_deref()),
                        format!("Branch `{branch}` at `{}`", sha12(commit)),
                        vec![
                            "auto-indexed".into(),
                            format!("branch:{branch}"),
                            format!("commit:{commit}"),
                        ],
                    )
                }
                ("index", None) => return Err(crate::db::corrupt(())),
                _ => (String::new(), String::new(), Vec::new()),
            };
            if job.kind == "gc" {
                let due = now.saturating_sub(micros(self.config.payload_grace));
                for row in tx
                    .all(
                        &PURGE,
                        &[
                            job.repository.as_str().into(),
                            job.branch_hash.as_deref().into(),
                            due.into(),
                            PURGE_BATCH.into(),
                        ],
                    )
                    .await?
                {
                    leased.purge.push(Snapshot {
                        artifact_type: row.text(0)?.to_owned(),
                        id: row.text(1)?.to_owned(),
                        version: row.text(2)?.to_owned(),
                    });
                }
            }
            let is_default = default_branch.as_deref() == Some(branch);
            let token = tokens::issue(self, &mut tx, &job.id, attempt, now, deadline).await?;
            leased.publication = Some(Publication {
                provider_endpoint: self.config.public_url.trim_end_matches('/').to_owned(),
                artifact_id: branch_artifact_id(branch),
                description,
                tags,
                name: project_name.clone(),
                version,
                author: self.config.bot_username.clone(),
                retain: self.config.retain_snapshots,
                publish: true,
                scip,
                alias: is_default.then(|| DEFAULT_ALIAS.to_owned()),
            });
            leased.project = Some(LeasedProject {
                is_default_branch: is_default,
                id: project_id,
                name: project_name,
            });
            leased.token = Some(token.to_string());
        }
        tx.commit().await?;
        Ok(Some(leased))
    }
}

/// `<sha12>`; a forced rebuild of the published commit adds `-2`, `-3`, …
pub(crate) fn snapshot_version(commit: &str, force: bool, previous: Option<&str>) -> String {
    let base = sha12(commit);
    match previous.and_then(|v| v.strip_prefix(base)) {
        Some(suffix) if force => {
            let n = suffix
                .strip_prefix('-')
                .and_then(|n| n.parse::<u32>().ok())
                .unwrap_or(1);
            format!("{base}-{}", n + 1)
        }
        _ => base.to_owned(),
    }
}

// ---- heartbeat, completion, reaper ----

static EXTEND: Sql = Sql::new(
    "UPDATE indexing_jobs SET lease_expires_at=$4,heartbeat_at=$5,progress=$6 \
     WHERE id=$1 AND state='leased' AND lease_owner=$2 AND attempts=$3",
);
static FINISH: Sql = Sql::new(
    "UPDATE indexing_jobs SET state=$4,running_key=NULL,pending_key=NULL,lease_expires_at=NULL,\
     finished_at=$5,error_code=$6,error_message=$7,log_tail=$8,result_json=$9 \
     WHERE id=$1 AND state='leased' AND lease_owner=$2 AND attempts=$3",
);
static REQUEUE: Sql = Sql::new(
    "UPDATE indexing_jobs SET state='queued',running_key=NULL,pending_key=$4,lease_owner=NULL,\
     lease_expires_at=NULL,run_after=$5,error_code=$6,error_message=$7,log_tail=$8 \
     WHERE id=$1 AND state='leased' AND lease_owner=$2 AND attempts=$3",
);

/// The fenced job, or why the caller no longer holds it.
async fn held(tx: &mut Tx, id: &str, worker: &str, attempt: i64) -> Result<JobRow, Error> {
    let job = job(tx, id, true)
        .await?
        .ok_or_else(|| Error::not_found("job_not_found", "no such job"))?;
    if job.state == "cancelled" {
        return Err(cancelled());
    }
    if job.state != "leased"
        || job.lease_owner.as_deref() != Some(worker)
        || job.attempts != attempt
    {
        return Err(lease_lost());
    }
    Ok(job)
}

/// How a completion ended the job.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CompleteOutcome {
    Succeeded,
    Superseded,
    Failed,
    Retrying,
}

impl Indexing {
    pub async fn heartbeat(
        &self,
        principal: &Principal,
        id: &str,
        request: &HeartbeatRequest,
    ) -> Result<HeartbeatResponse, Error> {
        self.authorize_worker(principal).await?;
        if request
            .progress
            .as_deref()
            .is_some_and(|p| p.len() > 256 || p.chars().any(char::is_control))
        {
            return Err(invalid_request());
        }
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        owned_worker(&mut tx, &request.worker_id, principal).await?;
        let job = held(&mut tx, id, &request.worker_id, request.attempt).await?;
        let now = now()?;
        let deadline = job.deadline_at.unwrap_or(now);
        if now >= deadline {
            return Err(lease_lost());
        }
        let expires = now
            .saturating_add(micros(self.config.lease_ttl))
            .min(deadline);
        let changed = tx
            .exec(
                &EXTEND,
                &[
                    id.into(),
                    request.worker_id.as_str().into(),
                    request.attempt.into(),
                    expires.into(),
                    now.into(),
                    request.progress.as_deref().into(),
                ],
            )
            .await?;
        if changed != 1 {
            return Err(lease_lost());
        }
        tx.commit().await?;
        Ok(HeartbeatResponse {
            lease_expires_at: time(expires)?,
        })
    }

    /// Ends the leased job, applies its result and revokes its token.
    pub async fn complete(
        &self,
        principal: &Principal,
        id: &str,
        request: &CompleteRequest,
    ) -> Result<CompleteOutcome, Error> {
        self.authorize_worker(principal).await?;
        let log_tail = request.log_tail.as_deref().map(tail);
        let message = request
            .error_message
            .as_deref()
            .map(|m| tail_chars(m, 2048));
        if request
            .error_code
            .as_deref()
            .is_some_and(|c| !crate::identity::safe_identity_segment(c, 64))
        {
            return Err(invalid_request());
        }
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        owned_worker(&mut tx, &request.worker_id, principal).await?;
        let job = held(&mut tx, id, &request.worker_id, request.attempt).await?;
        let now = now()?;
        let result_json = request
            .result
            .as_ref()
            .map(|r| r.to_string())
            .filter(|r| r.len() <= 1024 * 1024);
        let finish = |state: &'static str| -> [Value; 9] {
            [
                id.into(),
                request.worker_id.as_str().into(),
                request.attempt.into(),
                state.into(),
                now.into(),
                request.error_code.as_deref().into(),
                message.as_deref().into(),
                log_tail.as_deref().into(),
                result_json.as_deref().into(),
            ]
        };
        let outcome = match request.outcome.as_str() {
            "succeeded" => {
                let result = request.result.clone().ok_or_else(invalid_request)?;
                self.apply(&mut tx, &job, result, now).await?;
                tx.exec(&FINISH, &finish("succeeded")).await?;
                CompleteOutcome::Succeeded
            }
            "superseded" if deleting(&mut tx, &job.repository).await? => {
                tx.exec(&FINISH, &finish("superseded")).await?;
                CompleteOutcome::Superseded
            }
            "superseded" => {
                tx.exec(&FINISH, &finish("superseded")).await?;
                // The branch moved: a scan finds the new head.
                self.enqueue(
                    &mut tx,
                    Enqueue {
                        repository: &job.repository,
                        kind: "scan",
                        branch: None,
                        commit: None,
                        force: false,
                        trigger: "retry",
                        requested_by: "",
                        run_after: now,
                        priority: 20,
                    },
                )
                .await?;
                CompleteOutcome::Superseded
            }
            "failed" => {
                let permanent = request
                    .error_code
                    .as_deref()
                    .is_some_and(|code| PERMANENT_ERRORS.contains(&code));
                if permanent || job.attempts >= job.max_attempts {
                    tx.exec(&FINISH, &finish("failed")).await?;
                    self.branch_failed(&mut tx, &job, now).await?;
                    CompleteOutcome::Failed
                } else {
                    self.retry(
                        &mut tx,
                        &job,
                        now,
                        request.error_code.as_deref(),
                        message.as_deref(),
                        log_tail.as_deref(),
                    )
                    .await?
                }
            }
            _ => return Err(invalid_request()),
        };
        tokens::revoke(&mut tx, id, now).await?;
        tx.commit().await?;
        self.queued();
        Ok(outcome)
    }

    /// Requeues a failed or expired job after its backoff; an equivalent queued job
    /// supersedes it instead.
    async fn retry(
        &self,
        tx: &mut Tx,
        job: &JobRow,
        now: i64,
        code: Option<&str>,
        message: Option<&str>,
        log_tail: Option<&str>,
    ) -> Result<CompleteOutcome, Error> {
        let key = job.pending_key();
        let worker = job.lease_owner.as_deref().unwrap_or_default();
        if tx.one(&PENDING, &[key.as_str().into()]).await?.is_some() {
            tx.exec(
                &FINISH,
                &[
                    job.id.as_str().into(),
                    worker.into(),
                    job.attempts.into(),
                    "superseded".into(),
                    now.into(),
                    code.into(),
                    message.into(),
                    log_tail.into(),
                    Value::Null,
                ],
            )
            .await?;
            return Ok(CompleteOutcome::Superseded);
        }
        let run_after = now.saturating_add(micros(self.backoff(job.attempts)));
        tx.exec(
            &REQUEUE,
            &[
                job.id.as_str().into(),
                worker.into(),
                job.attempts.into(),
                key.into(),
                run_after.into(),
                code.into(),
                message.into(),
                log_tail.into(),
            ],
        )
        .await?;
        Ok(CompleteOutcome::Retrying)
    }

    /// Requeues or fails every job whose lease expired, revoking its token. Safe on every
    /// replica: each step is a compare-and-set on the job's attempt.
    pub async fn reap(&self) -> Result<usize, Error> {
        let mut tx = self.control.db().read(self.control.deadline()).await?;
        let expired = tx.all(&EXPIRED, &[now()?.into()]).await?;
        tx.commit().await?;
        let mut reaped = 0;
        for row in expired {
            let job = JobRow::decode(row)?;
            let mut tx = self.control.db().write(self.control.deadline()).await?;
            let Some(current) = self::job(&mut tx, &job.id, true).await? else {
                continue;
            };
            let now = now()?;
            if current.state != "leased"
                || current.attempts != job.attempts
                || current.lease_expires_at.is_none_or(|at| at >= now)
            {
                continue;
            }
            if current.attempts >= current.max_attempts {
                tx.exec(
                    &FINISH,
                    &[
                        current.id.as_str().into(),
                        current.lease_owner.as_deref().into(),
                        current.attempts.into(),
                        "failed".into(),
                        now.into(),
                        "lease_expired".into(),
                        "the worker stopped renewing the lease".into(),
                        Value::Null,
                        Value::Null,
                    ],
                )
                .await?;
                self.branch_failed(&mut tx, &current, now).await?;
            } else {
                self.retry(
                    &mut tx,
                    &current,
                    now,
                    Some("lease_expired"),
                    Some("the worker stopped renewing the lease"),
                    None,
                )
                .await?;
            }
            tokens::revoke(&mut tx, &current.id, now).await?;
            tx.commit().await?;
            reaped += 1;
        }
        if reaped > 0 {
            self.queued();
        }
        Ok(reaped)
    }
}

static DELETING_REPOSITORY: Sql =
    Sql::new("SELECT deleting_at FROM indexing_repositories WHERE id=$1");
/// Branches whose unpublished payloads are past their grace, of pinned repositories.
static DUE: Sql = Sql::new(
    "SELECT u.repository_id,u.branch_hash,MIN(u.branch) FROM indexing_unpublished u \
     JOIN indexing_repositories r ON r.id=u.repository_id \
     WHERE u.unpublished_at<=$1 AND r.project_id IS NOT NULL \
     GROUP BY u.repository_id,u.branch_hash ORDER BY u.repository_id,u.branch_hash LIMIT 64",
);
static STALE: Sql = Sql::new(
    "SELECT id FROM indexing_repositories WHERE enabled=1 AND project_id IS NOT NULL \
     AND (last_scan_at IS NULL OR last_scan_at<$1)",
);

impl Indexing {
    /// Queues a scan of every pinned repository not scanned within `reconcile_interval`,
    /// which covers lost webhooks. Coalescing makes it safe on every replica.
    pub async fn reconcile(&self) -> Result<usize, Error> {
        let now = now()?;
        let before = now.saturating_sub(micros(self.config.reconcile_interval));
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        let mut queued = 0;
        for row in tx.all(&STALE, &[before.into()]).await? {
            match self.queue_reconcile(&mut tx, row.text(0)?, now).await {
                Ok(_) => queued += 1,
                Err(error) if error.code == "queue_full" => break,
                Err(error) => return Err(error),
            }
        }
        tx.commit().await?;
        if queued > 0 {
            self.queued();
        }
        Ok(queued)
    }
}

impl Indexing {
    /// Queues a `gc` job for every branch whose unpublished payloads are past
    /// `payload_grace`. Coalescing makes it safe on every replica.
    pub async fn collect_garbage(&self) -> Result<usize, Error> {
        let now = now()?;
        let due = now.saturating_sub(micros(self.config.payload_grace));
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        let mut queued = 0;
        for row in tx.all(&DUE, &[due.into()]).await? {
            let repository = row.text(0)?.to_owned();
            let branch = row.text(2)?.to_owned();
            match self
                .queue_branch_job(&mut tx, &repository, "gc", &branch, ("reconcile", ""), now)
                .await
            {
                Ok(_) => queued += 1,
                Err(error) if error.code == "queue_full" => break,
                Err(error) => return Err(error),
            }
        }
        tx.commit().await?;
        if queued > 0 {
            self.queued();
        }
        Ok(queued)
    }
}

/// Whether the repository is being deleted: its scans queue nothing more.
async fn deleting(tx: &mut Tx, repository: &str) -> Result<bool, Error> {
    Ok(tx
        .one(&DELETING_REPOSITORY, &[repository.into()])
        .await?
        .map(|row| row.opt_int(0))
        .transpose()?
        .flatten()
        .is_some())
}

fn tail(log: &str) -> String {
    tail_chars(log, LOG_TAIL_BYTES)
}
/// The last `bytes` bytes of `text`, cut at a character boundary.
fn tail_chars(text: &str, bytes: usize) -> String {
    if text.len() <= bytes {
        return text.to_owned();
    }
    let mut start = text.len() - bytes;
    while !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_owned()
}

// ---- results ----

static SET_DEFAULT_BRANCH: Sql =
    Sql::new("UPDATE indexing_repositories SET default_branch=$2,updated_at=$3 WHERE id=$1");
static BRANCHES: Sql = Sql::new(
    "SELECT branch_hash,branch,indexed_sha,status,ast_version,knowledge_version,indexer_version \
     FROM indexing_branches WHERE repository_id=$1",
);
static UPSERT_BRANCH: Sql = Sql::with_mysql(
    "INSERT INTO indexing_branches(repository_id,branch_hash,branch,head_sha,status,updated_at) \
     VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(repository_id,branch_hash) DO UPDATE SET \
     branch=excluded.branch,head_sha=excluded.head_sha,status=excluded.status,\
     updated_at=excluded.updated_at,deleted_at=NULL",
    "INSERT INTO indexing_branches(repository_id,branch_hash,branch,head_sha,status,updated_at) \
     VALUES($1,$2,$3,$4,$5,$6) ON DUPLICATE KEY UPDATE branch=VALUES(branch),\
     head_sha=VALUES(head_sha),status=VALUES(status),updated_at=VALUES(updated_at),\
     deleted_at=NULL",
);
static DELETE_BRANCH: Sql = Sql::new(
    "UPDATE indexing_branches SET status='deleted',deleted_at=$3,updated_at=$3 \
     WHERE repository_id=$1 AND branch_hash=$2 AND status<>'deleted'",
);
static FORGET_BRANCH: Sql =
    Sql::new("DELETE FROM indexing_branches WHERE repository_id=$1 AND branch_hash=$2");
/// A retired branch has no snapshots left; a deleted one is forgotten.
static RETIRED: Sql = Sql::new(
    "UPDATE indexing_branches SET indexed_sha=NULL,ast_version=NULL,knowledge_version=NULL,\
     indexer_version=NULL,last_job_id=$3,updated_at=$4 WHERE repository_id=$1 AND branch_hash=$2",
);
static FORGET_DELETED: Sql = Sql::new(
    "DELETE FROM indexing_branches WHERE repository_id=$1 AND branch_hash=$2 AND status='deleted'",
);
static INDEXED: Sql = Sql::new(
    "UPDATE indexing_branches SET status=$3,indexed_sha=$4,ast_version=$5,knowledge_version=$6,\
     indexer_version=$7,last_job_id=$8,updated_at=$9 WHERE repository_id=$1 AND branch_hash=$2",
);
static BRANCH_STATUS: Sql = Sql::new(
    "UPDATE indexing_branches SET status=$3,last_job_id=$4,updated_at=$5 \
     WHERE repository_id=$1 AND branch_hash=$2",
);
/// A snapshot taken out of a catalogue: its payload is purged after `payload_grace`.
static UNPUBLISHED: Sql = Sql::with_mysql(
    "INSERT INTO indexing_unpublished(repository_id,artifact_type,artifact_id,version,branch_hash,\
     branch,unpublished_at) VALUES($1,$2,$3,$4,$5,$6,$7) \
     ON CONFLICT(repository_id,artifact_type,artifact_id,version) DO UPDATE SET \
     branch_hash=excluded.branch_hash,branch=excluded.branch,unpublished_at=excluded.unpublished_at",
    "INSERT INTO indexing_unpublished(repository_id,artifact_type,artifact_id,version,branch_hash,\
     branch,unpublished_at) VALUES($1,$2,$3,$4,$5,$6,$7) ON DUPLICATE KEY UPDATE \
     branch_hash=VALUES(branch_hash),branch=VALUES(branch),unpublished_at=VALUES(unpublished_at)",
);
/// A snapshot published again, or purged: nothing is left to collect.
static COLLECTED: Sql = Sql::new(
    "DELETE FROM indexing_unpublished WHERE repository_id=$1 AND artifact_type=$2 \
     AND artifact_id=$3 AND version=$4",
);

impl Indexing {
    async fn apply(
        &self,
        tx: &mut Tx,
        job: &JobRow,
        result: serde_json::Value,
        now: i64,
    ) -> Result<(), Error> {
        let parse_error = |_| invalid_request();
        match job.kind.as_str() {
            "probe" => {
                let probe: ProbeResult = serde_json::from_value(result).map_err(parse_error)?;
                if let Some(branch) = probe.default_branch.as_deref() {
                    valid_branch(branch)?;
                    tx.exec(
                        &SET_DEFAULT_BRANCH,
                        &[job.repository.as_str().into(), branch.into(), now.into()],
                    )
                    .await?;
                }
                Ok(())
            }
            "scan" => {
                let scan: ScanResult = serde_json::from_value(result).map_err(parse_error)?;
                if deleting(tx, &job.repository).await? {
                    return Ok(());
                }
                self.apply_scan(tx, job, scan, now).await
            }
            "index" => {
                let index: IndexResult = serde_json::from_value(result).map_err(parse_error)?;
                let key = [
                    job.repository.as_str().into(),
                    job.branch_hash.as_deref().into(),
                ];
                if index.branch_status == "indexed" {
                    let own = branch_artifact_id(job.branch.as_deref().unwrap_or_default());
                    let version = |kind: &str| {
                        index
                            .publications
                            .iter()
                            .find(|p| {
                                p.artifact_type == kind
                                    && p.id == own
                                    && (p.status == "published" || p.status == "latest")
                            })
                            .map(|p| p.version.clone())
                    };
                    // The completing worker's version is the indexer version of the snapshot.
                    let indexer = match job.lease_owner.as_deref() {
                        Some(worker) => tx
                            .one(&WORKER_VERSION, &[worker.into()])
                            .await?
                            .map(|row| row.text(0).map(str::to_owned))
                            .transpose()?,
                        None => None,
                    };
                    let (Some(ast), Some(knowledge)) = (version("ast"), version("knowledge"))
                    else {
                        return Err(invalid_request());
                    };
                    for published in &index.publications {
                        self.collected(
                            tx,
                            job,
                            &published.artifact_type,
                            &published.id,
                            &published.version,
                        )
                        .await?;
                    }
                    self.unpublished(tx, job, &index.unpublished, now).await?;
                    let [repository, hash] = key;
                    tx.exec(
                        &INDEXED,
                        &[
                            repository,
                            hash,
                            "indexed".into(),
                            job.commit.as_deref().into(),
                            ast.into(),
                            knowledge.into(),
                            indexer.into(),
                            job.id.as_str().into(),
                            now.into(),
                        ],
                    )
                    .await?;
                    if index.prune_error.is_some()
                        && let Some(branch) = job.branch.as_deref()
                    {
                        self.queue_branch_job(
                            tx,
                            &job.repository,
                            "prune",
                            branch,
                            ("retry", ""),
                            now,
                        )
                        .await?;
                    }
                } else if ["no_marker", "ephemeral", "project_mismatch"]
                    .contains(&index.branch_status.as_str())
                {
                    let [repository, hash] = key;
                    tx.exec(
                        &BRANCH_STATUS,
                        &[
                            repository,
                            hash,
                            index.branch_status.as_str().into(),
                            job.id.as_str().into(),
                            now.into(),
                        ],
                    )
                    .await?;
                } else {
                    return Err(invalid_request());
                }
                Ok(())
            }
            "retire" => {
                let retired: RetireResult = serde_json::from_value(result).map_err(parse_error)?;
                self.unpublished(tx, job, &retired.unpublished, now).await?;
                let key = [
                    job.repository.as_str().into(),
                    job.branch_hash.as_deref().into(),
                ];
                let [repository, hash] = key.clone();
                tx.exec(
                    &RETIRED,
                    &[repository, hash, job.id.as_str().into(), now.into()],
                )
                .await?;
                tx.exec(&FORGET_DELETED, &key).await?;
                Ok(())
            }
            "prune" => {
                let pruned: RetireResult = serde_json::from_value(result).map_err(parse_error)?;
                self.unpublished(tx, job, &pruned.unpublished, now).await
            }
            "gc" => {
                let collected: GcResult = serde_json::from_value(result).map_err(parse_error)?;
                for snapshot in collected.purged.iter().chain(&collected.kept) {
                    self.collected(
                        tx,
                        job,
                        &snapshot.artifact_type,
                        &snapshot.id,
                        &snapshot.version,
                    )
                    .await?;
                }
                Ok(())
            }
            _ => Err(invalid_request()),
        }
    }

    /// Records snapshots a job took out of the catalogue, for payload collection. Only the
    /// job's own branch artifact and the default alias are accepted.
    async fn unpublished(
        &self,
        tx: &mut Tx,
        job: &JobRow,
        snapshots: &[Unpublished],
        now: i64,
    ) -> Result<(), Error> {
        let Some(branch) = job.branch.as_deref() else {
            return Ok(());
        };
        let own = branch_artifact_id(branch);
        for snapshot in snapshots {
            if !["ast", "knowledge"].contains(&snapshot.artifact_type.as_str())
                || (snapshot.id != own && snapshot.id != DEFAULT_ALIAS)
                || snapshot.version.is_empty()
                || snapshot.version.len() > 64
                || snapshot.version.chars().any(char::is_control)
            {
                return Err(invalid_request());
            }
            tx.exec(
                &UNPUBLISHED,
                &[
                    job.repository.as_str().into(),
                    snapshot.artifact_type.as_str().into(),
                    snapshot.id.as_str().into(),
                    snapshot.version.as_str().into(),
                    job.branch_hash.as_deref().into(),
                    branch.into(),
                    now.into(),
                ],
            )
            .await?;
        }
        Ok(())
    }
    /// Forgets a pending collection: the snapshot is published again or its payload is gone.
    async fn collected(
        &self,
        tx: &mut Tx,
        job: &JobRow,
        artifact_type: &str,
        id: &str,
        version: &str,
    ) -> Result<(), Error> {
        tx.exec(
            &COLLECTED,
            &[
                job.repository.as_str().into(),
                artifact_type.into(),
                id.into(),
                version.into(),
            ],
        )
        .await?;
        Ok(())
    }

    /// Queues a `retire` or `prune` job for `branch`; a retirement drops its queued indexing
    /// and waits `retire_grace`.
    pub(crate) async fn queue_branch_job(
        &self,
        tx: &mut Tx,
        repository: &str,
        kind: &'static str,
        branch: &str,
        (trigger, requested_by): (&'static str, &str),
        now: i64,
    ) -> Result<String, Error> {
        let priority = if kind == "gc" { 60 } else { 45 };
        let run_after = if kind == "retire" {
            self.drop_pending(tx, repository, "index", branch, now)
                .await?;
            now.saturating_add(micros(self.config.retire_grace))
        } else {
            now
        };
        self.enqueue(
            tx,
            Enqueue {
                repository,
                kind,
                branch: Some(branch),
                commit: None,
                force: false,
                trigger,
                requested_by,
                run_after,
                priority,
            },
        )
        .await
    }

    async fn branch_failed(&self, tx: &mut Tx, job: &JobRow, now: i64) -> Result<(), Error> {
        if job.kind == "index" {
            tx.exec(
                &BRANCH_STATUS,
                &[
                    job.repository.as_str().into(),
                    job.branch_hash.as_deref().into(),
                    "failed".into(),
                    job.id.as_str().into(),
                    now.into(),
                ],
            )
            .await?;
        }
        Ok(())
    }

    /// Applies filters and the cap, records every branch and queues an `index` job for each
    /// marked branch whose head is not the indexed commit.
    async fn apply_scan(
        &self,
        tx: &mut Tx,
        job: &JobRow,
        scan: ScanResult,
        now: i64,
    ) -> Result<(), Error> {
        let repository = tx
            .one(&REPOSITORY, &[job.repository.as_str().into()])
            .await?
            .ok_or_else(|| crate::db::corrupt(()))?;
        let include: Vec<String> =
            serde_json::from_str(repository.text(3)?).map_err(crate::db::corrupt)?;
        let exclude: Vec<String> =
            serde_json::from_str(repository.text(4)?).map_err(crate::db::corrupt)?;
        let max = usize::try_from(repository.int(5)?).map_err(crate::db::corrupt)?;
        let project = repository.opt_text(6)?.map(str::to_owned);
        if let Some(branch) = scan.default_branch.as_deref() {
            valid_branch(branch)?;
            tx.exec(
                &SET_DEFAULT_BRANCH,
                &[job.repository.as_str().into(), branch.into(), now.into()],
            )
            .await?;
        }
        for branch in &scan.branches {
            valid_branch(&branch.name)?;
            if branch.sha.len() < 12
                || branch.sha.len() > 64
                || !branch.sha.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(invalid_request());
            }
        }
        let selected = select_branches(
            &scan.branches,
            scan.default_branch.as_deref(),
            &include,
            &exclude,
            max,
        )?;
        let known = tx.all(&BRANCHES, &[job.repository.as_str().into()]).await?;
        struct Known {
            branch: String,
            indexed: Option<String>,
            published: bool,
            indexer: Option<String>,
        }
        let mut branches = std::collections::BTreeMap::new();
        for row in &known {
            branches.insert(
                row.text(0)?.to_owned(),
                Known {
                    branch: row.text(1)?.to_owned(),
                    indexed: row.opt_text(2)?.map(str::to_owned),
                    published: row.opt_text(4)?.is_some() || row.opt_text(5)?.is_some(),
                    indexer: row.opt_text(6)?.map(str::to_owned),
                },
            );
        }
        let recent = now.saturating_sub(micros(self.online_window()));
        let newest = newest_version(
            tx.all(&RECENT_VERSIONS, &[recent.into()])
                .await?
                .iter()
                .filter_map(|row| row.text(0).ok()),
        );
        let reported: std::collections::BTreeSet<String> =
            scan.branches.iter().map(|b| sha256_hex(&b.name)).collect();
        // Branches that are gone: published ones are retired, the others forgotten.
        let mut retire = Vec::new();
        for (hash, branch) in &branches {
            if reported.contains(hash) {
                continue;
            }
            let params = [
                job.repository.as_str().into(),
                hash.as_str().into(),
                now.into(),
            ];
            if branch.published {
                tx.exec(&DELETE_BRANCH, &params).await?;
                retire.push(branch.branch.clone());
            } else {
                let [repository, hash, _] = params;
                tx.exec(&FORGET_BRANCH, &[repository, hash]).await?;
            }
        }
        let mut full = false;
        for (branch, chosen) in scan.branches.iter().zip(&selected) {
            let hash = sha256_hex(&branch.name);
            let previous = branches.get(&hash);
            let current = previous.is_some_and(|known| {
                known.indexed.as_deref() == Some(&branch.sha)
                    && !outdated(known.indexer.as_deref(), newest.as_deref())
            });
            let status = match (&branch.marker, chosen) {
                (_, false) => "excluded",
                (None, _) => "no_marker",
                (Some(marker), _) if marker.ephemeral => "ephemeral",
                (Some(marker), _) if Some(marker.id.as_str()) != project.as_deref() => {
                    "project_mismatch"
                }
                _ if current => "indexed",
                _ => "pending",
            };
            tx.exec(
                &UPSERT_BRANCH,
                &[
                    job.repository.as_str().into(),
                    hash.as_str().into(),
                    branch.name.as_str().into(),
                    branch.sha.as_str().into(),
                    status.into(),
                    now.into(),
                ],
            )
            .await?;
            match status {
                "pending" if !full => {
                    // An indexed branch no longer waits for its retirement.
                    self.drop_pending(tx, &job.repository, "retire", &branch.name, now)
                        .await?;
                    let default = scan.default_branch.as_deref() == Some(&branch.name);
                    let queued = self
                        .enqueue(
                            tx,
                            Enqueue {
                                repository: &job.repository,
                                kind: "index",
                                branch: Some(&branch.name),
                                commit: Some(&branch.sha),
                                force: false,
                                trigger: match job.trigger.as_str() {
                                    "registration" => "registration",
                                    "reconcile" => "reconcile",
                                    _ => "webhook",
                                },
                                requested_by: "",
                                run_after: now,
                                priority: if default { 30 } else { 40 },
                            },
                        )
                        .await;
                    match queued {
                        Ok(_) => {}
                        // The queue is full: the next reconcile picks the branch up.
                        Err(error) if error.code == "queue_full" => full = true,
                        Err(error) => return Err(error),
                    }
                }
                "excluded" | "no_marker" | "ephemeral" | "project_mismatch"
                    if previous.is_some_and(|known| known.published) =>
                {
                    retire.push(branch.name.clone());
                }
                _ => {}
            }
        }
        for branch in retire {
            match self
                .queue_branch_job(
                    tx,
                    &job.repository,
                    "retire",
                    &branch,
                    ("reconcile", ""),
                    now,
                )
                .await
            {
                Ok(_) => {}
                Err(error) if error.code == "queue_full" => break,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

/// A Git branch name as a scan may report it.
pub(crate) fn valid_branch(name: &str) -> Result<(), Error> {
    if name.is_empty()
        || name.len() > 255
        || name.starts_with('-')
        || name.starts_with('/')
        || name.ends_with('/')
        || name.contains("..")
        || name.chars().any(|c| c.is_control() || c == ' ')
    {
        return Err(invalid_request());
    }
    Ok(())
}

/// Which reported branches are indexed: included, not excluded, then capped with the default
/// branch first and the rest by name.
pub(crate) fn select_branches(
    branches: &[ScannedBranch],
    default: Option<&str>,
    include: &[String],
    exclude: &[String],
    max: usize,
) -> Result<Vec<bool>, Error> {
    let matcher = |patterns: &[String]| -> Result<globset::GlobSet, Error> {
        let mut set = globset::GlobSetBuilder::new();
        for pattern in patterns {
            set.add(
                globset::GlobBuilder::new(pattern)
                    .literal_separator(true)
                    .build()
                    .map_err(|_| crate::db::corrupt(()))?,
            );
        }
        set.build().map_err(|_| crate::db::corrupt(()))
    };
    let include = matcher(include)?;
    let exclude = matcher(exclude)?;
    let mut order: Vec<usize> = (0..branches.len()).collect();
    order.sort_by_key(|&i| {
        (
            Some(branches[i].name.as_str()) != default,
            &branches[i].name,
        )
    });
    let mut chosen = vec![false; branches.len()];
    let mut count = 0;
    for i in order {
        let name = &branches[i].name;
        if (include.is_empty() || include.is_match(name)) && !exclude.is_match(name) && count < max
        {
            chosen[i] = true;
            count += 1;
        }
    }
    Ok(chosen)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn branch(name: &str) -> ScannedBranch {
        ScannedBranch {
            name: name.into(),
            sha: "0".repeat(40),
            marker: None,
        }
    }

    #[test]
    fn filters_and_the_cap_keep_the_default_branch_first() {
        let branches = [
            branch("zeta"),
            branch("main"),
            branch("dev/a"),
            branch("dev/b"),
        ];
        let all = select_branches(&branches, Some("main"), &[], &[], 2).unwrap();
        assert_eq!(all, [false, true, true, false]);
        let dev = select_branches(&branches, Some("main"), &["dev/*".into()], &[], 10).unwrap();
        assert_eq!(dev, [false, false, true, true]);
        let no_b = select_branches(&branches, None, &[], &["*/b".into()], 10).unwrap();
        assert_eq!(no_b, [true, true, true, false]);
    }

    #[test]
    fn forced_rebuilds_of_a_published_commit_get_a_suffix() {
        let commit = "0123456789abcdef0123";
        assert_eq!(snapshot_version(commit, false, None), "0123456789ab");
        assert_eq!(
            snapshot_version(commit, false, Some("0123456789ab")),
            "0123456789ab"
        );
        assert_eq!(
            snapshot_version(commit, true, Some("0123456789ab")),
            "0123456789ab-2"
        );
        assert_eq!(
            snapshot_version(commit, true, Some("0123456789ab-2")),
            "0123456789ab-3"
        );
        assert_eq!(
            snapshot_version(commit, true, Some("ffffffffffff")),
            "0123456789ab"
        );
        assert_eq!(snapshot_version(commit, true, None), "0123456789ab");
    }

    #[test]
    fn only_a_newer_indexer_asks_for_a_rebuild() {
        assert_eq!(
            newest_version(["1.2.0", "1.10.0", "nonsense", "1.9.9"]).as_deref(),
            Some("1.10.0")
        );
        assert_eq!(newest_version(["x"]), None);
        assert!(outdated(Some("1.2.0"), Some("1.10.0")));
        assert!(!outdated(Some("1.10.0"), Some("1.10.0")));
        assert!(!outdated(None, Some("1.10.0")));
        assert!(!outdated(Some("dev"), Some("1.10.0")));
        assert!(outdated(Some("2.0.0-rc.1"), Some("2.0.0")));
    }

    #[test]
    fn keys_coalesce_queued_jobs_and_serialize_running_ones() {
        assert_eq!(pending_key("r", "scan", None), "scan:r");
        assert_eq!(pending_key("r", "index", Some("h")), "index:r:h");
        assert_eq!(running_key("r", "index", Some("h")), "branch:r:h");
        assert_eq!(running_key("r", "scan", None), "scan:r");
        assert_eq!(tail_chars("aé", 1), "");
        assert_eq!(tail_chars("abc", 2), "bc");
        for bad in ["", "-x", "a..b", "a b", "/a", "a/"] {
            assert!(valid_branch(bad).is_err(), "{bad}");
        }
        assert!(valid_branch("feature/x").is_ok());
    }
}
