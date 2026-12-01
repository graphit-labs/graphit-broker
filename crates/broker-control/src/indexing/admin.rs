//! Repository administration: registration, project pinning with its managed grant,
//! branches, jobs and workers.
use super::{
    Indexing, branch_artifact_id, new_id,
    queue::{self, Enqueue},
    repo_url,
    wire::{BranchFilters, SshPublicKey, default_max_branches},
};
use crate::{
    AdminGrantInput,
    admin_grants::write_managed,
    admin_read::rfc3339,
    db::{Row, Sql, Tx},
    error::Error,
    flow::now,
    instance_registry::canonical_project_id,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// `POST /admin/api/v1/repositories`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryInput {
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub branches: Option<BranchFilters>,
}
/// `PUT /admin/api/v1/repositories/{id}/project`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectConfirmation {
    pub id: String,
    pub name: String,
}

#[derive(Serialize)]
pub struct ProjectView {
    pub id: String,
    pub name: String,
}
#[derive(Serialize)]
pub struct RepositoryView {
    pub id: String,
    pub name: String,
    pub url: String,
    pub host: String,
    pub provider: String,
    /// `awaiting_probe`, `awaiting_confirmation`, `active` or `disabled`.
    pub status: &'static str,
    pub project: Option<ProjectView>,
    pub default_branch: Option<String>,
    pub branches: BranchFilters,
    pub webhook_url: String,
    /// The newest probe: what the admin confirms.
    pub probe: Option<JobView>,
    pub created_at: String,
    pub updated_at: String,
}
#[derive(Serialize)]
pub struct WebhookSecretView {
    pub url: String,
    /// Shown once.
    pub secret: String,
    /// The header the sender signs with.
    pub signature_header: &'static str,
}
#[derive(Serialize)]
pub struct RegisteredRepository {
    pub repository: RepositoryView,
    pub webhook: WebhookSecretView,
}
#[derive(Serialize)]
pub struct BranchView {
    pub name: String,
    pub hash: String,
    pub artifact_id: String,
    pub head_sha: Option<String>,
    pub indexed_sha: Option<String>,
    pub status: String,
    pub ast_version: Option<String>,
    pub knowledge_version: Option<String>,
    pub last_job_id: Option<String>,
    pub updated_at: String,
}
#[derive(Serialize)]
pub struct JobView {
    pub id: String,
    pub repository_id: String,
    pub kind: String,
    pub branch: Option<String>,
    pub commit: Option<String>,
    pub force: bool,
    pub state: String,
    pub attempts: i64,
    pub max_attempts: i64,
    pub trigger: String,
    pub requested_by: String,
    pub run_after: String,
    pub worker: Option<String>,
    pub lease_expires_at: Option<String>,
    pub progress: Option<String>,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_tail: Option<String>,
    pub result: Option<Value>,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
}
#[derive(Serialize)]
pub struct WorkerView {
    pub worker_id: String,
    pub owner: String,
    pub hostname: String,
    pub code_version: String,
    pub capacity: i64,
    pub active_jobs: i64,
    pub ssh_public_keys: Vec<SshPublicKey>,
    pub last_error_code: Option<String>,
    pub online: bool,
    pub started_at: String,
    pub heartbeat_at: String,
    pub last_lease_at: Option<String>,
}

fn not_found() -> Error {
    Error::not_found("repository_not_found", "no such repository")
}
fn job_not_found() -> Error {
    Error::not_found("job_not_found", "no such job")
}
fn refused(field: &'static str, reason: &'static str, message: &'static str) -> Error {
    Error::invalid("invalid_repository", message).on_field(field, reason)
}
fn time(value: i64) -> Result<String, Error> {
    rfc3339(value).ok_or_else(Error::clock)
}
fn opt_time(value: Option<i64>) -> Result<Option<String>, Error> {
    value.map(time).transpose()
}

macro_rules! repository_select {
    ($where:literal) => {
        concat!(
            "SELECT id,name,url,host,provider,project_id,project_name,default_branch,",
            "branch_include_json,branch_exclude_json,max_branches,enabled,created_at,updated_at ",
            "FROM indexing_repositories ",
            $where
        )
    };
}
static REPOSITORIES: Sql = Sql::new(repository_select!("ORDER BY name,id"));
static REPOSITORY: Sql = Sql::new(repository_select!("WHERE id=$1"));
static INSERT: Sql = Sql::new(
    "INSERT INTO indexing_repositories(id,name,url,host,provider,branch_include_json,\
     branch_exclude_json,max_branches,webhook_secret_ciphertext,scip_enabled,enabled,revision,\
     created_by,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,0,1,1,$10,$11,$11)",
);
static DELETE: Sql = Sql::new("DELETE FROM indexing_repositories WHERE id=$1");
static LIVE_JOBS: Sql =
    Sql::new("SELECT id FROM indexing_jobs WHERE repository_id=$1 AND state='leased'");
static PIN: Sql = Sql::new(
    "UPDATE indexing_repositories SET project_id=$2,project_name=$3,revision=revision+1,\
     updated_at=$4 WHERE id=$1",
);
static SECRET: Sql = Sql::new(
    "UPDATE indexing_repositories SET webhook_secret_ciphertext=$2,\
     webhook_secret_previous_ciphertext=NULL,webhook_previous_expires_at=NULL,\
     revision=revision+1,updated_at=$3 WHERE id=$1",
);
static BRANCHES: Sql = Sql::new(
    "SELECT branch,branch_hash,head_sha,indexed_sha,status,ast_version,knowledge_version,\
     last_job_id,updated_at FROM indexing_branches WHERE repository_id=$1 ORDER BY branch",
);
static BRANCH: Sql = Sql::new(
    "SELECT branch,head_sha FROM indexing_branches WHERE repository_id=$1 AND branch_hash=$2",
);
macro_rules! job_view_select {
    ($where:literal) => {
        concat!(
            "SELECT id,repository_id,kind,branch,commit_sha,force_rebuild,state,attempts,",
            "max_attempts,trigger_source,requested_by,run_after,lease_owner,lease_expires_at,",
            "progress,error_code,error_message,result_json,created_at,started_at,finished_at,",
            "log_tail FROM indexing_jobs ",
            $where
        )
    };
}
static JOBS: Sql = Sql::new(job_view_select!(
    "ORDER BY created_at DESC,id DESC LIMIT $1"
));
static REPOSITORY_JOBS: Sql = Sql::new(job_view_select!(
    "WHERE repository_id=$1 ORDER BY created_at DESC,id DESC LIMIT $2"
));
static LATEST_PROBE: Sql = Sql::new(job_view_select!(
    "WHERE repository_id=$1 AND kind='probe' ORDER BY created_at DESC,id DESC LIMIT 1"
));
static JOB_VIEW: Sql = Sql::new(job_view_select!("WHERE id=$1"));
static CANCEL: Sql = Sql::new(
    "UPDATE indexing_jobs SET state='cancelled',pending_key=NULL,running_key=NULL,\
     lease_expires_at=NULL,finished_at=$2 WHERE id=$1 AND state IN ('queued','leased')",
);
static WORKERS: Sql = Sql::new(
    "SELECT worker_id,owner_subject,hostname,code_version,capacity,active_jobs,\
     ssh_public_keys_json,last_error_code,started_at,heartbeat_at,last_lease_at \
     FROM indexing_workers ORDER BY worker_id",
);

fn job_view(mut row: Row, with_log: bool) -> Result<JobView, Error> {
    let text = |row: &Row, i: usize| row.opt_text(i).map(|v| v.map(str::to_owned));
    Ok(JobView {
        id: row.take_text(0)?,
        repository_id: row.take_text(1)?,
        kind: row.take_text(2)?,
        branch: text(&row, 3)?,
        commit: text(&row, 4)?,
        force: row.bool(5)?,
        state: row.take_text(6)?,
        attempts: row.int(7)?,
        max_attempts: row.int(8)?,
        trigger: row.take_text(9)?,
        requested_by: row.take_text(10)?,
        run_after: time(row.int(11)?)?,
        worker: text(&row, 12)?,
        lease_expires_at: opt_time(row.opt_int(13)?)?,
        progress: text(&row, 14)?,
        error_code: text(&row, 15)?,
        error_message: text(&row, 16)?,
        result: row
            .opt_text(17)?
            .map(serde_json::from_str)
            .transpose()
            .map_err(crate::db::corrupt)?,
        created_at: time(row.int(18)?)?,
        started_at: opt_time(row.opt_int(19)?)?,
        finished_at: opt_time(row.opt_int(20)?)?,
        log_tail: if with_log { text(&row, 21)? } else { None },
    })
}

impl Indexing {
    async fn repository_view(&self, tx: &mut Tx, mut row: Row) -> Result<RepositoryView, Error> {
        let id = row.take_text(0)?;
        let project = match (row.opt_text(5)?, row.opt_text(6)?) {
            (Some(id), Some(name)) => Some(ProjectView {
                id: id.to_owned(),
                name: name.to_owned(),
            }),
            _ => None,
        };
        let enabled = row.bool(11)?;
        let probe = tx
            .one(&LATEST_PROBE, &[id.as_str().into()])
            .await?
            .map(|row| job_view(row, false))
            .transpose()?;
        let status = match (&project, enabled) {
            (_, false) => "disabled",
            (Some(_), true) => "active",
            (None, true)
                if probe
                    .as_ref()
                    .is_some_and(|p| p.state == "succeeded" || p.state == "failed") =>
            {
                "awaiting_confirmation"
            }
            (None, true) => "awaiting_probe",
        };
        Ok(RepositoryView {
            webhook_url: self.webhook_url(&id),
            name: row.take_text(1)?,
            url: row.take_text(2)?,
            host: row.take_text(3)?,
            provider: row.take_text(4)?,
            status,
            project,
            default_branch: row.opt_text(7)?.map(str::to_owned),
            branches: BranchFilters {
                include: serde_json::from_str(row.text(8)?).map_err(crate::db::corrupt)?,
                exclude: serde_json::from_str(row.text(9)?).map_err(crate::db::corrupt)?,
                max: u32::try_from(row.int(10)?).map_err(crate::db::corrupt)?,
            },
            probe,
            created_at: time(row.int(12)?)?,
            updated_at: time(row.int(13)?)?,
            id,
        })
    }
    async fn read_repository(&self, tx: &mut Tx, id: &str) -> Result<RepositoryView, Error> {
        if !canonical_project_id(id) {
            return Err(not_found());
        }
        let row = tx
            .one(&REPOSITORY, &[id.into()])
            .await?
            .ok_or_else(not_found)?;
        self.repository_view(tx, row).await
    }

    pub async fn repositories(&self) -> Result<Vec<RepositoryView>, Error> {
        let mut tx = self.control.db().read(self.control.deadline()).await?;
        let rows = tx.all(&REPOSITORIES, &[]).await?;
        let mut views = Vec::with_capacity(rows.len());
        for row in rows {
            views.push(self.repository_view(&mut tx, row).await?);
        }
        tx.commit().await?;
        Ok(views)
    }
    pub async fn repository(&self, id: &str) -> Result<RepositoryView, Error> {
        let mut tx = self.control.db().read(self.control.deadline()).await?;
        let view = self.read_repository(&mut tx, id).await?;
        tx.commit().await?;
        Ok(view)
    }

    /// Registers a repository, returns its webhook secret once and queues its probe.
    pub async fn register(
        &self,
        input: &RepositoryInput,
        requested_by: &str,
    ) -> Result<RegisteredRepository, Error> {
        let name = input.name.trim();
        if name.is_empty() || name.chars().count() > 256 || name.chars().any(char::is_control) {
            return Err(refused(
                "name",
                "invalid",
                "Enter a name of up to 256 characters",
            ));
        }
        let url = repo_url::validate(&input.url, &self.config.allowed_hosts).map_err(|code| {
            let message = match code {
                "host_not_allowed" => "This host is not in indexing.allowed_hosts",
                "unsupported_scheme" => "Use an SSH URL: git@host:org/repo.git or ssh://…",
                _ => "This is not a valid SSH repository URL",
            };
            refused("url", code, message)
        })?;
        let provider = match input.provider.as_deref().map(str::trim) {
            None | Some("") => repo_url::provider_for(&url.host),
            Some(provider) => repo_url::PROVIDERS
                .iter()
                .copied()
                .find(|p| *p == provider)
                .ok_or_else(|| refused("provider", "unsupported", "Choose github or generic"))?,
        };
        let branches = input.branches.clone().unwrap_or(BranchFilters {
            max: default_max_branches(),
            ..BranchFilters::default()
        });
        validate_filters(&branches)?;
        let id = new_id()?;
        let (secret, ciphertext) = self
            .secrets
            .generate(&id)
            .map_err(|_| Error::temporarily_unavailable())?;
        let now = now()?;
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        tx.exec(
            &INSERT,
            &[
                id.as_str().into(),
                name.into(),
                url.url.as_str().into(),
                url.host.as_str().into(),
                provider.into(),
                serde_json::to_string(&branches.include)
                    .map_err(crate::db::corrupt)?
                    .into(),
                serde_json::to_string(&branches.exclude)
                    .map_err(crate::db::corrupt)?
                    .into(),
                i64::from(branches.max).into(),
                ciphertext.as_str().into(),
                requested_by.into(),
                now.into(),
            ],
        )
        .await
        .map_err(|e| {
            if e.code == "duplicate" {
                refused("url", "taken", "This repository is already registered")
            } else {
                e
            }
        })?;
        self.queue_probe(&mut tx, &id, "registration", requested_by, now)
            .await?;
        let repository = self.read_repository(&mut tx, &id).await?;
        tx.commit().await?;
        self.queued();
        Ok(RegisteredRepository {
            webhook: self.secret_view(&repository.id, secret.expose(), provider),
            repository,
        })
    }
    fn secret_view(&self, id: &str, secret: &str, provider: &str) -> WebhookSecretView {
        WebhookSecretView {
            url: self.webhook_url(id),
            secret: secret.to_owned(),
            signature_header: if provider == "github" {
                "X-Hub-Signature-256"
            } else {
                "X-Graphit-Signature-256"
            },
        }
    }
    async fn queue_probe(
        &self,
        tx: &mut Tx,
        id: &str,
        trigger: &'static str,
        requested_by: &str,
        now: i64,
    ) -> Result<String, Error> {
        self.enqueue(
            tx,
            Enqueue {
                repository: id,
                kind: "probe",
                branch: None,
                commit: None,
                force: false,
                trigger,
                requested_by,
                run_after: now,
                priority: 10,
            },
        )
        .await
    }
    async fn queue_scan(
        &self,
        tx: &mut Tx,
        id: &str,
        trigger: &'static str,
        requested_by: &str,
        now: i64,
    ) -> Result<String, Error> {
        self.enqueue(
            tx,
            Enqueue {
                repository: id,
                kind: "scan",
                branch: None,
                commit: None,
                force: false,
                trigger,
                requested_by,
                run_after: now,
                priority: 20,
            },
        )
        .await
    }
    async fn view_job(&self, tx: &mut Tx, id: &str) -> Result<JobView, Error> {
        let row = tx
            .one(&JOB_VIEW, &[id.into()])
            .await?
            .ok_or_else(job_not_found)?;
        job_view(row, true)
    }

    /// Deletes a repository with its jobs, branches, deliveries and managed grant, and
    /// revokes the tokens of its running jobs. Published snapshots stay in the Hub.
    pub async fn delete_repository(&self, id: &str) -> Result<(), Error> {
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        self.read_repository(&mut tx, id).await?;
        let now = now()?;
        for row in tx.all(&LIVE_JOBS, &[id.into()]).await? {
            super::tokens::revoke(&mut tx, row.text(0)?, now).await?;
        }
        write_managed(
            &mut tx,
            &grant_id(id),
            None,
            &managed_by(id),
            &self.config.routes,
        )
        .await?;
        tx.exec(&DELETE, &[id.into()]).await?;
        tx.commit().await
    }

    pub async fn probe(&self, id: &str, requested_by: &str) -> Result<JobView, Error> {
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        self.read_repository(&mut tx, id).await?;
        let job = self
            .queue_probe(&mut tx, id, "manual", requested_by, now()?)
            .await?;
        let view = self.view_job(&mut tx, &job).await?;
        tx.commit().await?;
        self.queued();
        Ok(view)
    }

    /// Pins the project, (re)creates the bot's managed grant for it and queues a scan.
    pub async fn confirm_project(
        &self,
        id: &str,
        input: &ProjectConfirmation,
        requested_by: &str,
    ) -> Result<RepositoryView, Error> {
        let project = input.id.trim();
        let name = input.name.trim();
        if !canonical_project_id(project) {
            return Err(refused(
                "id",
                "invalid",
                "Enter the project ID from .graphit/project.json",
            ));
        }
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(refused("name", "invalid", "Enter the project name"));
        }
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        self.read_repository(&mut tx, id).await?;
        let now = now()?;
        tx.exec(&PIN, &[id.into(), project.into(), name.into(), now.into()])
            .await
            .map_err(|e| {
                if e.code == "duplicate" {
                    refused(
                        "id",
                        "taken",
                        "Another repository already pins this project",
                    )
                } else {
                    e
                }
            })?;
        let grant = AdminGrantInput {
            id: grant_id(id),
            name: format!("Indexing {name}"),
            access: "subject".into(),
            principal: self.bot_principal(),
            capabilities: ["hub", "s3", "embeddings", "rerank"]
                .map(String::from)
                .to_vec(),
            projects: vec![project.to_owned()],
            s3_operations: ["read", "write", "publish"].map(String::from).to_vec(),
            s3_prefixes: Vec::new(),
            s3_route: String::new(),
        };
        write_managed(
            &mut tx,
            &grant.id,
            Some(&grant),
            &managed_by(id),
            &self.config.routes,
        )
        .await?;
        self.queue_scan(&mut tx, id, "registration", requested_by, now)
            .await?;
        let view = self.read_repository(&mut tx, id).await?;
        tx.commit().await?;
        self.queued();
        Ok(view)
    }

    /// Replaces the webhook secret and returns the new one once.
    pub async fn rotate_secret(&self, id: &str) -> Result<WebhookSecretView, Error> {
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        let repository = self.read_repository(&mut tx, id).await?;
        let (secret, ciphertext) = self
            .secrets
            .generate(id)
            .map_err(|_| Error::temporarily_unavailable())?;
        tx.exec(
            &SECRET,
            &[id.into(), ciphertext.as_str().into(), now()?.into()],
        )
        .await?;
        tx.commit().await?;
        Ok(self.secret_view(id, secret.expose(), &repository.provider))
    }

    pub async fn branches(&self, id: &str) -> Result<Vec<BranchView>, Error> {
        let mut tx = self.control.db().read(self.control.deadline()).await?;
        self.read_repository(&mut tx, id).await?;
        let rows = tx.all(&BRANCHES, &[id.into()]).await?;
        tx.commit().await?;
        rows.into_iter()
            .map(|mut row| {
                let name = row.take_text(0)?;
                Ok(BranchView {
                    artifact_id: branch_artifact_id(&name),
                    name,
                    hash: row.take_text(1)?,
                    head_sha: row.opt_text(2)?.map(str::to_owned),
                    indexed_sha: row.opt_text(3)?.map(str::to_owned),
                    status: row.take_text(4)?,
                    ast_version: row.opt_text(5)?.map(str::to_owned),
                    knowledge_version: row.opt_text(6)?.map(str::to_owned),
                    last_job_id: row.opt_text(7)?.map(str::to_owned),
                    updated_at: time(row.int(8)?)?,
                })
            })
            .collect()
    }

    pub async fn scan(&self, id: &str, requested_by: &str) -> Result<JobView, Error> {
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        let repository = self.read_repository(&mut tx, id).await?;
        if repository.project.is_none() {
            return Err(Error::conflict(
                "project_not_confirmed",
                "confirm the repository's project first",
            ));
        }
        let job = self
            .queue_scan(&mut tx, id, "manual", requested_by, now()?)
            .await?;
        let view = self.view_job(&mut tx, &job).await?;
        tx.commit().await?;
        self.queued();
        Ok(view)
    }

    /// Queues an index job for the branch's current head; `force` rebuilds a published commit.
    pub async fn reindex(
        &self,
        id: &str,
        hash: &str,
        force: bool,
        requested_by: &str,
    ) -> Result<JobView, Error> {
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        let repository = self.read_repository(&mut tx, id).await?;
        if repository.project.is_none() {
            return Err(Error::conflict(
                "project_not_confirmed",
                "confirm the repository's project first",
            ));
        }
        let branch = tx
            .one(&BRANCH, &[id.into(), hash.into()])
            .await?
            .ok_or_else(|| Error::not_found("branch_not_found", "no such branch"))?;
        let name = branch.text(0)?.to_owned();
        let head = branch
            .opt_text(1)?
            .map(str::to_owned)
            .ok_or_else(|| Error::conflict("branch_not_scanned", "scan the repository first"))?;
        let job = self
            .enqueue(
                &mut tx,
                Enqueue {
                    repository: id,
                    kind: "index",
                    branch: Some(&name),
                    commit: Some(&head),
                    force,
                    trigger: "manual",
                    requested_by,
                    run_after: now()?,
                    priority: if repository.default_branch.as_deref() == Some(&name) {
                        30
                    } else {
                        40
                    },
                },
            )
            .await?;
        let view = self.view_job(&mut tx, &job).await?;
        tx.commit().await?;
        self.queued();
        Ok(view)
    }

    /// The newest jobs, of one repository or all.
    pub async fn jobs(&self, repository: Option<&str>, limit: i64) -> Result<Vec<JobView>, Error> {
        let limit = limit.clamp(1, 200);
        let mut tx = self.control.db().read(self.control.deadline()).await?;
        let rows = match repository {
            Some(id) => {
                self.read_repository(&mut tx, id).await?;
                tx.all(&REPOSITORY_JOBS, &[id.into(), limit.into()]).await?
            }
            None => tx.all(&JOBS, &[limit.into()]).await?,
        };
        tx.commit().await?;
        rows.into_iter().map(|row| job_view(row, false)).collect()
    }
    pub async fn job(&self, id: &str) -> Result<JobView, Error> {
        let mut tx = self.control.db().read(self.control.deadline()).await?;
        let view = self.view_job(&mut tx, id).await?;
        tx.commit().await?;
        Ok(view)
    }
    /// Cancels a queued or running job; a running worker learns it at its next heartbeat.
    pub async fn cancel_job(&self, id: &str) -> Result<JobView, Error> {
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        let now = now()?;
        if tx.exec(&CANCEL, &[id.into(), now.into()]).await? != 1 {
            return Err(Error::conflict(
                "job_not_active",
                "the job is not queued or running",
            ));
        }
        super::tokens::revoke(&mut tx, id, now).await?;
        let view = self.view_job(&mut tx, id).await?;
        tx.commit().await?;
        Ok(view)
    }
    /// Queues a finished job again with its original parameters.
    pub async fn retry_job(&self, id: &str, requested_by: &str) -> Result<JobView, Error> {
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        let job = queue::job(&mut tx, id, false)
            .await?
            .ok_or_else(job_not_found)?;
        if !["failed", "cancelled", "superseded"].contains(&job.state.as_str()) {
            return Err(Error::conflict(
                "job_active",
                "only a finished job can be retried",
            ));
        }
        let kind = queue::KINDS
            .iter()
            .copied()
            .find(|kind| *kind == job.kind)
            .ok_or_else(|| crate::db::corrupt(()))?;
        let queued = self
            .enqueue(
                &mut tx,
                Enqueue {
                    repository: &job.repository,
                    kind,
                    branch: job.branch.as_deref(),
                    commit: job.commit.as_deref(),
                    force: job.force,
                    trigger: "retry",
                    requested_by,
                    run_after: now()?,
                    priority: match kind {
                        "probe" => 10,
                        "scan" => 20,
                        _ => 30,
                    },
                },
            )
            .await?;
        let view = self.view_job(&mut tx, &queued).await?;
        tx.commit().await?;
        self.queued();
        Ok(view)
    }

    pub async fn workers(&self) -> Result<Vec<WorkerView>, Error> {
        let mut tx = self.control.db().read(self.control.deadline()).await?;
        let rows = tx.all(&WORKERS, &[]).await?;
        tx.commit().await?;
        let now = now()?;
        let online_window =
            i64::try_from(self.config.lease_ttl.as_micros()).unwrap_or(i64::MAX) * 2;
        rows.into_iter()
            .map(|mut row| {
                let heartbeat = row.int(9)?;
                Ok(WorkerView {
                    worker_id: row.take_text(0)?,
                    owner: row.take_text(1)?,
                    hostname: row.take_text(2)?,
                    code_version: row.take_text(3)?,
                    capacity: row.int(4)?,
                    active_jobs: row.int(5)?,
                    ssh_public_keys: serde_json::from_str(row.text(6)?)
                        .map_err(crate::db::corrupt)?,
                    last_error_code: row.opt_text(7)?.map(str::to_owned),
                    online: now.saturating_sub(heartbeat) <= online_window,
                    started_at: time(row.int(8)?)?,
                    heartbeat_at: time(heartbeat)?,
                    last_lease_at: opt_time(row.opt_int(10)?)?,
                })
            })
            .collect()
    }
}

/// The managed grant of a repository and its owner tag.
fn grant_id(repository: &str) -> String {
    format!("indexing-{}", repository.to_ascii_lowercase())
}
fn managed_by(repository: &str) -> String {
    format!("repository:{repository}")
}

fn validate_filters(filters: &BranchFilters) -> Result<(), Error> {
    if filters.max == 0 || filters.max > 1000 {
        return Err(refused(
            "branches.max",
            "out_of_range",
            "Index between 1 and 1000 branches",
        ));
    }
    for pattern in filters.include.iter().chain(&filters.exclude) {
        if pattern.is_empty()
            || pattern.len() > 255
            || globset::Glob::new(pattern).is_err()
            || pattern.chars().any(char::is_control)
        {
            return Err(refused(
                "branches",
                "invalid_pattern",
                "A branch pattern is not valid",
            ));
        }
    }
    if filters.include.len() + filters.exclude.len() > 64 {
        return Err(refused(
            "branches",
            "too_many",
            "Use at most 64 branch patterns",
        ));
    }
    Ok(())
}
