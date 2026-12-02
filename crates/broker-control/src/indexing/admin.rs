//! Repository administration: registration, project pinning with its managed grant,
//! branches, jobs and workers.
use super::{
    Indexing, branch_artifact_id, hooks, new_id, provider_api,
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
    /// The provider API base, for self-hosted instances; derived from the host when absent.
    #[serde(default)]
    pub api_url: Option<String>,
    /// A provider API token for this repository only; the host's default applies otherwise.
    #[serde(default)]
    pub api_token: Option<String>,
    #[serde(default)]
    pub options: Option<RepositoryOptions>,
}
/// What workers do beyond parsing, per repository. All off by default.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryOptions {
    /// Run the Graphit SCIP indexers, only on workers with a sandbox.
    #[serde(default)]
    pub scip: bool,
    /// Check out submodules on the repository's own host.
    #[serde(default)]
    pub submodules: bool,
    /// Fetch without blobs, for very large repositories.
    #[serde(default)]
    pub partial_clone: bool,
}
/// `PUT /admin/api/v1/repositories/{id}`: absent members stay as they are; an empty
/// `api_url` clears it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryUpdate {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub branches: Option<BranchFilters>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub api_url: Option<String>,
    /// Changing `scip` or `submodules` rebuilds every indexed branch.
    #[serde(default)]
    pub options: Option<RepositoryOptions>,
}
/// `PUT /admin/api/v1/indexing/api-tokens/{host}` and `PUT …/repositories/{id}/api-token`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiTokenInput {
    pub token: String,
    #[serde(default)]
    pub api_url: Option<String>,
}
#[derive(Serialize)]
pub struct ApiTokenView {
    pub host: String,
    pub api_url: Option<String>,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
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
    /// `awaiting_probe`, `awaiting_confirmation`, `active`, `disabled` or `deleting` (its
    /// branches are being retired; the repository goes once their payloads are purged).
    pub status: &'static str,
    pub options: RepositoryOptions,
    /// When the deletion with retirement started (RFC 3339).
    pub deleting_since: Option<String>,
    pub project: Option<ProjectView>,
    pub default_branch: Option<String>,
    pub branches: BranchFilters,
    pub webhook_url: String,
    pub webhook: WebhookView,
    /// The newest probe: what the admin confirms.
    pub probe: Option<JobView>,
    pub created_at: String,
    pub updated_at: String,
}
/// The repository's webhook: managed through the provider API or set up by hand.
#[derive(Serialize)]
pub struct WebhookView {
    /// `active` (created through the API), `failed` (creation failed; retry) or `manual`.
    pub state: String,
    pub hook_id: Option<String>,
    pub error: Option<String>,
    /// Where the token comes from: `repository`, `host` or `none`.
    pub token: &'static str,
    /// The API base the Broker calls, when the provider's hooks can be managed.
    pub api_url: Option<String>,
    /// The repository's own API base, when an admin set one.
    pub api_url_override: Option<String>,
    /// The header the provider signs with.
    pub signature_header: &'static str,
    /// The previous secret still verifies until then (RFC 3339), after a rotation.
    pub previous_secret_expires_at: Option<String>,
}
#[derive(Serialize)]
pub struct WebhookSecretView {
    pub url: String,
    /// Shown once.
    pub secret: String,
    /// The header the sender signs with.
    pub signature_header: &'static str,
    /// GitLab only: the value for a signed webhook's signing token (`whsec_…`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_token: Option<String>,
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
/// A job a worker holds.
#[derive(Serialize)]
pub struct WorkerJobView {
    pub id: String,
    pub kind: String,
    pub repository_id: String,
    pub repository: String,
    pub branch: Option<String>,
    pub progress: Option<String>,
    pub started_at: Option<String>,
    pub lease_expires_at: Option<String>,
}
/// Queue counters for the workers panel.
#[derive(Serialize)]
pub struct QueueView {
    pub queued: i64,
    pub leased: i64,
    pub failed_24h: i64,
    pub max_queued_jobs: u64,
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
    /// Hosts the worker can reach; empty means every host.
    pub hosts: Vec<String>,
    /// `gvisor` or `rootless` when the worker runs SCIP in a sandbox.
    pub scip_sandbox: Option<String>,
    pub jobs: Vec<WorkerJobView>,
    pub online: bool,
    pub started_at: String,
    pub heartbeat_at: String,
    pub last_lease_at: Option<String>,
}

fn not_found() -> Error {
    Error::not_found("repository_not_found", "no such repository")
}
fn refuse_deleting(repository: &RepositoryView) -> Result<(), Error> {
    if repository.status == "deleting" {
        return Err(Error::conflict(
            "repository_deleting",
            "the repository is being deleted",
        ));
    }
    Ok(())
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
            "branch_include_json,branch_exclude_json,max_branches,enabled,created_at,updated_at,",
            "webhook_state,webhook_hook_id,webhook_error,api_url,api_token_ciphertext,",
            "webhook_previous_expires_at,scip_enabled,submodules,partial_clone,deleting_at ",
            "FROM indexing_repositories ",
            $where
        )
    };
}
static REPOSITORIES: Sql = Sql::new(repository_select!("ORDER BY name,id"));
static REPOSITORY: Sql = Sql::new(repository_select!("WHERE id=$1"));
static INSERT: Sql = Sql::new(
    "INSERT INTO indexing_repositories(id,name,url,host,provider,branch_include_json,\
     branch_exclude_json,max_branches,webhook_secret_ciphertext,scip_enabled,submodules,\
     partial_clone,enabled,revision,webhook_state,api_url,api_token_ciphertext,created_by,\
     created_at,updated_at) \
     VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$14,$15,$16,1,1,'manual',$10,$11,$12,$13,$13)",
);
static UPDATE: Sql = Sql::new(
    "UPDATE indexing_repositories SET name=$2,branch_include_json=$3,branch_exclude_json=$4,\
     max_branches=$5,enabled=$6,api_url=$7,scip_enabled=$9,submodules=$10,partial_clone=$11,\
     revision=revision+1,updated_at=$8 WHERE id=$1",
);
/// Starts a deletion with retirement: no more webhooks, scans or reconciles.
static DELETING: Sql = Sql::new(
    "UPDATE indexing_repositories SET deleting_at=$2,enabled=0,revision=revision+1,updated_at=$2 \
     WHERE id=$1",
);
static DROP_QUEUED: Sql = Sql::new(
    "UPDATE indexing_jobs SET state='cancelled',pending_key=NULL,finished_at=$2 \
     WHERE repository_id=$1 AND state='queued'",
);
static PUBLISHED_BRANCHES: Sql = Sql::new(
    "SELECT branch FROM indexing_branches WHERE repository_id=$1 \
     AND (ast_version IS NOT NULL OR knowledge_version IS NOT NULL) ORDER BY branch",
);
static INDEXED_BRANCHES: Sql = Sql::new(
    "SELECT branch,head_sha FROM indexing_branches WHERE repository_id=$1 \
     AND status='indexed' AND head_sha IS NOT NULL ORDER BY branch",
);
static DELETIONS: Sql =
    Sql::new("SELECT id FROM indexing_repositories WHERE deleting_at IS NOT NULL");
/// Work that keeps a deleting repository: running or queued jobs, published branches and
/// payloads still in their grace period.
static DELETION_WORK: Sql = Sql::new(
    "SELECT (SELECT COUNT(*) FROM indexing_jobs WHERE repository_id=$1 \
       AND state IN ('queued','leased')) \
     + (SELECT COUNT(*) FROM indexing_branches WHERE repository_id=$1 \
       AND (ast_version IS NOT NULL OR knowledge_version IS NOT NULL)) \
     + (SELECT COUNT(*) FROM indexing_unpublished WHERE repository_id=$1)",
);
static HOST_API: Sql = Sql::new("SELECT api_url FROM indexing_api_tokens WHERE host=$1");
static DELETE: Sql = Sql::new("DELETE FROM indexing_repositories WHERE id=$1");
static LIVE_JOBS: Sql =
    Sql::new("SELECT id FROM indexing_jobs WHERE repository_id=$1 AND state='leased'");
static PIN: Sql = Sql::new(
    "UPDATE indexing_repositories SET project_id=$2,project_name=$3,revision=revision+1,\
     updated_at=$4 WHERE id=$1",
);
/// The previous secret is assigned first: MySQL evaluates assignments left to right.
static SECRET: Sql = Sql::new(
    "UPDATE indexing_repositories SET \
     webhook_secret_previous_ciphertext=webhook_secret_ciphertext,\
     webhook_previous_expires_at=$3,webhook_secret_ciphertext=$2,\
     revision=revision+1,updated_at=$4 WHERE id=$1",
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
     ssh_public_keys_json,last_error_code,started_at,heartbeat_at,last_lease_at,scip_sandbox \
     FROM indexing_workers ORDER BY worker_id",
);
static WORKER_HOSTS: Sql =
    Sql::new("SELECT worker_id,host FROM indexing_worker_hosts ORDER BY worker_id,host");
static LEASED_JOBS: Sql = Sql::new(
    "SELECT j.id,j.kind,j.repository_id,r.name,j.branch,j.progress,j.started_at,\
     j.lease_expires_at,j.lease_owner FROM indexing_jobs j \
     JOIN indexing_repositories r ON r.id=j.repository_id WHERE j.state='leased' \
     ORDER BY j.started_at",
);
static COUNT_STATE: Sql = Sql::new("SELECT COUNT(*) FROM indexing_jobs WHERE state=$1");
static RECENT_FAILURES: Sql =
    Sql::new("SELECT COUNT(*) FROM indexing_jobs WHERE state='failed' AND finished_at>=$1");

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
        let host = row.text(3)?.to_owned();
        let provider = row.text(4)?.to_owned();
        let repo_api = row.opt_text(17)?.map(str::to_owned);
        let own_token = row.opt_text(18)?.is_some();
        let host_api = tx.one(&HOST_API, &[host.as_str().into()]).await?;
        let token = match (own_token, &host_api) {
            (true, _) => "repository",
            (false, Some(_)) => "host",
            (false, None) => "none",
        };
        let api_url = provider_api::managed(&provider)
            .then(|| {
                repo_api
                    .clone()
                    .or_else(|| {
                        host_api
                            .as_ref()
                            .and_then(|row| row.opt_text(0).ok().flatten().map(str::to_owned))
                    })
                    .or_else(|| provider_api::default_api_url(&provider, &host))
            })
            .flatten();
        let webhook = WebhookView {
            state: row.text(14)?.to_owned(),
            hook_id: row.opt_text(15)?.map(str::to_owned),
            error: row.opt_text(16)?.map(str::to_owned),
            token,
            api_url,
            api_url_override: repo_api,
            signature_header: signature_header(&provider),
            previous_secret_expires_at: opt_time(
                row.opt_int(19)?
                    .filter(|at| now().is_ok_and(|now| *at > now)),
            )?,
        };
        let probe = tx
            .one(&LATEST_PROBE, &[id.as_str().into()])
            .await?
            .map(|row| job_view(row, false))
            .transpose()?;
        let options = RepositoryOptions {
            scip: row.bool(20)?,
            submodules: row.bool(21)?,
            partial_clone: row.bool(22)?,
        };
        let deleting = row.opt_int(23)?;
        let status = match (&project, enabled) {
            _ if deleting.is_some() => "deleting",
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
            webhook,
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
            options,
            deleting_since: opt_time(deleting)?,
            created_at: time(row.int(12)?)?,
            updated_at: time(row.int(13)?)?,
            id,
        })
    }
    pub(super) async fn read_repository(
        &self,
        tx: &mut Tx,
        id: &str,
    ) -> Result<RepositoryView, Error> {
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
                "unsupported_scheme" => {
                    "Use an SSH or HTTPS URL: git@host:org/repo.git, ssh://… or https://…"
                }
                _ => "This is not a valid SSH or HTTPS repository URL",
            };
            refused("url", code, message)
        })?;
        let provider = match input.provider.as_deref().map(str::trim) {
            None | Some("") => repo_url::provider_for(&url.host),
            Some(provider) => repo_url::PROVIDERS
                .iter()
                .copied()
                .find(|p| *p == provider)
                .ok_or_else(|| {
                    refused(
                        "provider",
                        "unsupported",
                        "Choose github, gitlab, bitbucket_cloud, bitbucket_dc, gitea or generic",
                    )
                })?,
        };
        let api_url = hooks::api_url_field(input.api_url.as_deref())?;
        let branches = input.branches.clone().unwrap_or(BranchFilters {
            max: default_max_branches(),
            ..BranchFilters::default()
        });
        validate_filters(&branches)?;
        let options = input.options.unwrap_or_default();
        let id = new_id()?;
        let (secret, ciphertext) = self
            .secrets
            .generate(&id)
            .map_err(|_| Error::temporarily_unavailable())?;
        let token = match input.api_token.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(token) if hooks::valid_token(token) => Some(
                self.secrets
                    .seal_token(&hooks::repository_subject(&id), token)
                    .map_err(|_| Error::temporarily_unavailable())?,
            ),
            Some(_) => {
                return Err(refused(
                    "api_token",
                    "invalid",
                    "Enter the provider API token",
                ));
            }
        };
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
                api_url.as_deref().into(),
                token.as_deref().map(String::as_str).into(),
                requested_by.into(),
                now.into(),
                options.scip.into(),
                options.submodules.into(),
                options.partial_clone.into(),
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
        tx.commit().await?;
        self.queued();
        // With a provider token the webhook is created now; a provider error leaves it
        // `failed` with a retry, and the registration stands.
        self.install_webhook(&id).await?;
        let repository = self.repository(&id).await?;
        Ok(RegisteredRepository {
            webhook: secret_view(self.webhook_url(&id), &secret, provider),
            repository,
        })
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
    /// revokes the tokens of its running jobs. Its managed webhook is deleted through the
    /// provider API first; only that hook. Returns the outcome (`deleted` or `retiring`) and
    /// the webhook's: `deleted`, `manual` or `delete_failed` with the reason.
    ///
    /// Without `retire`, published snapshots stay in the Hub. With it, the repository stops
    /// (no webhooks, scans or reconciles), a `retire` job takes every indexed branch out of
    /// the catalogue, and the repository goes once their payloads are purged after
    /// `payload_grace`. A repository already being deleted is deleted at once.
    pub async fn delete_repository(
        &self,
        id: &str,
        retire: bool,
        requested_by: &str,
    ) -> Result<(&'static str, String, Option<String>), Error> {
        let repository = self.repository(id).await?;
        let (webhook, error) = self.remove_webhook(id).await?;
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        self.read_repository(&mut tx, id).await?;
        let now = now()?;
        if retire && repository.project.is_some() && repository.status != "deleting" {
            let branches = tx.all(&PUBLISHED_BRANCHES, &[id.into()]).await?;
            if !branches.is_empty() {
                tx.exec(&DELETING, &[id.into(), now.into()]).await?;
                tx.exec(&DROP_QUEUED, &[id.into(), now.into()]).await?;
                for row in branches {
                    self.enqueue(
                        &mut tx,
                        Enqueue {
                            repository: id,
                            kind: "retire",
                            branch: Some(row.text(0)?),
                            commit: None,
                            force: false,
                            trigger: "manual",
                            requested_by,
                            run_after: now,
                            priority: 45,
                        },
                    )
                    .await?;
                }
                tx.commit().await?;
                self.queued();
                return Ok(("retiring", webhook, error));
            }
        }
        self.remove_repository(&mut tx, id, now).await?;
        tx.commit().await?;
        Ok(("deleted", webhook, error))
    }
    /// The row, its managed grant and running jobs' tokens; the caller commits.
    async fn remove_repository(&self, tx: &mut Tx, id: &str, now: i64) -> Result<(), Error> {
        for row in tx.all(&LIVE_JOBS, &[id.into()]).await? {
            super::tokens::revoke(tx, row.text(0)?, now).await?;
        }
        write_managed(
            tx,
            &grant_id(id),
            None,
            &managed_by(id),
            &self.config.routes,
        )
        .await?;
        tx.exec(&DELETE, &[id.into()]).await?;
        Ok(())
    }
    /// Removes repositories whose deletion with retirement is done: no jobs left, no branch
    /// with snapshots and no payload waiting for collection. Safe on every replica.
    pub async fn finish_deletions(&self) -> Result<usize, Error> {
        let mut tx = self.control.db().read(self.control.deadline()).await?;
        let deleting = tx.all(&DELETIONS, &[]).await?;
        tx.commit().await?;
        let mut removed = 0;
        for row in deleting {
            let id = row.text(0)?;
            let mut tx = self.control.db().write(self.control.deadline()).await?;
            let open = tx
                .one(&DELETION_WORK, &[id.into()])
                .await?
                .map(|row| row.int(0))
                .transpose()?;
            if open == Some(0) {
                self.remove_repository(&mut tx, id, now()?).await?;
                removed += 1;
            }
            tx.commit().await?;
        }
        Ok(removed)
    }

    /// Edits the name, branch filters, enabled flag or API base. Changed filters queue a scan.
    pub async fn update_repository(
        &self,
        id: &str,
        input: &RepositoryUpdate,
        requested_by: &str,
    ) -> Result<RepositoryView, Error> {
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        let current = self.read_repository(&mut tx, id).await?;
        refuse_deleting(&current)?;
        let name = match input.name.as_deref().map(str::trim) {
            Some(name)
                if name.is_empty()
                    || name.chars().count() > 256
                    || name.chars().any(char::is_control) =>
            {
                return Err(refused(
                    "name",
                    "invalid",
                    "Enter a name of up to 256 characters",
                ));
            }
            Some(name) => name.to_owned(),
            None => current.name.clone(),
        };
        let branches = input.branches.clone().unwrap_or(current.branches.clone());
        validate_filters(&branches)?;
        let enabled = input.enabled.unwrap_or(current.status != "disabled");
        let api_url = match &input.api_url {
            Some(raw) => hooks::api_url_field(Some(raw))?,
            None => current.webhook.api_url_override.clone(),
        };
        let options = input.options.unwrap_or(current.options);
        let now = now()?;
        tx.exec(
            &UPDATE,
            &[
                id.into(),
                name.as_str().into(),
                serde_json::to_string(&branches.include)
                    .map_err(crate::db::corrupt)?
                    .into(),
                serde_json::to_string(&branches.exclude)
                    .map_err(crate::db::corrupt)?
                    .into(),
                i64::from(branches.max).into(),
                enabled.into(),
                api_url.as_deref().into(),
                now.into(),
                options.scip.into(),
                options.submodules.into(),
                options.partial_clone.into(),
            ],
        )
        .await?;
        // SCIP and submodules change what a snapshot holds: rebuild every indexed branch.
        let rebuild = enabled
            && current.project.is_some()
            && (options.scip != current.options.scip
                || options.submodules != current.options.submodules);
        if rebuild {
            for row in tx.all(&INDEXED_BRANCHES, &[id.into()]).await? {
                let branch = row.text(0)?.to_owned();
                let head = row.text(1)?.to_owned();
                self.enqueue(
                    &mut tx,
                    Enqueue {
                        repository: id,
                        kind: "index",
                        branch: Some(&branch),
                        commit: Some(&head),
                        force: true,
                        trigger: "manual",
                        requested_by,
                        run_after: now,
                        priority: if current.default_branch.as_deref() == Some(&branch) {
                            30
                        } else {
                            40
                        },
                    },
                )
                .await?;
            }
        }
        let changed = branches.include != current.branches.include
            || branches.exclude != current.branches.exclude
            || branches.max != current.branches.max
            || (enabled && current.status == "disabled");
        let scan = changed && enabled && current.project.is_some();
        if scan {
            self.queue_scan(&mut tx, id, "manual", requested_by, now)
                .await?;
        }
        let queued = scan || rebuild;
        let view = self.read_repository(&mut tx, id).await?;
        tx.commit().await?;
        if queued {
            self.queued();
        }
        Ok(view)
    }

    pub async fn probe(&self, id: &str, requested_by: &str) -> Result<JobView, Error> {
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        refuse_deleting(&self.read_repository(&mut tx, id).await?)?;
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
        refuse_deleting(&self.read_repository(&mut tx, id).await?)?;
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

    /// Replaces the webhook secret and returns the new one once. The previous secret still
    /// verifies for `rotation_grace`; a managed hook is recreated with the new secret.
    pub async fn rotate_secret(&self, id: &str) -> Result<WebhookSecretView, Error> {
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        let repository = self.read_repository(&mut tx, id).await?;
        let (secret, ciphertext) = self
            .secrets
            .generate(id)
            .map_err(|_| Error::temporarily_unavailable())?;
        let now = now()?;
        let grace = i64::try_from(self.config.rotation_grace.as_micros()).unwrap_or(i64::MAX);
        tx.exec(
            &SECRET,
            &[
                id.into(),
                ciphertext.as_str().into(),
                now.saturating_add(grace).into(),
                now.into(),
            ],
        )
        .await?;
        tx.commit().await?;
        if self.hook_managed(id).await? {
            self.install_webhook(id).await?;
        }
        Ok(secret_view(
            self.webhook_url(id),
            &secret,
            &repository.provider,
        ))
    }

    /// Queues retention for one branch.
    pub async fn prune(&self, id: &str, hash: &str, requested_by: &str) -> Result<JobView, Error> {
        let mut tx = self.control.db().write(self.control.deadline()).await?;
        let repository = self.read_repository(&mut tx, id).await?;
        refuse_deleting(&repository)?;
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
        let job = self
            .queue_branch_job(
                &mut tx,
                id,
                "prune",
                &name,
                ("manual", requested_by),
                now()?,
            )
            .await?;
        let view = self.view_job(&mut tx, &job).await?;
        tx.commit().await?;
        self.queued();
        Ok(view)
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
        refuse_deleting(&repository)?;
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
        refuse_deleting(&repository)?;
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
        let priority = match kind {
            "probe" => 10,
            "scan" => 20,
            "index" => 30,
            "gc" => 60,
            _ => 45,
        };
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
                    priority,
                },
            )
            .await?;
        let view = self.view_job(&mut tx, &queued).await?;
        tx.commit().await?;
        self.queued();
        Ok(view)
    }

    /// Workers with the jobs they hold, and the queue's counters.
    pub async fn workers(&self) -> Result<(Vec<WorkerView>, QueueView), Error> {
        let now = now()?;
        let mut tx = self.control.db().read(self.control.deadline()).await?;
        let rows = tx.all(&WORKERS, &[]).await?;
        let mut hosts: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        for row in tx.all(&WORKER_HOSTS, &[]).await? {
            hosts
                .entry(row.text(0)?.to_owned())
                .or_default()
                .push(row.text(1)?.to_owned());
        }
        let leased = tx.all(&LEASED_JOBS, &[]).await?;
        let count = |row: Option<Row>| -> Result<i64, Error> {
            row.map(|row| row.int(0))
                .transpose()
                .map(|n| n.unwrap_or(0))
        };
        let queue = QueueView {
            queued: count(tx.one(&COUNT_STATE, &["queued".into()]).await?)?,
            leased: count(tx.one(&COUNT_STATE, &["leased".into()]).await?)?,
            failed_24h: count(
                tx.one(
                    &RECENT_FAILURES,
                    &[now.saturating_sub(86_400_000_000).into()],
                )
                .await?,
            )?,
            max_queued_jobs: self.config.max_queued_jobs,
        };
        tx.commit().await?;
        let mut held: std::collections::BTreeMap<String, Vec<WorkerJobView>> =
            std::collections::BTreeMap::new();
        for mut row in leased {
            let owner = row.opt_text(8)?.map(str::to_owned).unwrap_or_default();
            held.entry(owner).or_default().push(WorkerJobView {
                id: row.take_text(0)?,
                kind: row.take_text(1)?,
                repository_id: row.take_text(2)?,
                repository: row.take_text(3)?,
                branch: row.opt_text(4)?.map(str::to_owned),
                progress: row.opt_text(5)?.map(str::to_owned),
                started_at: opt_time(row.opt_int(6)?)?,
                lease_expires_at: opt_time(row.opt_int(7)?)?,
            });
        }
        let online_window = i64::try_from(self.online_window().as_micros()).unwrap_or(i64::MAX);
        let workers = rows
            .into_iter()
            .map(|mut row| {
                let heartbeat = row.int(9)?;
                let id = row.take_text(0)?;
                Ok(WorkerView {
                    hosts: hosts.remove(&id).unwrap_or_default(),
                    scip_sandbox: row.opt_text(11)?.map(str::to_owned),
                    jobs: held.remove(&id).unwrap_or_default(),
                    worker_id: id,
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
            .collect::<Result<Vec<_>, Error>>()?;
        Ok((workers, queue))
    }
}

/// The header each provider signs with.
fn signature_header(provider: &str) -> &'static str {
    match provider {
        "github" => "X-Hub-Signature-256",
        "gitlab" => "webhook-signature",
        "bitbucket_cloud" | "bitbucket_dc" => "X-Hub-Signature",
        "gitea" => "X-Gitea-Signature",
        _ => "X-Graphit-Signature-256",
    }
}
fn secret_view(
    url: String,
    secret: &broker_security::WebhookSecret,
    provider: &str,
) -> WebhookSecretView {
    WebhookSecretView {
        url,
        secret: secret.expose().to_owned(),
        signature_header: signature_header(provider),
        signing_token: (provider == "gitlab").then(|| secret.gitlab_signing_token()),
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
