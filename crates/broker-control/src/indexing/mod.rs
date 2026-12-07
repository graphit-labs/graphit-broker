//! Repository indexing: the Broker coordinates and Graphit Code workers index.
//!
//! The Broker holds registered repositories, a job queue in its database, branch state and
//! the `graphit-indexer` bot. It never runs Git. Workers lease jobs over HTTP, fetch with
//! their own SSH key, index with the daemon's pipeline and publish to the Hub with a per-job
//! token that is issued to the bot at lease time and revoked when the job ends.
//!
//! Leasing is a compare-and-set `UPDATE` that works on every engine: `attempts` is the
//! fencing token, `pending_key` coalesces queued jobs and `running_key` allows one leased
//! job per repository scan or per branch.
mod admin;
mod hooks;
mod provider_api;
mod queue;
pub mod repo_url;
mod tokens;
mod webhook;
pub mod wire;

pub use admin::{
    ApiTokenInput, ApiTokenView, BranchView, JobView, ProjectConfirmation, QueueView,
    RegisteredRepository, RepositoryInput, RepositoryOptions, RepositoryUpdate, RepositoryView,
    WebhookSecretView, WebhookView, WorkerJobView, WorkerView,
};
pub use queue::{CompleteOutcome, LeaseOutcome};
pub use webhook::{WebhookDelivery, WebhookOutcome};

use crate::{AdminGrantRoutes, Control, error::Error};
use broker_security::WebhookSecretProtector;
use sha2::{Digest, Sha256};
use std::{
    sync::{Arc, atomic::AtomicU32},
    time::Duration,
};
use tokio::sync::Notify;

/// Deployment settings for indexing; the server prepares them from `indexing:`.
pub struct IndexingConfig {
    /// The bot's local service identity and its subject.
    pub bot_username: String,
    /// Hosts a repository URL may name.
    pub allowed_hosts: Vec<String>,
    /// The Broker's public origin: webhook URLs and the publication endpoint.
    pub public_url: String,
    pub job_timeout: Duration,
    pub lease_ttl: Duration,
    pub max_attempts: u32,
    pub base_delay: Duration,
    pub max_delay: Duration,
    pub retain_snapshots: u32,
    /// How long a branch that was deleted or lost its marker keeps its snapshots.
    pub retire_grace: Duration,
    /// How long payloads of unpublished snapshots stay in storage before a `gc` job deletes
    /// them; installed contexts read payloads directly, so this protects them.
    pub payload_grace: Duration,
    /// Every pinned repository is scanned at least this often (lost webhooks).
    pub reconcile_interval: Duration,
    /// How long the previous webhook secret still verifies after a rotation.
    pub rotation_grace: Duration,
    /// Queued jobs above this are refused (coalescing still answers).
    pub max_queued_jobs: u64,
    /// Bad signatures allowed per repository per minute; three times this per sender.
    pub bad_signatures_per_minute: u32,
    pub webhook_debounce: Duration,
    pub min_scan_interval: Duration,
    /// Deliveries older than this are pruned.
    pub delivery_retention: Duration,
    /// Job tokens are issued for this local audience with these scopes, so the routes that
    /// accept them (storage credentials and the model services) admit them.
    pub token_audience: String,
    pub token_scopes: Vec<String>,
    pub routes: Arc<AdminGrantRoutes>,
}
broker_security::redacted!(IndexingConfig);

/// The indexing coordinator over one [`Control`]. Cheap to share in an `Arc`.
pub struct Indexing {
    control: Arc<Control>,
    config: IndexingConfig,
    secrets: WebhookSecretProtector,
    /// Wakes long-polling leases when a job is queued in this process.
    wake: Notify,
    /// Bad signatures in the current minute, per `repository:<id>` and `ip:<address>`.
    bad_signatures: moka::sync::Cache<String, Arc<AtomicU32>>,
    /// Calls the Git providers' APIs to manage webhooks; never follows redirects.
    http: reqwest::Client,
}
broker_security::redacted!(Indexing);

impl Indexing {
    /// Creates the bot identity when missing; it is system-protected and has no credential.
    pub async fn start(
        control: Arc<Control>,
        config: IndexingConfig,
        secrets: WebhookSecretProtector,
    ) -> Result<Self, Error> {
        if !crate::identity::safe_identity_segment(&config.bot_username, 128)
            || config.allowed_hosts.is_empty()
            || config.lease_ttl < Duration::from_secs(10)
            || config.job_timeout < config.lease_ttl
            || config.max_attempts == 0
            || config.token_audience.trim().is_empty()
            || config.max_queued_jobs == 0
            || config.bad_signatures_per_minute == 0
        {
            return Err(Error::configuration());
        }
        tokens::ensure_bot(&control, &config.bot_username).await?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| Error::configuration())?;
        Ok(Self {
            control,
            config,
            secrets,
            wake: Notify::new(),
            bad_signatures: moka::sync::Cache::builder()
                .max_capacity(10_000)
                .time_to_live(Duration::from_secs(60))
                .build(),
            http,
        })
    }
    pub fn config(&self) -> &IndexingConfig {
        &self.config
    }
    pub fn control(&self) -> &Arc<Control> {
        &self.control
    }
    /// The subject the bot's grants name: `local|<bot>`.
    pub fn bot_principal(&self) -> String {
        format!("local|{}", self.config.bot_username)
    }
    /// The webhook URL for `repository`.
    pub fn webhook_url(&self, repository: &str) -> String {
        format!(
            "{}/v1/indexing/webhooks/{repository}",
            self.config.public_url.trim_end_matches('/')
        )
    }
}

/// A new ULID from the wall clock and fresh randomness.
pub(crate) fn new_id() -> Result<String, Error> {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|_| Error::temporarily_unavailable())?;
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::clock())?
        .as_millis();
    let millis = u64::try_from(millis).map_err(|_| Error::clock())?;
    Ok(ulid::Ulid::from_parts(millis, u128::from_be_bytes(random)).to_string())
}
/// The lower-case hex SHA-256 of `value`.
pub(crate) fn sha256_hex(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}
/// `branch/<branch>`: each component the Hub accepts is kept, any other becomes
/// `x-<base32(sha256(component))[..16]>`; the real name travels in the `branch:` tag.
pub fn branch_artifact_id(branch: &str) -> String {
    let components: Vec<String> = branch
        .split('/')
        .map(|component| {
            if hub_name(component) {
                component.to_owned()
            } else {
                let digest = Sha256::digest(component.as_bytes());
                let encoded = data_encoding::BASE32_NOPAD
                    .encode(&digest)
                    .to_ascii_lowercase();
                format!("x-{}", &encoded[..16])
            }
        })
        .collect();
    format!("branch/{}", components.join("/"))
}
/// The Hub's artifact-name rule for one path component.
pub fn hub_name(value: &str) -> bool {
    if value.is_empty()
        || value.trim() != value
        || value.len() > 255
        || value.ends_with('.')
        || value
            .chars()
            .any(|c| c.is_control() || "/\\<>:\"|?*".contains(c))
    {
        return false;
    }
    let base = value.split('.').next().unwrap_or_default();
    let reserved = ["CON", "PRN", "AUX", "NUL"]
        .iter()
        .any(|r| base.eq_ignore_ascii_case(r))
        || (["COM", "LPT"]
            .iter()
            .any(|p| base.get(..3).is_some_and(|v| v.eq_ignore_ascii_case(p)))
            && matches!(
                base.get(3..),
                Some("1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
            ));
    !reserved
}
/// The first 12 hex digits of a commit.
pub(crate) fn sha12(commit: &str) -> &str {
    commit.get(..12).unwrap_or(commit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_artifact_ids_keep_valid_components_and_encode_the_rest() {
        assert_eq!(branch_artifact_id("main"), "branch/main");
        assert_eq!(
            branch_artifact_id("feature/login-v2"),
            "branch/feature/login-v2"
        );
        let encoded = branch_artifact_id("release/con");
        assert!(encoded.starts_with("branch/release/x-"), "{encoded}");
        assert_eq!(encoded.len(), "branch/release/x-".len() + 16);
        assert!(branch_artifact_id("fix.").starts_with("branch/x-"));
        assert!(branch_artifact_id("a|b").starts_with("branch/x-"));
        assert_ne!(branch_artifact_id("a|b"), branch_artifact_id("a<b"));
        assert_eq!(sha12("0123456789abcdef"), "0123456789ab");
        assert_eq!(new_id().unwrap().len(), 26);
        assert_eq!(sha256_hex("main").len(), 64);
    }
}
