//! Repository indexing on every database engine: compare-and-set leasing, fencing,
//! coalescing, the scan diff, job tokens, the reaper and webhooks.
use broker_control::{
    Accept, AdminGrantRoutes, Capability, Indexing, IndexingConfig, Module, Principal,
    StorageScope,
    indexing::{
        LeaseOutcome, ProjectConfirmation, RepositoryInput, RepositoryOptions, RepositoryUpdate,
        WebhookDelivery, WebhookOutcome,
        wire::{CompleteRequest, HeartbeatRequest, LeaseRequest, LeasedJob, WorkerRegistration},
    },
};
use broker_security::WebhookSecretProtector;
use broker_test_support::{
    backend::Backend,
    backend_test,
    control::{Fixture, LOCAL_AUDIENCE, rule, subject},
};
use serde_json::json;
use std::{sync::Arc, time::Duration};
use zeroize::Zeroizing;

backend_test!(
    one_worker_wins_each_lease_and_attempts_fence_it,
    a_scan_queues_index_jobs_and_job_tokens_publish_as_the_bot,
    one_writer_per_branch_and_the_reaper_requeues_expired_leases,
    signed_webhooks_queue_one_coalesced_scan,
    every_provider_verifies_and_rotation_keeps_a_grace_window,
    webhooks_are_managed_through_the_provider_api,
    retire_prune_reconcile_and_upgrades_follow_the_branches,
    workers_lease_only_reachable_hosts_and_the_queue_is_capped,
    leases_filter_in_sql_so_reachable_jobs_never_starve,
    scip_repositories_need_a_sandbox_and_options_rebuild_branches,
    older_indexers_wait_while_a_newer_one_is_online,
    unpublished_payloads_are_collected_after_their_grace,
    deleting_with_retirement_retires_every_branch_then_goes,
);

const PROJECT: &str = "01J9ZQ6M3V8Y5G2K7T4R1N0P9A";
const SHA_A: &str = "aaaaaaaaaaaa1111111111111111111111111111";
const SHA_B: &str = "bbbbbbbbbbbb2222222222222222222222222222";
const PEPPER: [u8; 32] = [9; 32];

fn protector() -> WebhookSecretProtector {
    WebhookSecretProtector::new(Zeroizing::new(PEPPER.to_vec().into_boxed_slice())).unwrap()
}
async fn indexing(f: &Fixture) -> Indexing {
    indexing_with(f, |_| {}).await
}
async fn indexing_with(f: &Fixture, edit: impl FnOnce(&mut IndexingConfig)) -> Indexing {
    let mut config = IndexingConfig {
        bot_username: "graphit-indexer".into(),
        allowed_hosts: [
            "github.com",
            "git.example.com",
            "gitlab.com",
            "bitbucket.org",
            "bb.example.com",
            "codeberg.org",
        ]
        .map(String::from)
        .to_vec(),
        public_url: "https://broker.test".into(),
        job_timeout: Duration::from_secs(3600),
        lease_ttl: Duration::from_secs(60),
        max_attempts: 3,
        base_delay: Duration::from_secs(30),
        max_delay: Duration::from_secs(600),
        retain_snapshots: 3,
        retire_grace: Duration::ZERO,
        payload_grace: Duration::from_secs(30 * 86400),
        reconcile_interval: Duration::from_secs(3600),
        rotation_grace: Duration::from_secs(3600),
        max_queued_jobs: 1000,
        bad_signatures_per_minute: 5,
        webhook_debounce: Duration::ZERO,
        min_scan_interval: Duration::ZERO,
        delivery_retention: Duration::from_secs(86400),
        token_audience: LOCAL_AUDIENCE.into(),
        token_scopes: Vec::new(),
        routes: Arc::new(AdminGrantRoutes::new(["primary".to_owned()], "primary".into()).unwrap()),
    };
    edit(&mut config);
    Indexing::start(f.control.clone(), config, protector())
        .await
        .unwrap()
}
/// A service identity `name` holding `indexing:work`, registered as worker `name`.
async fn worker(f: &Fixture, indexing: &Indexing, name: &str) -> Principal {
    worker_on(f, indexing, name, "1.0.0", &[]).await
}
async fn worker_on(
    f: &Fixture,
    indexing: &Indexing,
    name: &str,
    version: &str,
    hosts: &[&str],
) -> Principal {
    worker_with(f, indexing, name, version, hosts, None).await
}
async fn worker_with(
    f: &Fixture,
    indexing: &Indexing,
    name: &str,
    version: &str,
    hosts: &[&str],
    sandbox: Option<&str>,
) -> Principal {
    f.user(name, "service", &[]).await;
    let raw = format!("gb_sc_{name}");
    f.bearer(&raw, name, LOCAL_AUDIENCE, &[], Duration::from_secs(600))
        .await;
    let principal = f.local(&raw, &[]).await.unwrap();
    indexing
        .register_worker(
            &principal,
            name,
            &WorkerRegistration {
                hostname: format!("{name}.local"),
                code_version: version.into(),
                capacity: 1,
                active_jobs: 0,
                ssh_public_keys: Vec::new(),
                last_error_code: None,
                hosts: hosts.iter().map(|h| (*h).to_owned()).collect(),
                scip_sandbox: sandbox.map(str::to_owned),
            },
        )
        .await
        .unwrap();
    principal
}
async fn workers(f: &Fixture, indexing: &Indexing, names: &[&str]) -> Vec<Principal> {
    let principals = names
        .iter()
        .map(|name| format!("local|{}", subject(name)))
        .collect::<Vec<_>>();
    let rules: Vec<_> = principals
        .iter()
        .enumerate()
        .map(|(i, p)| rule(&format!("w{i}"), "subject", p, &["indexing:work"], &["*"]))
        .collect();
    f.grants(&rules).await;
    let mut out = Vec::new();
    for name in names {
        out.push(worker(f, indexing, name).await);
    }
    out
}
/// Grants `indexing:work` to the service identities `names` without registering them.
async fn grant_workers(f: &Fixture, names: &[&str]) {
    let rules: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            rule(
                &format!("w{i}"),
                "subject",
                &format!("local|{}", subject(name)),
                &["indexing:work"],
                &["*"],
            )
        })
        .collect();
    f.grants(&rules).await;
}
fn request(worker: &str) -> LeaseRequest {
    LeaseRequest {
        worker_id: worker.into(),
        kinds: vec!["probe".into(), "scan".into(), "index".into()],
        wait_ms: 0,
    }
}
async fn lease_any(indexing: &Indexing, principal: &Principal, worker: &str) -> Option<LeasedJob> {
    let mut request = request(worker);
    request
        .kinds
        .extend(["retire".into(), "prune".into(), "gc".into()]);
    match indexing.lease(principal, &request).await.unwrap() {
        LeaseOutcome::Job(job) => Some(*job),
        LeaseOutcome::Empty => None,
    }
}
async fn lease(indexing: &Indexing, principal: &Principal, worker: &str) -> Option<LeasedJob> {
    match indexing.lease(principal, &request(worker)).await.unwrap() {
        LeaseOutcome::Job(job) => Some(*job),
        LeaseOutcome::Empty => None,
    }
}
fn done(worker: &str, job: &LeasedJob, result: serde_json::Value) -> CompleteRequest {
    CompleteRequest {
        worker_id: worker.into(),
        attempt: job.job.attempt,
        outcome: "succeeded".into(),
        error_code: None,
        error_message: None,
        log_tail: Some("ok".into()),
        result: Some(result),
    }
}
async fn register(indexing: &Indexing) -> String {
    let registered = indexing
        .register(
            &RepositoryInput {
                name: "Demo".into(),
                url: "git@github.com:org/demo.git".into(),
                provider: None,
                branches: None,
                api_url: None,
                api_token: None,
                options: None,
            },
            "local|admin",
        )
        .await
        .unwrap();
    assert_eq!(registered.repository.status, "awaiting_probe");
    assert_eq!(registered.repository.provider, "github");
    assert!(registered.webhook.url.ends_with(&registered.repository.id));
    registered.repository.id
}
/// Registers, probes and pins the project: the repository is then active with a scan queued.
async fn active(f: &Fixture, indexing: &Indexing, principal: &Principal, worker: &str) -> String {
    let id = register(indexing).await;
    let probe = lease(indexing, principal, worker).await.unwrap();
    assert_eq!(probe.job.kind, "probe");
    assert!(probe.token.is_none());
    indexing
        .complete(
            principal,
            &probe.job.id,
            &done(
                worker,
                &probe,
                json!({"default_branch":"main","marker":{"id":PROJECT,"name":"demo","ephemeral":false}}),
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        indexing.repository(&id).await.unwrap().status,
        "awaiting_confirmation"
    );
    let repository = indexing
        .confirm_project(
            &id,
            &ProjectConfirmation {
                id: PROJECT.into(),
                name: "demo".into(),
            },
            "local|admin",
        )
        .await
        .unwrap();
    assert_eq!(repository.status, "active");
    assert_eq!(repository.default_branch.as_deref(), Some("main"));
    let _ = f;
    id
}
fn scan_result(main: &str) -> serde_json::Value {
    json!({"default_branch":"main","branches":[
        {"name":"main","sha":main,"marker":{"id":PROJECT,"ephemeral":false}},
        {"name":"feature/x","sha":SHA_B,"marker":{"id":PROJECT,"ephemeral":false}},
        {"name":"scratch","sha":SHA_B,"marker":{"id":PROJECT,"ephemeral":true}},
        {"name":"other","sha":SHA_B,"marker":{"id":"01J9ZQ6M3V8Y5G2K7T4R1N0P9B","ephemeral":false}},
        {"name":"plain","sha":SHA_B,"marker":null}
    ]})
}
async fn token_principal(f: &Fixture, token: &str, indexing_job: bool) -> Option<Principal> {
    let accept = Accept {
        native: false,
        local: Some(LOCAL_AUDIENCE.into()),
        upstream: false,
        scopes: Vec::new(),
        indexing_job,
    };
    f.control.authenticate(token, &accept).await.ok()
}

async fn one_worker_wins_each_lease_and_attempts_fence_it(backend: Backend) {
    let f = Fixture::new(backend).await;
    let indexing = Arc::new(indexing(&f).await);
    let principals = workers(&f, &indexing, &["one", "two"]).await;
    register(&indexing).await;
    // Both poll at once; exactly one leases the probe.
    let (a, b) = tokio::join!(
        lease(&indexing, &principals[0], "one"),
        lease(&indexing, &principals[1], "two")
    );
    let (job, owner, principal) = match (a, b) {
        (Some(job), None) => (job, "one", &principals[0]),
        (None, Some(job)) => (job, "two", &principals[1]),
        other => panic!(
            "expected one lease, got {:?}",
            (other.0.is_some(), other.1.is_some())
        ),
    };
    assert_eq!((job.job.kind.as_str(), job.job.attempt), ("probe", 1));
    // A stale attempt or another worker is fenced off.
    let stale = HeartbeatRequest {
        worker_id: owner.into(),
        attempt: 2,
        progress: None,
    };
    let error = indexing
        .heartbeat(principal, &job.job.id, &stale)
        .await
        .unwrap_err();
    assert_eq!(error.code, "lease_lost");
    let other = if owner == "one" { "two" } else { "one" };
    let other_principal = if owner == "one" {
        &principals[1]
    } else {
        &principals[0]
    };
    let error = indexing
        .heartbeat(
            other_principal,
            &job.job.id,
            &HeartbeatRequest {
                worker_id: other.into(),
                attempt: 1,
                progress: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, "lease_lost");
    // A worker ID belongs to the credential that registered it.
    let error = indexing
        .heartbeat(
            other_principal,
            &job.job.id,
            &HeartbeatRequest {
                worker_id: owner.into(),
                attempt: 1,
                progress: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, "forbidden");
    let beat = indexing
        .heartbeat(
            principal,
            &job.job.id,
            &HeartbeatRequest {
                worker_id: owner.into(),
                attempt: 1,
                progress: Some("fetching".into()),
            },
        )
        .await
        .unwrap();
    assert!(!beat.lease_expires_at.is_empty());
    // A transient failure retries later; the job is not runnable yet.
    let mut failed = done(owner, &job, json!(null));
    failed.outcome = "failed".into();
    failed.result = None;
    failed.error_code = Some("fetch_failed".into());
    assert_eq!(
        indexing
            .complete(principal, &job.job.id, &failed)
            .await
            .unwrap(),
        broker_control::indexing::CompleteOutcome::Retrying
    );
    assert!(lease(&indexing, principal, owner).await.is_none());
    // Completing twice is refused: the lease is gone.
    let error = indexing
        .complete(principal, &job.job.id, &failed)
        .await
        .unwrap_err();
    assert_eq!(error.code, "lease_lost");
    // Without `indexing:work` nothing is leased.
    f.grants(&[]).await;
    let error = indexing
        .lease(principal, &request(owner))
        .await
        .err()
        .unwrap();
    assert_eq!(error.code, "forbidden");
}

async fn a_scan_queues_index_jobs_and_job_tokens_publish_as_the_bot(backend: Backend) {
    let f = Fixture::new(backend).await;
    let indexing = indexing(&f).await;
    let principal = workers(&f, &indexing, &["one"]).await.remove(0);
    let id = active(&f, &indexing, &principal, "one").await;
    let scan = lease(&indexing, &principal, "one").await.unwrap();
    assert_eq!(scan.job.kind, "scan");
    indexing
        .complete(
            &principal,
            &scan.job.id,
            &done("one", &scan, scan_result(SHA_A)),
        )
        .await
        .unwrap();
    let branches = indexing.branches(&id).await.unwrap();
    let status = |name: &str| {
        branches
            .iter()
            .find(|b| b.name == name)
            .map(|b| b.status.clone())
            .unwrap()
    };
    assert_eq!(status("main"), "pending");
    assert_eq!(status("feature/x"), "pending");
    assert_eq!(status("scratch"), "ephemeral");
    assert_eq!(status("other"), "project_mismatch");
    assert_eq!(status("plain"), "no_marker");
    // The default branch is indexed first, with a job token for the bot.
    let job = lease(&indexing, &principal, "one").await.unwrap();
    assert_eq!(
        (
            job.job.kind.as_str(),
            job.branch.as_deref(),
            job.commit.as_deref()
        ),
        ("index", Some("main"), Some(SHA_A))
    );
    let publication = job.publication.clone().unwrap();
    assert_eq!(publication.artifact_id, "branch/main");
    assert_eq!(publication.version, "aaaaaaaaaaaa");
    assert_eq!(publication.author, "graphit-indexer");
    assert!(publication.tags.contains(&format!("commit:{SHA_A}")));
    assert!(job.project.as_ref().unwrap().is_default_branch);
    let token = job.token.clone().unwrap();
    assert!(token.starts_with("gb_ij_"));
    // Only routes that opt in accept the token; there it is the bot under its managed grant.
    assert!(token_principal(&f, &token, false).await.is_none());
    let bot = token_principal(&f, &token, true).await.unwrap();
    // The bot is a service identity: a job daemon signs in with the token like a service.
    assert!(bot.is_service());
    assert_eq!(bot.canonical_subject(), "local|graphit-indexer");
    let hub = StorageScope::project(PROJECT, Module::Hub).unwrap();
    f.control
        .authorize(&bot, None, Capability::Storage(hub))
        .await
        .unwrap();
    let elsewhere = StorageScope::project("01J9ZQ6M3V8Y5G2K7T4R1N0P9B", Module::Hub).unwrap();
    assert!(
        f.control
            .authorize(&bot, None, Capability::Storage(elsewhere))
            .await
            .is_err()
    );
    let published = json!({"branch_status":"indexed","embeddings":"none","publications":[
        {"type":"knowledge","id":"branch/main","version":"aaaaaaaaaaaa","status":"published"},
        {"type":"ast","id":"branch/main","version":"aaaaaaaaaaaa","status":"published"}]});
    indexing
        .complete(
            &principal,
            &job.job.id,
            &done("one", &job, published.clone()),
        )
        .await
        .unwrap();
    // Completion revokes the token.
    assert!(token_principal(&f, &token, true).await.is_none());
    let main = indexing
        .branches(&id)
        .await
        .unwrap()
        .into_iter()
        .find(|b| b.name == "main")
        .unwrap();
    assert_eq!(main.status, "indexed");
    assert_eq!(main.indexed_sha.as_deref(), Some(SHA_A));
    assert_eq!(main.knowledge_version.as_deref(), Some("aaaaaaaaaaaa"));
    // The second branch, then nothing.
    let feature = lease(&indexing, &principal, "one").await.unwrap();
    assert_eq!(feature.branch.as_deref(), Some("feature/x"));
    assert_eq!(
        feature.publication.as_ref().unwrap().artifact_id,
        "branch/feature/x"
    );
    assert!(!feature.project.as_ref().unwrap().is_default_branch);
    // The branch moved while indexing: superseding queues a rescan, which finds new heads.
    let mut superseded = done("one", &feature, json!(null));
    superseded.outcome = "superseded".into();
    superseded.result = None;
    indexing
        .complete(&principal, &feature.job.id, &superseded)
        .await
        .unwrap();
    let rescan = lease(&indexing, &principal, "one").await.unwrap();
    assert_eq!(rescan.job.kind, "scan");
    indexing
        .complete(
            &principal,
            &rescan.job.id,
            &done("one", &rescan, scan_result(SHA_B)),
        )
        .await
        .unwrap();
    let mut kinds = Vec::new();
    while let Some(job) = lease(&indexing, &principal, "one").await {
        kinds.push((job.branch.clone().unwrap(), job.commit.clone().unwrap()));
        let mut failed = done("one", &job, json!(null));
        failed.outcome = "failed".into();
        failed.result = None;
        failed.error_code = Some("git_auth_failed".into());
        indexing
            .complete(&principal, &job.job.id, &failed)
            .await
            .unwrap();
    }
    kinds.sort();
    assert_eq!(
        kinds,
        [
            ("feature/x".to_owned(), SHA_B.to_owned()),
            ("main".to_owned(), SHA_B.to_owned())
        ]
    );
    // Permanent errors fail at once and mark the branch.
    let main = indexing
        .branches(&id)
        .await
        .unwrap()
        .into_iter()
        .find(|b| b.name == "main")
        .unwrap();
    assert_eq!(main.status, "failed");
    // A managed grant is read-only to administrators and goes with the repository.
    let grants = f.control.grants().await.unwrap();
    let managed: Vec<_> = grants
        .rules()
        .iter()
        .filter(|r| r.managed_by().is_some())
        .collect();
    assert_eq!(managed.len(), 1);
    assert_eq!(managed[0].projects(), [PROJECT]);
    indexing
        .delete_repository(&id, false, "local|admin")
        .await
        .unwrap();
    assert!(
        f.control
            .grants()
            .await
            .unwrap()
            .rules()
            .iter()
            .all(|r| r.managed_by().is_none())
    );
}

async fn one_writer_per_branch_and_the_reaper_requeues_expired_leases(backend: Backend) {
    let f = Fixture::new(backend).await;
    let indexing = indexing(&f).await;
    let principal = workers(&f, &indexing, &["one"]).await.remove(0);
    let id = active(&f, &indexing, &principal, "one").await;
    let scan = lease(&indexing, &principal, "one").await.unwrap();
    let only_main = json!({"default_branch":"main","branches":[
        {"name":"main","sha":SHA_A,"marker":{"id":PROJECT,"ephemeral":false}}]});
    indexing
        .complete(&principal, &scan.job.id, &done("one", &scan, only_main))
        .await
        .unwrap();
    let first = lease(&indexing, &principal, "one").await.unwrap();
    let token = first.token.clone().unwrap();
    // A forced rebuild of the same branch queues, but cannot run beside the leased job.
    let hash = indexing
        .branches(&id)
        .await
        .unwrap()
        .into_iter()
        .find(|b| b.name == "main")
        .unwrap()
        .hash;
    let queued = indexing
        .reindex(&id, &hash, true, "local|admin")
        .await
        .unwrap();
    assert_eq!(queued.state, "queued");
    assert!(lease(&indexing, &principal, "one").await.is_none());
    // The lease expires: the reaper requeues the job with a backoff and revokes its token.
    f.exec(
        "UPDATE indexing_jobs SET lease_expires_at=1 WHERE id=$1",
        &[first.job.id.as_str().into()],
    )
    .await;
    assert_eq!(indexing.reap().await.unwrap(), 1);
    assert!(token_principal(&f, &token, true).await.is_none());
    let reaped = indexing.job(&first.job.id).await.unwrap();
    // The forced rebuild was already queued for this branch, so the expired one yields.
    assert_eq!(reaped.state, "superseded");
    assert_eq!(reaped.error_code.as_deref(), Some("lease_expired"));
    let rebuild = lease(&indexing, &principal, "one").await.unwrap();
    assert_eq!(rebuild.job.id, queued.id);
    assert_eq!(
        rebuild.publication.as_ref().unwrap().version,
        "aaaaaaaaaaaa"
    );
    // Expired again, with no rival queued: requeued for later, attempts kept.
    f.exec(
        "UPDATE indexing_jobs SET lease_expires_at=1 WHERE id=$1",
        &[rebuild.job.id.as_str().into()],
    )
    .await;
    assert_eq!(indexing.reap().await.unwrap(), 1);
    let requeued = indexing.job(&rebuild.job.id).await.unwrap();
    assert_eq!((requeued.state.as_str(), requeued.attempts), ("queued", 1));
    assert!(lease(&indexing, &principal, "one").await.is_none());
    // Cancelling a queued job takes it out of the queue.
    let cancelled = indexing.cancel_job(&rebuild.job.id).await.unwrap();
    assert_eq!(cancelled.state, "cancelled");
}

async fn signed_webhooks_queue_one_coalesced_scan(backend: Backend) {
    let f = Fixture::new(backend).await;
    let indexing = indexing(&f).await;
    let principal = workers(&f, &indexing, &["one"]).await.remove(0);
    let registered = indexing
        .register(
            &RepositoryInput {
                name: "Demo".into(),
                url: "git@github.com:org/demo.git".into(),
                provider: None,
                branches: None,
                api_url: None,
                api_token: None,
                options: None,
            },
            "local|admin",
        )
        .await
        .unwrap();
    let id = registered.repository.id.clone();
    let secret = broker_test_support_secret(&registered.webhook.secret);
    let deliver =
        |event: &'static str, delivery: &'static str, body: &'static [u8], sig: String| {
            let indexing = &indexing;
            let id = id.clone();
            async move {
                let header = move |name: &str| match name {
                    "x-github-event" => Some(event.to_owned()),
                    "x-github-delivery" => Some(delivery.to_owned()),
                    "x-hub-signature-256" => Some(sig.clone()),
                    _ => None,
                };
                indexing
                    .webhook(WebhookDelivery {
                        repository: &id,
                        peer: None,
                        header: &header,
                        body,
                    })
                    .await
            }
        };
    let push: &[u8] = br#"{"ref":"refs/heads/main","after":"x"}"#;
    // Bad signatures are refused before anything else.
    let error = deliver("push", "d0", push, "sha256=00".into())
        .await
        .unwrap_err();
    assert_eq!(error.code, "invalid_signature");
    // Before the project is pinned a valid push is recorded but queues nothing.
    assert_eq!(
        deliver("push", "d1", push, secret.sign(push))
            .await
            .unwrap(),
        WebhookOutcome::Ignored
    );
    let probe = lease(&indexing, &principal, "one").await.unwrap();
    indexing
        .complete(
            &principal,
            &probe.job.id,
            &done(
                "one",
                &probe,
                json!({"default_branch":"main","marker":null}),
            ),
        )
        .await
        .unwrap();
    indexing
        .confirm_project(
            &id,
            &ProjectConfirmation {
                id: PROJECT.into(),
                name: "demo".into(),
            },
            "local|admin",
        )
        .await
        .unwrap();
    assert_eq!(
        deliver("ping", "d2", b"{}", secret.sign(b"{}"))
            .await
            .unwrap(),
        WebhookOutcome::Ignored
    );
    assert_eq!(
        deliver("push", "d3", push, secret.sign(push))
            .await
            .unwrap(),
        WebhookOutcome::Queued
    );
    assert_eq!(
        deliver("push", "d3", push, secret.sign(push))
            .await
            .unwrap(),
        WebhookOutcome::Duplicate
    );
    let tag: &[u8] = br#"{"ref":"refs/tags/v1"}"#;
    assert_eq!(
        deliver("push", "d4", tag, secret.sign(tag)).await.unwrap(),
        WebhookOutcome::Ignored
    );
    assert_eq!(
        deliver("push", "d5", push, secret.sign(push))
            .await
            .unwrap(),
        WebhookOutcome::Queued
    );
    // Confirmation and both pushes coalesce into one queued scan.
    let jobs = indexing.jobs(Some(&id), 50).await.unwrap();
    let scans: Vec<_> = jobs
        .iter()
        .filter(|j| j.kind == "scan" && j.state == "queued")
        .collect();
    assert_eq!(scans.len(), 1);
    // After rotation the old secret still verifies during the grace window.
    let rotated = indexing.rotate_secret(&id).await.unwrap();
    assert_eq!(
        deliver("push", "d6", push, secret.sign(push))
            .await
            .unwrap(),
        WebhookOutcome::Queued
    );
    let fresh = broker_test_support_secret(&rotated.secret);
    assert_eq!(
        deliver("push", "d7", push, fresh.sign(push)).await.unwrap(),
        WebhookOutcome::Queued
    );
}

/// Signs as a sender holding the plaintext secret would.
struct Signer(String);
impl Signer {
    fn sign(&self, body: &[u8]) -> String {
        use hmac::{Hmac, Mac};
        let mut mac =
            <Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(self.0.as_bytes()).unwrap();
        mac.update(body);
        format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
    }
}
fn broker_test_support_secret(secret: &str) -> Signer {
    Signer(secret.to_owned())
}

/// Registers `url` as `provider` and pins it to `project` through a probe `worker` runs.
async fn pinned(
    indexing: &Indexing,
    principal: &Principal,
    worker: &str,
    url: &str,
    provider: Option<&str>,
    project: &str,
) -> (String, String) {
    let registered = indexing
        .register(
            &RepositoryInput {
                name: url.into(),
                url: url.into(),
                provider: provider.map(str::to_owned),
                branches: None,
                api_url: None,
                api_token: None,
                options: None,
            },
            "local|admin",
        )
        .await
        .unwrap();
    let id = registered.repository.id.clone();
    let probe = lease(indexing, principal, worker).await.unwrap();
    assert_eq!(
        (probe.job.kind.as_str(), probe.repository.id.as_str()),
        ("probe", id.as_str())
    );
    indexing
        .complete(
            principal,
            &probe.job.id,
            &done(
                worker,
                &probe,
                json!({"default_branch":"main","marker":null}),
            ),
        )
        .await
        .unwrap();
    indexing
        .confirm_project(
            &id,
            &ProjectConfirmation {
                id: project.into(),
                name: "demo".into(),
            },
            "local|admin",
        )
        .await
        .unwrap();
    (id, registered.webhook.secret)
}
async fn deliver(
    indexing: &Indexing,
    id: &str,
    headers: Vec<(&'static str, String)>,
    body: &[u8],
) -> Result<WebhookOutcome, broker_control::Error> {
    let header = move |name: &str| {
        headers
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value.clone())
    };
    indexing
        .webhook(WebhookDelivery {
            repository: id,
            peer: Some("192.0.2.7".parse().unwrap()),
            header: &header,
            body,
        })
        .await
}
fn now_seconds() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    )
    .unwrap()
}
/// GitLab's signed webhooks: base64 HMAC of `id.timestamp.body`, `v1,` prefixed.
fn standard_signature(secret: &str, id: &str, timestamp: i64, body: &[u8]) -> String {
    use base64::Engine;
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(format!("{id}.{timestamp}.").as_bytes());
    mac.update(body);
    format!(
        "v1,{}",
        base64::engine::general_purpose::STANDARD.encode(mac.finalize().into_bytes())
    )
}

async fn every_provider_verifies_and_rotation_keeps_a_grace_window(backend: Backend) {
    let f = Fixture::new(backend).await;
    let indexing = indexing(&f).await;
    let principal = workers(&f, &indexing, &["one"]).await.remove(0);
    // GitLab: the plain token and a signed delivery both queue the (one) scan.
    let (gitlab, secret) = pinned(
        &indexing,
        &principal,
        "one",
        "git@gitlab.com:group/sub/demo.git",
        None,
        PROJECT,
    )
    .await;
    assert_eq!(
        indexing.repository(&gitlab).await.unwrap().provider,
        "gitlab"
    );
    let push: &[u8] = br#"{"object_kind":"push","ref":"refs/heads/main"}"#;
    let token = |token: &str, id: &str| {
        vec![
            ("x-gitlab-token", token.to_owned()),
            ("x-gitlab-event", "Push Hook".to_owned()),
            ("idempotency-key", id.to_owned()),
        ]
    };
    assert_eq!(
        deliver(&indexing, &gitlab, token(&secret, "g1"), push)
            .await
            .unwrap(),
        WebhookOutcome::Queued
    );
    let at = now_seconds();
    let signed = |id: &str, at: i64| {
        vec![
            ("webhook-id", id.to_owned()),
            ("webhook-timestamp", at.to_string()),
            (
                "webhook-signature",
                standard_signature(&secret, id, at, push),
            ),
            ("x-gitlab-event", "Push Hook".to_owned()),
        ]
    };
    assert_eq!(
        deliver(&indexing, &gitlab, signed("msg_2", at), push)
            .await
            .unwrap(),
        WebhookOutcome::Queued
    );
    assert_eq!(
        deliver(&indexing, &gitlab, signed("msg_2", at), push)
            .await
            .unwrap(),
        WebhookOutcome::Duplicate
    );
    // A stale timestamp is a bad signature (replay window).
    assert_eq!(
        deliver(&indexing, &gitlab, signed("msg_3", at - 3600), push)
            .await
            .unwrap_err()
            .code,
        "invalid_signature"
    );
    let tag: &[u8] = br#"{"object_kind":"tag_push","ref":"refs/tags/v1"}"#;
    let mut tag_push = token(&secret, "g4");
    tag_push[1].1 = "Tag Push Hook".into();
    assert_eq!(
        deliver(&indexing, &gitlab, tag_push, tag).await.unwrap(),
        WebhookOutcome::Ignored
    );
    let scans = indexing.jobs(Some(&gitlab), 50).await.unwrap();
    assert_eq!(
        scans
            .iter()
            .filter(|j| j.kind == "scan" && j.state == "queued")
            .count(),
        1
    );

    // Bitbucket Cloud and Data Center sign `X-Hub-Signature: sha256=…`.
    let (cloud, cloud_secret) = pinned(
        &indexing,
        &principal,
        "one",
        "git@bitbucket.org:ws/demo.git",
        None,
        "01J9ZQ6M3V8Y5G2K7T4R1N0P9C",
    )
    .await;
    let cloud_push: &[u8] =
        br#"{"push":{"changes":[{"new":{"type":"branch","name":"main"},"old":null}]}}"#;
    let hub = |secret: &str, body: &[u8], event: &str, id: (&'static str, &str)| {
        vec![
            (
                "x-hub-signature",
                broker_test_support_secret(secret).sign(body),
            ),
            ("x-event-key", event.to_owned()),
            (id.0, id.1.to_owned()),
        ]
    };
    assert_eq!(
        deliver(
            &indexing,
            &cloud,
            hub(
                &cloud_secret,
                cloud_push,
                "repo:push",
                ("x-request-uuid", "b1")
            ),
            cloud_push
        )
        .await
        .unwrap(),
        WebhookOutcome::Queued
    );
    let (dc, dc_secret) = pinned(
        &indexing,
        &principal,
        "one",
        "ssh://git@bb.example.com:7999/PROJ/demo.git",
        Some("bitbucket_dc"),
        "01J9ZQ6M3V8Y5G2K7T4R1N0P9D",
    )
    .await;
    assert_eq!(
        deliver(
            &indexing,
            &dc,
            hub(
                &dc_secret,
                b"{}",
                "diagnostics:ping",
                ("x-request-id", "p1")
            ),
            b"{}"
        )
        .await
        .unwrap(),
        WebhookOutcome::Ignored
    );
    let refs: &[u8] = br#"{"changes":[{"ref":{"id":"refs/heads/main","displayId":"main","type":"BRANCH"},"type":"UPDATE"}]}"#;
    assert_eq!(
        deliver(
            &indexing,
            &dc,
            hub(
                &dc_secret,
                refs,
                "repo:refs_changed",
                ("x-request-id", "d1")
            ),
            refs
        )
        .await
        .unwrap(),
        WebhookOutcome::Queued
    );
    // Gitea and Forgejo: a bare hex HMAC.
    let (gitea, gitea_secret) = pinned(
        &indexing,
        &principal,
        "one",
        "git@codeberg.org:owner/demo.git",
        None,
        "01J9ZQ6M3V8Y5G2K7T4R1N0P9E",
    )
    .await;
    let gitea_push: &[u8] = br#"{"ref":"refs/heads/main","after":"x"}"#;
    let hex = broker_test_support_secret(&gitea_secret)
        .sign(gitea_push)
        .trim_start_matches("sha256=")
        .to_owned();
    assert_eq!(
        deliver(
            &indexing,
            &gitea,
            vec![
                ("x-forgejo-signature", hex.clone()),
                ("x-forgejo-event", "push".into()),
                ("x-forgejo-delivery", "f1".into()),
            ],
            gitea_push
        )
        .await
        .unwrap(),
        WebhookOutcome::Queued
    );
    // A secret from another repository never verifies here.
    assert_eq!(
        deliver(
            &indexing,
            &gitea,
            vec![
                ("x-gitea-signature", "00".repeat(32)),
                ("x-gitea-event", "push".into()),
            ],
            gitea_push
        )
        .await
        .unwrap_err()
        .code,
        "invalid_signature"
    );

    // Rotation: the previous secret verifies during the grace window, then not.
    let rotated = indexing.rotate_secret(&gitlab).await.unwrap();
    assert!(rotated.signing_token.unwrap().starts_with("whsec_"));
    assert!(
        indexing
            .repository(&gitlab)
            .await
            .unwrap()
            .webhook
            .previous_secret_expires_at
            .is_some()
    );
    assert_eq!(
        deliver(&indexing, &gitlab, token(&secret, "g5"), push)
            .await
            .unwrap(),
        WebhookOutcome::Queued
    );
    assert_eq!(
        deliver(&indexing, &gitlab, token(&rotated.secret, "g6"), push)
            .await
            .unwrap(),
        WebhookOutcome::Queued
    );
    let strict = indexing_with(&f, |c| c.rotation_grace = Duration::ZERO).await;
    let again = strict.rotate_secret(&gitlab).await.unwrap();
    assert_eq!(
        deliver(&strict, &gitlab, token(&rotated.secret, "g7"), push)
            .await
            .unwrap_err()
            .code,
        "invalid_signature"
    );
    assert_eq!(
        deliver(&strict, &gitlab, token(&again.secret, "g8"), push)
            .await
            .unwrap(),
        WebhookOutcome::Queued
    );

    // Bad signatures are limited per repository: past the limit even a good one waits.
    for i in 0..5 {
        let error = deliver(
            &strict,
            &gitea,
            vec![("x-gitea-signature", format!("{i:064}"))],
            b"{}",
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, "invalid_signature");
    }
    let limited = deliver(
        &strict,
        &gitea,
        vec![
            ("x-gitea-signature", hex),
            ("x-gitea-event", "push".into()),
            ("x-gitea-delivery", "f9".into()),
        ],
        gitea_push,
    )
    .await
    .unwrap_err();
    assert_eq!(limited.code, "rate_limited");
    assert_eq!(limited.status().as_u16(), 429);
}

/// One request a fake provider API received.
#[derive(Clone, Debug)]
struct Call {
    method: String,
    path: String,
    auth: String,
    body: serde_json::Value,
}
/// A provider API on loopback: creating a hook answers its ID (`uuid` on Bitbucket Cloud's
/// paths), deleting answers 204, and a token containing `bad` is refused with 401.
async fn fake_provider() -> (String, Arc<std::sync::Mutex<Vec<Call>>>) {
    use axum::{
        body::Bytes,
        http::{HeaderMap, Method, StatusCode, Uri},
        response::IntoResponse,
    };
    let calls = Arc::new(std::sync::Mutex::new(Vec::<Call>::new()));
    let recorded = calls.clone();
    let app = axum::Router::new().fallback(
        move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
            let calls = recorded.clone();
            async move {
                let auth = ["authorization", "private-token"]
                    .iter()
                    .find_map(|name| headers.get(*name))
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_owned();
                let body = serde_json::from_slice(&body).unwrap_or(json!(null));
                let mut calls = calls.lock().unwrap();
                calls.push(Call {
                    method: method.to_string(),
                    path: uri.path().to_owned(),
                    auth: auth.clone(),
                    body,
                });
                let n = calls.len();
                if auth.contains("bad") {
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                if method == Method::DELETE {
                    return StatusCode::NO_CONTENT.into_response();
                }
                let id = if uri.path().contains("/repositories/") {
                    json!({"uuid": format!("{{hook-{n}}}")})
                } else {
                    json!({"id": n})
                };
                (StatusCode::CREATED, axum::Json(id)).into_response()
            }
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{address}"), calls)
}
fn input(
    url: &str,
    provider: Option<&str>,
    api_url: Option<String>,
    token: Option<&str>,
) -> RepositoryInput {
    RepositoryInput {
        name: url.into(),
        url: url.into(),
        provider: provider.map(str::to_owned),
        branches: None,
        api_url,
        api_token: token.map(str::to_owned),
        options: None,
    }
}

async fn webhooks_are_managed_through_the_provider_api(backend: Backend) {
    use broker_control::indexing::ApiTokenInput;
    let f = Fixture::new(backend).await;
    let indexing = indexing(&f).await;
    let (api, calls) = fake_provider().await;
    let last = || calls.lock().unwrap().last().cloned().unwrap();
    // A host default token: GitLab hooks are created with a signing token.
    indexing
        .set_api_token(
            "GitLab.com",
            &ApiTokenInput {
                token: "glpat-default".into(),
                api_url: Some(format!("{api}/api/v4/")),
            },
            "local|admin",
        )
        .await
        .unwrap();
    assert_eq!(indexing.api_tokens().await.unwrap()[0].host, "gitlab.com");
    let gitlab = indexing
        .register(
            &input("git@gitlab.com:group/sub/demo.git", None, None, None),
            "local|admin",
        )
        .await
        .unwrap();
    let webhook = &gitlab.repository.webhook;
    assert_eq!(
        (
            webhook.state.as_str(),
            webhook.hook_id.as_deref(),
            webhook.token
        ),
        ("active", Some("1"), "host")
    );
    let call = last();
    assert_eq!(
        (call.method.as_str(), call.path.as_str(), call.auth.as_str()),
        (
            "POST",
            "/api/v4/projects/group%2Fsub%2Fdemo/hooks",
            "glpat-default"
        )
    );
    assert_eq!(call.body["url"], gitlab.webhook.url);
    assert_eq!(call.body["push_events"], true);
    assert_eq!(
        call.body["signing_token"],
        gitlab.webhook.signing_token.clone().unwrap()
    );

    // A repository's own token and API base: GitHub, Bearer, the secret in the body.
    let github = indexing
        .register(
            &input(
                "git@github.com:org/demo.git",
                None,
                Some(api.clone()),
                Some("ghp_repo"),
            ),
            "local|admin",
        )
        .await
        .unwrap();
    let id = github.repository.id.clone();
    assert_eq!(github.repository.webhook.state, "active");
    assert_eq!(github.repository.webhook.token, "repository");
    let call = last();
    assert_eq!(
        (call.method.as_str(), call.path.as_str(), call.auth.as_str()),
        ("POST", "/repos/org/demo/hooks", "Bearer ghp_repo")
    );
    assert_eq!(call.body["config"]["secret"], github.webhook.secret);
    assert_eq!(call.body["events"], json!(["push", "create", "delete"]));
    let created = github.repository.webhook.hook_id.clone().unwrap();
    // Rotation recreates the hook with the new secret, then deletes only the old one.
    let rotated = indexing.rotate_secret(&id).await.unwrap();
    let recent: Vec<Call> = calls
        .lock()
        .unwrap()
        .iter()
        .rev()
        .take(2)
        .cloned()
        .collect();
    assert_eq!(recent[1].method, "POST");
    assert_eq!(recent[1].body["config"]["secret"], rotated.secret);
    assert_eq!(
        (recent[0].method.as_str(), recent[0].path.clone()),
        ("DELETE", format!("/repos/org/demo/hooks/{created}"))
    );
    let replacement = indexing
        .repository(&id)
        .await
        .unwrap()
        .webhook
        .hook_id
        .unwrap();
    assert_ne!(replacement, created);

    // Bitbucket Cloud: an Atlassian API token goes over Basic; the hook ID is its UUID.
    let cloud = indexing
        .register(
            &input(
                "git@bitbucket.org:ws/demo.git",
                None,
                Some(api.clone()),
                Some("me@example.com:atat"),
            ),
            "local|admin",
        )
        .await
        .unwrap();
    let call = last();
    assert_eq!(call.path, "/repositories/ws/demo/hooks");
    assert!(call.auth.starts_with("Basic "), "{}", call.auth);
    assert_eq!(call.body["events"], json!(["repo:push"]));
    assert!(
        cloud
            .repository
            .webhook
            .hook_id
            .as_deref()
            .unwrap()
            .starts_with("{hook-")
    );

    // Bitbucket Data Center and a refused token: `failed`, then a retry with a good token.
    let dc = indexing
        .register(
            &input(
                "ssh://git@bb.example.com:7999/PROJ/demo.git",
                Some("bitbucket_dc"),
                Some(api.clone()),
                Some("bad-token"),
            ),
            "local|admin",
        )
        .await
        .unwrap();
    assert_eq!(last().path, "/projects/PROJ/repos/demo/webhooks");
    let failed = &dc.repository.webhook;
    assert_eq!(failed.state, "failed");
    assert!(
        failed
            .error
            .as_deref()
            .unwrap()
            .starts_with("api_token_denied")
    );
    indexing
        .set_repository_token(&dc.repository.id, Some("good-token"))
        .await
        .unwrap();
    let retried = indexing.install_webhook(&dc.repository.id).await.unwrap();
    assert_eq!((retried.state.as_str(), retried.error), ("active", None));
    assert_eq!(last().body["configuration"]["secret"], dc.webhook.secret);

    // Gitea/Forgejo: `Authorization: token …`.
    indexing
        .register(
            &input(
                "git@codeberg.org:owner/demo.git",
                None,
                Some(api.clone()),
                Some("gt"),
            ),
            "local|admin",
        )
        .await
        .unwrap();
    assert_eq!(
        (last().path.as_str(), last().auth.as_str()),
        ("/repos/owner/demo/hooks", "token gt")
    );

    // Without a token, or for the generic sender, the setup stays manual.
    let before = calls.lock().unwrap().len();
    let manual = indexing
        .register(
            &input("git@git.example.com:org/manual.git", None, None, None),
            "local|admin",
        )
        .await
        .unwrap();
    assert_eq!(manual.repository.webhook.state, "manual");
    assert_eq!(calls.lock().unwrap().len(), before);

    // Removing the repository deletes exactly its hook.
    let (state, outcome, error) = indexing
        .delete_repository(&id, false, "local|admin")
        .await
        .unwrap();
    assert_eq!(
        (state, outcome.as_str(), error),
        ("deleted", "deleted", None)
    );
    let call = last();
    assert_eq!(
        (call.method.as_str(), call.path.clone()),
        ("DELETE", format!("/repos/org/demo/hooks/{replacement}"))
    );
    assert_eq!(
        indexing
            .delete_repository(&manual.repository.id, false, "local|admin")
            .await
            .unwrap()
            .1,
        "manual"
    );
    assert_eq!(calls.lock().unwrap().len(), before + 1);

    // Tokens are refused for hosts outside the allowlist and API bases must be HTTPS.
    let token = |api_url: Option<&str>| ApiTokenInput {
        token: "t".into(),
        api_url: api_url.map(str::to_owned),
    };
    assert_eq!(
        indexing
            .set_api_token("evil.example", &token(None), "local|admin")
            .await
            .unwrap_err()
            .code,
        "host_not_allowed"
    );
    assert_eq!(
        indexing
            .set_api_token(
                "github.com",
                &token(Some("http://github.example/api")),
                "local|admin"
            )
            .await
            .unwrap_err()
            .code,
        "invalid_api_url"
    );
    indexing.delete_api_token("gitlab.com").await.unwrap();
    assert!(indexing.api_tokens().await.unwrap().is_empty());
}

fn branch_status(branches: &[broker_control::indexing::BranchView], name: &str) -> Option<String> {
    branches
        .iter()
        .find(|b| b.name == name)
        .map(|b| b.status.clone())
}
async fn complete_ok(
    indexing: &Indexing,
    principal: &Principal,
    worker: &str,
    job: &LeasedJob,
    result: serde_json::Value,
) {
    indexing
        .complete(principal, &job.job.id, &done(worker, job, result))
        .await
        .unwrap();
}
fn published(branch: &str, version: &str) -> serde_json::Value {
    json!({"branch_status":"indexed","publications":[
        {"type":"knowledge","id":format!("branch/{branch}"),"version":version,"status":"published"},
        {"type":"ast","id":format!("branch/{branch}"),"version":version,"status":"published"}]})
}

async fn retire_prune_reconcile_and_upgrades_follow_the_branches(backend: Backend) {
    let f = Fixture::new(backend).await;
    let indexing = indexing(&f).await;
    grant_workers(&f, &["one", "two"]).await;
    let one = worker_on(&f, &indexing, "one", "1.0.0", &[]).await;
    let id = active(&f, &indexing, &one, "one").await;
    let marked = json!({"id":PROJECT,"ephemeral":false});
    let scan = lease(&indexing, &one, "one").await.unwrap();
    complete_ok(
        &indexing,
        &one,
        "one",
        &scan,
        json!({"default_branch":"main","branches":[
        {"name":"main","sha":SHA_A,"marker":marked},
        {"name":"feature/x","sha":SHA_B,"marker":marked},
        {"name":"feature/y","sha":SHA_B,"marker":marked},
        {"name":"plain","sha":SHA_B,"marker":null}]}),
    )
    .await;
    // main's retention failed: a prune job is queued for it.
    let main = lease(&indexing, &one, "one").await.unwrap();
    assert_eq!(main.branch.as_deref(), Some("main"));
    let mut result = published("main", "aaaaaaaaaaaa");
    result["prune_error"] = json!("unpublish_failed");
    complete_ok(&indexing, &one, "one", &main, result).await;
    for _ in 0..2 {
        let feature = lease(&indexing, &one, "one").await.unwrap();
        let branch = feature.branch.clone().unwrap();
        complete_ok(
            &indexing,
            &one,
            "one",
            &feature,
            published(&branch, "bbbbbbbbbbbb"),
        )
        .await;
    }
    let prune = lease_any(&indexing, &one, "one").await.unwrap();
    assert_eq!(
        (prune.job.kind.as_str(), prune.branch.as_deref()),
        ("prune", Some("main"))
    );
    let publication = prune.publication.clone().unwrap();
    assert_eq!(
        (
            publication.artifact_id.as_str(),
            publication.version.as_str(),
            publication.retain
        ),
        ("branch/main", "", 3)
    );
    assert!(prune.token.is_some() && prune.commit.is_none());
    complete_ok(
        &indexing,
        &one,
        "one",
        &prune,
        json!({"unpublished":[
        {"type":"ast","id":"branch/main","version":"000000000000"}]}),
    )
    .await;

    // feature/x lost its marker and feature/y was deleted: both are retired; plain, never
    // published, is forgotten once gone.
    indexing.scan(&id, "local|admin").await.unwrap();
    let scan = lease(&indexing, &one, "one").await.unwrap();
    complete_ok(
        &indexing,
        &one,
        "one",
        &scan,
        json!({"default_branch":"main","branches":[
        {"name":"main","sha":SHA_A,"marker":marked},
        {"name":"feature/x","sha":SHA_A,"marker":null}]}),
    )
    .await;
    let branches = indexing.branches(&id).await.unwrap();
    assert_eq!(branch_status(&branches, "main").as_deref(), Some("indexed"));
    assert_eq!(
        branch_status(&branches, "feature/x").as_deref(),
        Some("no_marker")
    );
    assert_eq!(
        branch_status(&branches, "feature/y").as_deref(),
        Some("deleted")
    );
    assert_eq!(branch_status(&branches, "plain"), None);
    assert!(
        lease(&indexing, &one, "one").await.is_none(),
        "main is current"
    );
    let mut retired = Vec::new();
    while let Some(job) = lease_any(&indexing, &one, "one").await {
        assert_eq!(job.job.kind, "retire");
        assert!(job.token.is_some());
        retired.push(job.branch.clone().unwrap());
        let id = format!("branch/{}", job.branch.as_deref().unwrap());
        complete_ok(
            &indexing,
            &one,
            "one",
            &job,
            json!({"unpublished":[
            {"type":"knowledge","id":id,"version":"bbbbbbbbbbbb"},
            {"type":"ast","id":id,"version":"bbbbbbbbbbbb"}]}),
        )
        .await;
    }
    retired.sort();
    assert_eq!(retired, ["feature/x", "feature/y"]);
    let branches = indexing.branches(&id).await.unwrap();
    let x = branches.iter().find(|b| b.name == "feature/x").unwrap();
    assert_eq!(
        (x.ast_version.as_deref(), x.indexed_sha.as_deref()),
        (None, None)
    );
    assert_eq!(branch_status(&branches, "feature/y"), None);

    // The reconcile scans only repositories not scanned within the interval.
    assert_eq!(indexing.reconcile().await.unwrap(), 0);
    let eager = indexing_with(&f, |c| c.reconcile_interval = Duration::ZERO).await;
    assert_eq!(eager.reconcile().await.unwrap(), 1);
    let queued = indexing.jobs(Some(&id), 50).await.unwrap();
    let reconcile = queued
        .iter()
        .find(|j| j.kind == "scan" && j.state == "queued")
        .unwrap();
    assert_eq!(reconcile.trigger, "reconcile");

    // A newer worker rebuilds what an older indexer built.
    let two = worker_on(&f, &indexing, "two", "2.0.0", &[]).await;
    let scan = lease(&indexing, &two, "two").await.unwrap();
    assert_eq!(scan.job.kind, "scan");
    complete_ok(
        &indexing,
        &two,
        "two",
        &scan,
        json!({"default_branch":"main","branches":[
        {"name":"main","sha":SHA_A,"marker":marked}]}),
    )
    .await;
    let rebuild = lease(&indexing, &two, "two").await.unwrap();
    assert_eq!(
        (
            rebuild.job.kind.as_str(),
            rebuild.branch.as_deref(),
            rebuild.commit.as_deref()
        ),
        ("index", Some("main"), Some(SHA_A))
    );
    complete_ok(
        &indexing,
        &two,
        "two",
        &rebuild,
        published("main", "aaaaaaaaaaaa"),
    )
    .await;
    indexing.scan(&id, "local|admin").await.unwrap();
    let scan = lease(&indexing, &two, "two").await.unwrap();
    complete_ok(
        &indexing,
        &two,
        "two",
        &scan,
        json!({"default_branch":"main","branches":[
        {"name":"main","sha":SHA_A,"marker":marked}]}),
    )
    .await;
    assert!(lease_any(&indexing, &two, "two").await.is_none());
}

async fn workers_lease_only_reachable_hosts_and_the_queue_is_capped(backend: Backend) {
    let f = Fixture::new(backend).await;
    let indexing = indexing_with(&f, |c| c.max_queued_jobs = 2).await;
    grant_workers(&f, &["near", "far"]).await;
    let near = worker_on(&f, &indexing, "near", "1.0.0", &["github.com"]).await;
    let far = worker_on(&f, &indexing, "far", "1.0.0", &["git.example.com"]).await;
    register(&indexing).await;
    assert!(lease(&indexing, &far, "far").await.is_none());
    let probe = lease(&indexing, &near, "near").await.unwrap();
    assert_eq!(probe.repository.url, "git@github.com:org/demo.git");
    for name in ["a", "b"] {
        indexing
            .register(
                &input(
                    &format!("git@git.example.com:org/{name}.git"),
                    None,
                    None,
                    None,
                ),
                "local|admin",
            )
            .await
            .unwrap();
    }
    // Two probes are queued: a third registration is refused and leaves nothing behind.
    let error = indexing
        .register(
            &input("git@git.example.com:org/c.git", None, None, None),
            "local|admin",
        )
        .await
        .err()
        .unwrap();
    assert_eq!(error.code, "queue_full");
    assert_eq!(indexing.repositories().await.unwrap().len(), 3);
    assert!(lease(&indexing, &near, "near").await.is_none());
    let other = lease(&indexing, &far, "far").await.unwrap();
    assert!(other.repository.url.starts_with("git@git.example.com:"));
    // The workers panel: hosts, held jobs and the queue's counters.
    let (workers, queue) = indexing.workers().await.unwrap();
    let near_view = workers.iter().find(|w| w.worker_id == "near").unwrap();
    assert_eq!(near_view.hosts, ["github.com"]);
    assert_eq!(near_view.jobs.len(), 1);
    assert_eq!(near_view.jobs[0].kind, "probe");
    assert!(near_view.online);
    assert_eq!(
        (queue.queued, queue.leased, queue.max_queued_jobs),
        (1, 2, 2)
    );
}

async fn leases_filter_in_sql_so_reachable_jobs_never_starve(backend: Backend) {
    let f = Fixture::new(backend).await;
    let indexing = indexing(&f).await;
    grant_workers(&f, &["near", "busy"]).await;
    let near = worker_on(&f, &indexing, "near", "1.0.0", &["github.com"]).await;
    // More queued jobs for a host this worker cannot reach than any candidate window, all
    // ahead of the one it can.
    for i in 0..105 {
        indexing
            .register(
                &input(
                    &format!("git@git.example.com:org/r{i}.git"),
                    None,
                    None,
                    None,
                ),
                "local|admin",
            )
            .await
            .unwrap();
    }
    let id = register(&indexing).await;
    let probe = lease(&indexing, &near, "near").await.unwrap();
    assert_eq!(
        (probe.job.kind.as_str(), probe.repository.id.as_str()),
        ("probe", id.as_str())
    );
    // A job whose repository already runs one waits without blocking the lease: the busy
    // probe is filtered out, not tried and skipped.
    indexing.probe(&id, "local|admin").await.unwrap();
    let busy = worker_on(&f, &indexing, "busy", "1.0.0", &["github.com"]).await;
    assert!(lease(&indexing, &busy, "busy").await.is_none());
    indexing
        .complete(
            &near,
            &probe.job.id,
            &done(
                "near",
                &probe,
                json!({"default_branch":"main","marker":null}),
            ),
        )
        .await
        .unwrap();
    let again = lease(&indexing, &busy, "busy").await.unwrap();
    assert_eq!(again.repository.id, id);
}

static AGE_WORKER: broker_control::db::Sql =
    broker_control::db::Sql::new("UPDATE indexing_workers SET heartbeat_at=0 WHERE worker_id=$1");

async fn scip_repositories_need_a_sandbox_and_options_rebuild_branches(backend: Backend) {
    let f = Fixture::new(backend).await;
    let indexing = indexing(&f).await;
    grant_workers(&f, &["plain", "boxed"]).await;
    let plain = worker_on(&f, &indexing, "plain", "1.0.0", &[]).await;
    let boxed = worker_with(&f, &indexing, "boxed", "1.0.0", &[], Some("rootless")).await;
    let bad = indexing
        .register_worker(
            &plain,
            "plain",
            &WorkerRegistration {
                hostname: "plain.local".into(),
                code_version: "1.0.0".into(),
                capacity: 1,
                active_jobs: 0,
                ssh_public_keys: Vec::new(),
                last_error_code: None,
                hosts: Vec::new(),
                scip_sandbox: Some("docker".into()),
            },
        )
        .await
        .err()
        .unwrap();
    assert_eq!(bad.code, "invalid_request");
    // An HTTPS remote, with SCIP and submodules on.
    let mut https = input("https://github.com/org/scip.git", None, None, None);
    https.options = Some(RepositoryOptions {
        scip: true,
        submodules: true,
        partial_clone: true,
    });
    let registered = indexing.register(&https, "local|admin").await.unwrap();
    let id = registered.repository.id;
    assert_eq!(registered.repository.provider, "github");
    assert!(registered.repository.options.scip);
    let probe = lease(&indexing, &plain, "plain").await.unwrap();
    assert!(probe.repository.submodules && probe.repository.partial_clone);
    assert_eq!(probe.repository.url, "https://github.com/org/scip.git");
    complete_ok(
        &indexing,
        &plain,
        "plain",
        &probe,
        json!({"default_branch":"main","marker":{"id":PROJECT,"name":"demo","ephemeral":false}}),
    )
    .await;
    indexing
        .confirm_project(
            &id,
            &ProjectConfirmation {
                id: PROJECT.into(),
                name: "demo".into(),
            },
            "local|admin",
        )
        .await
        .unwrap();
    // Scans need no sandbox; index jobs of a SCIP repository do.
    let scan = lease(&indexing, &plain, "plain").await.unwrap();
    let marked = json!({"id":PROJECT,"ephemeral":false});
    complete_ok(
        &indexing,
        &plain,
        "plain",
        &scan,
        json!({"default_branch":"main","branches":[
            {"name":"main","sha":SHA_A,"marker":marked},
            {"name":"feature/x","sha":SHA_B,"marker":marked}]}),
    )
    .await;
    assert!(lease(&indexing, &plain, "plain").await.is_none());
    let main = lease(&indexing, &boxed, "boxed").await.unwrap();
    let publication = main.publication.clone().unwrap();
    assert_eq!(main.branch.as_deref(), Some("main"));
    assert!(publication.scip);
    assert_eq!(publication.alias.as_deref(), Some("branch/default"));
    complete_ok(
        &indexing,
        &boxed,
        "boxed",
        &main,
        published("main", "aaaaaaaaaaaa"),
    )
    .await;
    let feature = lease(&indexing, &boxed, "boxed").await.unwrap();
    assert_eq!(feature.branch.as_deref(), Some("feature/x"));
    assert_eq!(feature.publication.clone().unwrap().alias, None);
    complete_ok(
        &indexing,
        &boxed,
        "boxed",
        &feature,
        published("feature/x", "bbbbbbbbbbbb"),
    )
    .await;
    let (workers, _) = indexing.workers().await.unwrap();
    let view = workers.iter().find(|w| w.worker_id == "boxed").unwrap();
    assert_eq!(view.scip_sandbox.as_deref(), Some("rootless"));

    // Turning SCIP off rebuilds both indexed branches, and any worker may take them now.
    let update = |options| RepositoryUpdate {
        name: None,
        branches: None,
        enabled: None,
        api_url: None,
        options: Some(options),
    };
    let view = indexing
        .update_repository(
            &id,
            &update(RepositoryOptions {
                scip: false,
                submodules: true,
                partial_clone: true,
            }),
            "local|admin",
        )
        .await
        .unwrap();
    assert!(!view.options.scip);
    let mut rebuilt = Vec::new();
    while let Some(job) = lease(&indexing, &plain, "plain").await {
        assert_eq!(job.job.kind, "index");
        assert!(!job.publication.clone().unwrap().scip);
        rebuilt.push(job.branch.clone().unwrap());
        indexing
            .complete(
                &plain,
                &job.job.id,
                &CompleteRequest {
                    outcome: "superseded".into(),
                    result: None,
                    ..done("plain", &job, json!({}))
                },
            )
            .await
            .unwrap();
        // A superseded job queues a scan; drain it.
        if let Some(scan) = lease(&indexing, &plain, "plain").await {
            assert_eq!(scan.job.kind, "scan");
            indexing.cancel_job(&scan.job.id).await.unwrap();
        }
    }
    rebuilt.sort();
    assert_eq!(rebuilt, ["feature/x", "main"]);
    let jobs = indexing.jobs(Some(&id), 50).await.unwrap();
    assert!(
        jobs.iter()
            .filter(|j| j.kind == "index" && j.trigger == "manual")
            .all(|j| j.force)
    );
    // Only the partial-clone flag changes: nothing is rebuilt.
    indexing
        .update_repository(
            &id,
            &update(RepositoryOptions {
                scip: false,
                submodules: true,
                partial_clone: false,
            }),
            "local|admin",
        )
        .await
        .unwrap();
    assert!(lease(&indexing, &plain, "plain").await.is_none());
}

async fn older_indexers_wait_while_a_newer_one_is_online(backend: Backend) {
    let f = Fixture::new(backend).await;
    let indexing = indexing(&f).await;
    grant_workers(&f, &["old", "new"]).await;
    let old = worker_on(&f, &indexing, "old", "1.4.0", &[]).await;
    let new = worker_on(&f, &indexing, "new", "1.10.0-rc.1", &[]).await;
    let id = active(&f, &indexing, &old, "old").await;
    let scan = lease(&indexing, &old, "old").await.unwrap();
    complete_ok(
        &indexing,
        &old,
        "old",
        &scan,
        json!({"default_branch":"main","branches":[
        {"name":"main","sha":SHA_A,"marker":{"id":PROJECT,"ephemeral":false}}]}),
    )
    .await;
    // The index job is fenced to the newest indexer online: the old worker passes it by, and
    // still takes version-agnostic jobs.
    assert!(lease(&indexing, &old, "old").await.is_none());
    indexing.probe(&id, "local|admin").await.unwrap();
    assert_eq!(
        lease(&indexing, &old, "old").await.unwrap().job.kind,
        "probe"
    );
    // Once no worker that new is online, the old one may build it rather than nobody.
    let mut tx =
        f.db.write(broker_test_support::backend::deadline())
            .await
            .unwrap();
    tx.exec(&AGE_WORKER, &["new".into()]).await.unwrap();
    tx.commit().await.unwrap();
    let index = lease(&indexing, &old, "old").await.unwrap();
    assert_eq!(index.job.kind, "index");
    let _ = new;
}

async fn unpublished_payloads_are_collected_after_their_grace(backend: Backend) {
    let f = Fixture::new(backend).await;
    let indexing = indexing_with(&f, |c| c.payload_grace = Duration::ZERO).await;
    grant_workers(&f, &["one"]).await;
    let one = worker_on(&f, &indexing, "one", "1.0.0", &[]).await;
    active(&f, &indexing, &one, "one").await;
    let scan = lease(&indexing, &one, "one").await.unwrap();
    complete_ok(
        &indexing,
        &one,
        "one",
        &scan,
        json!({"default_branch":"main","branches":[
        {"name":"main","sha":SHA_A,"marker":{"id":PROJECT,"ephemeral":false}}]}),
    )
    .await;
    let main = lease(&indexing, &one, "one").await.unwrap();
    // Retention reports what it took out; another branch's artifact is refused.
    let mut result = published("main", "aaaaaaaaaaaa");
    result["unpublished"] = json!([{"type":"ast","id":"branch/other","version":"111111111111"}]);
    let refused = indexing
        .complete(&one, &main.job.id, &done("one", &main, result))
        .await
        .err()
        .unwrap();
    assert_eq!(refused.code, "invalid_request");
    let mut result = published("main", "aaaaaaaaaaaa");
    result["publications"].as_array_mut().unwrap().push(
        json!({"type":"ast","id":"branch/default","version":"aaaaaaaaaaaa","status":"alias"}),
    );
    result["unpublished"] = json!([
        {"type":"ast","id":"branch/main","version":"111111111111"},
        {"type":"knowledge","id":"branch/main","version":"111111111111"},
        {"type":"ast","id":"branch/default","version":"111111111111"},
        {"type":"ast","id":"branch/main","version":"222222222222"}]);
    complete_ok(&indexing, &one, "one", &main, result).await;
    // A reset publishes 222… again: it is no longer collected.
    indexing
        .scan(&indexing.repositories().await.unwrap()[0].id, "local|admin")
        .await
        .unwrap();
    let scan = lease(&indexing, &one, "one").await.unwrap();
    complete_ok(&indexing, &one, "one", &scan, json!({"default_branch":"main","branches":[
        {"name":"main","sha":"2222222222223333333333333333333333333333","marker":{"id":PROJECT,"ephemeral":false}}]}))
    .await;
    let reset = lease(&indexing, &one, "one").await.unwrap();
    let mut result = published("main", "222222222222");
    result["publications"][1]["status"] = json!("latest");
    complete_ok(&indexing, &one, "one", &reset, result).await;

    assert_eq!(indexing.collect_garbage().await.unwrap(), 1);
    assert_eq!(indexing.collect_garbage().await.unwrap(), 1, "coalesced");
    let gc = lease_any(&indexing, &one, "one").await.unwrap();
    assert_eq!(
        (gc.job.kind.as_str(), gc.branch.as_deref()),
        ("gc", Some("main"))
    );
    assert!(gc.token.is_some());
    let publication = gc.publication.clone().unwrap();
    assert_eq!(publication.artifact_id, "branch/main");
    assert_eq!(publication.alias.as_deref(), Some("branch/default"));
    let mut purge: Vec<_> = gc
        .purge
        .iter()
        .map(|s| format!("{}:{}@{}", s.artifact_type, s.id, s.version))
        .collect();
    purge.sort();
    assert_eq!(
        purge,
        [
            "ast:branch/default@111111111111",
            "ast:branch/main@111111111111",
            "knowledge:branch/main@111111111111"
        ]
    );
    // One snapshot is listed by its catalogue again: it is kept, and forgotten all the same.
    let snapshots: Vec<_> = gc.purge.iter().map(|s| json!(s)).collect();
    complete_ok(
        &indexing,
        &one,
        "one",
        &gc,
        json!({"purged": snapshots[..2], "kept": snapshots[2..]}),
    )
    .await;
    assert_eq!(indexing.collect_garbage().await.unwrap(), 0);
    // With the default grace nothing is due yet.
    let patient = indexing_with(&f, |_| {}).await;
    let main = {
        indexing
            .scan(&indexing.repositories().await.unwrap()[0].id, "local|admin")
            .await
            .unwrap();
        let scan = lease(&indexing, &one, "one").await.unwrap();
        complete_ok(
            &indexing,
            &one,
            "one",
            &scan,
            json!({"default_branch":"main","branches":[
            {"name":"main","sha":SHA_B,"marker":{"id":PROJECT,"ephemeral":false}}]}),
        )
        .await;
        lease(&indexing, &one, "one").await.unwrap()
    };
    let mut result = published("main", "bbbbbbbbbbbb");
    result["unpublished"] = json!([{"type":"ast","id":"branch/main","version":"aaaaaaaaaaaa"}]);
    complete_ok(&indexing, &one, "one", &main, result).await;
    assert_eq!(patient.collect_garbage().await.unwrap(), 0);
}

async fn deleting_with_retirement_retires_every_branch_then_goes(backend: Backend) {
    let f = Fixture::new(backend).await;
    let indexing = indexing_with(&f, |c| c.payload_grace = Duration::ZERO).await;
    grant_workers(&f, &["one"]).await;
    let one = worker_on(&f, &indexing, "one", "1.0.0", &[]).await;
    let id = active(&f, &indexing, &one, "one").await;
    let scan = lease(&indexing, &one, "one").await.unwrap();
    let marked = json!({"id":PROJECT,"ephemeral":false});
    complete_ok(
        &indexing,
        &one,
        "one",
        &scan,
        json!({"default_branch":"main","branches":[
        {"name":"main","sha":SHA_A,"marker":marked},
        {"name":"feature/x","sha":SHA_B,"marker":marked},
        {"name":"plain","sha":SHA_B,"marker":null}]}),
    )
    .await;
    for _ in 0..2 {
        let job = lease(&indexing, &one, "one").await.unwrap();
        let branch = job.branch.clone().unwrap();
        complete_ok(
            &indexing,
            &one,
            "one",
            &job,
            published(&branch, "aaaaaaaaaaaa"),
        )
        .await;
    }
    indexing.scan(&id, "local|admin").await.unwrap();
    let (state, _, _) = indexing
        .delete_repository(&id, true, "local|admin")
        .await
        .unwrap();
    assert_eq!(state, "retiring");
    let view = indexing.repository(&id).await.unwrap();
    assert_eq!(view.status, "deleting");
    assert!(view.deleting_since.is_some());
    assert_eq!(
        indexing.scan(&id, "local|admin").await.err().unwrap().code,
        "repository_deleting"
    );
    let mut retired = Vec::new();
    while let Some(job) = lease_any(&indexing, &one, "one").await {
        assert_eq!(job.job.kind, "retire", "the queued scan was dropped");
        let branch = job.branch.clone().unwrap();
        let alias = job.publication.clone().unwrap().alias;
        assert_eq!(alias.is_some(), branch == "main");
        let mut unpublished =
            vec![json!({"type":"ast","id":format!("branch/{branch}"),"version":"aaaaaaaaaaaa"})];
        if let Some(alias) = alias {
            unpublished.push(json!({"type":"ast","id":alias,"version":"aaaaaaaaaaaa"}));
        }
        complete_ok(
            &indexing,
            &one,
            "one",
            &job,
            json!({ "unpublished": unpublished }),
        )
        .await;
        retired.push(branch);
    }
    retired.sort();
    assert_eq!(retired, ["feature/x", "main"]);
    // Payloads wait for collection: the repository stays until they are purged.
    assert_eq!(indexing.finish_deletions().await.unwrap(), 0);
    assert_eq!(indexing.collect_garbage().await.unwrap(), 2);
    while let Some(gc) = lease_any(&indexing, &one, "one").await {
        assert_eq!(gc.job.kind, "gc");
        let purged: Vec<_> = gc.purge.iter().map(|s| json!(s)).collect();
        complete_ok(&indexing, &one, "one", &gc, json!({ "purged": purged })).await;
    }
    assert_eq!(indexing.finish_deletions().await.unwrap(), 1);
    assert_eq!(
        indexing.repository(&id).await.err().unwrap().code,
        "repository_not_found"
    );
    assert!(
        f.control
            .grants()
            .await
            .unwrap()
            .rules()
            .iter()
            .all(|r| r.managed_by().is_none())
    );
    // Nothing published: deleting with retirement deletes at once.
    let fresh = register(&indexing).await;
    let (state, _, _) = indexing
        .delete_repository(&fresh, true, "local|admin")
        .await
        .unwrap();
    assert_eq!(state, "deleted");
}
