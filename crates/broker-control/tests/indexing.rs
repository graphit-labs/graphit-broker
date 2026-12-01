//! Repository indexing on every database engine: compare-and-set leasing, fencing,
//! coalescing, the scan diff, job tokens, the reaper and webhooks.
use broker_control::{
    Accept, AdminGrantRoutes, Capability, Indexing, IndexingConfig, Module, Principal,
    StorageScope,
    indexing::{
        LeaseOutcome, ProjectConfirmation, RepositoryInput, WebhookDelivery, WebhookOutcome,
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
);

const PROJECT: &str = "01J9ZQ6M3V8Y5G2K7T4R1N0P9A";
const SHA_A: &str = "aaaaaaaaaaaa1111111111111111111111111111";
const SHA_B: &str = "bbbbbbbbbbbb2222222222222222222222222222";
const PEPPER: [u8; 32] = [9; 32];

fn protector() -> WebhookSecretProtector {
    WebhookSecretProtector::new(Zeroizing::new(PEPPER.to_vec().into_boxed_slice())).unwrap()
}
async fn indexing(f: &Fixture) -> Indexing {
    let config = IndexingConfig {
        bot_username: "graphit-indexer".into(),
        allowed_hosts: vec!["github.com".into(), "git.example.com".into()],
        public_url: "https://broker.test".into(),
        job_timeout: Duration::from_secs(3600),
        lease_ttl: Duration::from_secs(60),
        max_attempts: 3,
        base_delay: Duration::from_secs(30),
        max_delay: Duration::from_secs(600),
        retain_snapshots: 3,
        webhook_debounce: Duration::ZERO,
        min_scan_interval: Duration::ZERO,
        delivery_retention: Duration::from_secs(86400),
        token_audience: LOCAL_AUDIENCE.into(),
        token_scopes: Vec::new(),
        routes: Arc::new(AdminGrantRoutes::new(["primary".to_owned()], "primary".into()).unwrap()),
    };
    Indexing::start(f.control.clone(), config, protector())
        .await
        .unwrap()
}
/// A service identity `name` holding `indexing:work`, registered as worker `name`.
async fn worker(f: &Fixture, indexing: &Indexing, name: &str) -> Principal {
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
                code_version: "1.0.0".into(),
                capacity: 1,
                active_jobs: 0,
                ssh_public_keys: Vec::new(),
                last_error_code: None,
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
fn request(worker: &str) -> LeaseRequest {
    LeaseRequest {
        worker_id: worker.into(),
        kinds: vec!["probe".into(), "scan".into(), "index".into()],
        wait_ms: 0,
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
    indexing.delete_repository(&id).await.unwrap();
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
    // After rotation the old secret no longer verifies.
    let rotated = indexing.rotate_secret(&id).await.unwrap();
    let error = deliver("push", "d6", push, secret.sign(push))
        .await
        .unwrap_err();
    assert_eq!(error.code, "invalid_signature");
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
