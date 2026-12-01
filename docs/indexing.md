# Repository indexing

The Broker can keep Git repositories indexed. You register a repository in the console; Graphit
Code **workers** fetch it, index every branch that carries a Graphit marker, and publish each
branch to the Hub as the `graphit-indexer` bot.

The Broker only coordinates:

- It holds the registered repositories, a job queue in its database and each branch's state.
- It verifies webhooks from the Git host and queues work.
- It issues a short-lived token to the bot for each job.

**The Broker never runs Git.** It holds no SSH key and never connects to a Git host. Workers
fetch with their own SSH key, index with the Graphit Code daemon's pipeline, and publish with
the job token. See the Graphit Code guide *Repository indexing workers* for the worker side.

## How it works

```text
Git host ──webhook──> Broker  POST /v1/indexing/webhooks/{repository}
   ▲                    │ verify → record the delivery → one coalesced scan job
   │                    ▼
   │                  SQL: indexing_jobs ◄── lease / heartbeat / complete ── Code worker
   │                                                                          │
   └──────────── git fetch over SSH (the worker's key, strict known_hosts) ───┘
                                                                              │ index AST and
Broker /v1/s3/credentials, /v1/embeddings ◄── job token (the bot) ────────────┘ Knowledge, publish
```

1. **Register** the repository: an SSH URL on an allowed host. The Broker generates a webhook
   secret and queues a `probe` job.
2. A worker **probes** it: it reads the default branch's `.graphit/project.json` and reports
   the project ID and name it names.
3. You **confirm** the project. The Broker pins it, creates the bot's managed grant for that
   project and queues a `scan`.
4. Each **scan** fetches every branch and reports its head and marker. For every branch whose
   marker names the pinned project and is not `ephemeral`, and whose head is not yet indexed,
   the Broker queues an `index` job.
5. An **index** job indexes that commit and publishes Knowledge, then AST, to the Hub as
   artifact `branch/<branch>` at version `<sha12>`, which moves the artifact's `latest`.
6. A push to the Git host sends a **webhook**, which queues a new scan.

## The marker

A branch is indexed when its tip has a `.graphit/project.json` that parses, has `ephemeral:
false` and names the repository's pinned project ID. A branch with another ID shows as
`project_mismatch`; one without a marker as `no_marker`.

## Branches in the Hub

| Concept | Hub field | Value |
|---|---|---|
| Project | producer | The pinned project ID |
| Branch | artifact id | `branch/<branch>`, for type `ast` and for type `knowledge` |
| Snapshot | version | The commit's first 12 hex digits. A forced rebuild of a published commit adds `-2`, `-3`, … |
| Newest snapshot | `latest` | Moved by every successful publish of the branch |

- A branch-name component the Hub refuses (for example `CON` or one ending in `.`) becomes
  `x-<16 base32 characters of its SHA-256>`; the real name is in the `branch:<name>` tag.
- Tags: `auto-indexed`, `branch:<name>` and `commit:<full sha>`. The author is the bot.
- Knowledge is published before AST, and a job succeeds only when both do. While the two
  differ, the console shows the branch as *updating*.
- A worker checks the branch head again just before publishing, so `latest` never moves back.
- Install a branch in Graphit Code as `branch/main@latest`.

## Setting up

1. Turn indexing on in `config.yaml` (the [`indexing`](configuration.md#indexing) section) and
   list the Git hosts repositories may use in `allowed_hosts`.
2. Create a service identity for each worker in **People & services**, for example
   `graphit-worker-1`, and issue it a token. Give it a grant (in **Access**, or with the API) with
   the capability `indexing:work` on all projects (`*`). That token is the worker's
   `indexing.worker_credential_file`. It can lease jobs but cannot publish.
3. Deploy a worker (Graphit Code `graphit daemon --worker`, or the Compose `graphit-worker`
   service). Once it connects, the console lists it with its SSH key fingerprint.
4. Authorize that key on the Git host: a deploy key for one repository, or a read-only machine
   user for many. A GitHub deploy key covers exactly one repository.
5. In **Repositories**, register the repository, copy the webhook URL and secret, and add the
   webhook on the Git host (below). Then confirm the probed project.

Every worker must be able to read every registered repository.

## Webhooks

Each repository has its own endpoint, `POST /v1/indexing/webhooks/{repository}`, and its own
secret. The secret is shown once, at registration and at each rotation.

| Provider | Configure on the host | Signature header | Delivery ID header |
|---|---|---|---|
| GitHub | Payload URL = the webhook URL, content type `application/json`, the secret, events *Pushes*, *Branch or tag creation* and *Branch or tag deletion* | `X-Hub-Signature-256: sha256=<hex>` | `X-GitHub-Delivery` |
| Generic | Any sender that signs the raw body | `X-Graphit-Signature-256: sha256=<hex>` | `Idempotency-Key` (optional) |

- The signature is HMAC-SHA-256 of the raw body with the secret, checked in constant time
  **before** the body is parsed. A bad or missing signature is `401 invalid_signature`.
- GitHub: `push` to `refs/heads/*`, and `create`/`delete` of branches, queue a scan. Tags and
  other events are answered `200 {"status":"ignored"}`; `ping` too.
- Generic: an `X-Graphit-Event` of `push` with a `ref` under `refs/heads/`, or no event header
  at all, queues a scan.
- The payload is only a hint: the scan asks the Git host what exists.
- A repeated delivery ID answers `200 {"status":"duplicate"}`. Deliveries are kept 7 days.
- A queued scan answers `202 {"status":"queued"}`. Scans coalesce: at most one waits per
  repository. It starts after `webhook.debounce`, and no sooner than `webhook.min_scan_interval`
  after the previous scan started.
- Bodies are capped at `webhook.body_bytes` (10 MiB).

GitLab, Bitbucket and Gitea webhooks are not verified yet; use the generic sender for other
hosts.

Sign a generic delivery from a shell:

```sh
body='{"ref":"refs/heads/main"}'
sig=$(printf '%s' "$body" | openssl dgst -sha256 -hmac "$SECRET" -r | cut -d' ' -f1)
curl -X POST "$WEBHOOK_URL" -H 'Content-Type: application/json' \
  -H "X-Graphit-Event: push" -H "X-Graphit-Signature-256: sha256=$sig" --data "$body"
```

## Jobs

| Kind | Scope | What the worker does |
|---|---|---|
| `probe` | Repository | Reads the default branch and its marker |
| `scan` | Repository | Fetches every branch; reports each head and marker |
| `index` | Branch | Indexes one commit and publishes it |

- **Coalescing:** one queued scan per repository and one queued index job per branch; a newer
  commit replaces the queued one's.
- **One writer:** at most one running scan per repository and one running job per branch.
- **Leases:** a worker holds a job for `lease_ttl` and renews it with heartbeats. A lease
  that expires (a dead worker) is requeued by the reaper on any Broker replica, and its token is
  revoked.
- **Retries:** a failed job is retried with exponential backoff and jitter (from
  `retry.base_delay` to `retry.max_delay`), up to `retry.max_attempts`. These errors fail at
  once: `host_key_unknown`, `host_key_changed`, `git_auth_failed`, `ssh_key_permissions`,
  `repository_not_found`, `invalid_url`.
- **Superseded:** an index job whose branch moved on completes as `superseded`; a new scan
  picks up the new head.
- **Re-run:** scan a repository, or reindex a branch from the console. Reindexing the commit
  already published is a forced rebuild (`<sha12>-2`, …).

## Identities

| Principal | What it is | What it can do |
|---|---|---|
| Worker | A service identity with a `gb_sc_` token and `indexing:work` on `*` | Register, lease, heartbeat and complete jobs. Nothing else |
| Bot | The service identity `indexing.bot.username` (default `graphit-indexer`), created at startup. It never has a long-lived credential, and administrators cannot change or delete it | Publish, through job tokens and its managed grants |
| Job token | A `gb_ij_` token of the bot, issued when an `index` job is leased; it expires at the job deadline and is revoked when the job ends or its lease is lost | Storage credentials (`/v1/s3/credentials`), embeddings and rerank. No other route accepts it |

**Managed grant.** Confirming a project creates the grant `indexing-<repository>` for the bot:
capabilities `hub`, `s3`, `embeddings` and `rerank`, the pinned project only, storage
operations `read`, `write` and `publish`. It is read-only in **Access**, and it is deleted with
the repository.

**Embeddings.** A job indexes like any Broker-connected Graphit Code daemon: Knowledge (and AST)
embeddings go through this Broker's `/v1/embeddings` with the job token. Graphit Code finds the
service in the Broker's discovery document, so `oidc` must be enabled alongside
`services.embeddings`. Without an embeddings service the job indexes without vectors, and its
result says `"embeddings":"none"`. Job daemons do not publish inventory or Now presence.

## Security

- The Broker holds no Git credential. Its only indexing secrets are the webhook secrets,
  encrypted with AES-256-GCM under a key derived from `auth.pepper` (domain
  `graphit-broker indexing webhook v1`, bound to the repository ID).
- **The pepper.** Losing or changing `auth.pepper` makes the stored webhook secrets unreadable:
  webhooks then fail with `503 webhook_secret_unreadable`. Rotate each repository's secret in
  the console and update it on the Git host.
- Repository URLs must be SSH (`ssh://user@host[:port]/path` or `user@host:path`) on a host in
  `indexing.allowed_hosts`. `file://`, `ext::`, HTTP(S), local paths, a leading `-`, control
  characters and embedded passwords are refused. Workers check the URL again.
- A leaked job token gives Hub writes for one project until its job ends.
- Workers never run repository code: no hooks, no LFS filters, no submodules, no SCIP.

## API

Worker endpoints are in the [HTTP API](api.md#repository-indexing); console endpoints in
[administration](administration.md#administration-api).
