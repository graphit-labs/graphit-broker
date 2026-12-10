# Repository indexing

The Broker can keep Git repositories indexed. You register a repository in the console; Graphit
Code **workers** fetch it, index every branch that carries a Graphit marker, and publish each
branch to the Hub as the `graphit-indexer` bot.

The Broker only coordinates:

- It holds the registered repositories, a job queue in its database and each branch's state.
- It verifies webhooks from the Git host and queues work.
- With a provider API token, it creates and deletes the repository's webhook on the Git host.
- It issues a short-lived token to the bot for each job.

**The Broker never runs Git.** It holds no SSH key or Git token and never fetches. Its only
calls to a Git host are to the provider's REST API, to manage the webhook, and only when you
give it a token. Workers fetch with their own SSH key or HTTPS token, index with the Graphit
Code daemon's pipeline, and publish with the job token. See the Graphit Code guide *Repository indexing workers* for the worker side.

## How it works

```text
Git host ──webhook──> Broker  POST /v1/indexing/webhooks/{repository}
   ▲                    │ verify → record the delivery → one coalesced scan job
   │                    ▼
   │                  SQL: indexing_jobs ◄── lease / heartbeat / complete ── Code worker
   │                                                                          │
   └──── git fetch over SSH (strict known_hosts) or HTTPS (the worker's token) ┘
                                                                              │ index AST and
Broker /v1/s3/credentials, /v1/embeddings ◄── job token (the bot) ────────────┘ Knowledge, publish
```

1. **Register** the repository: an SSH or HTTPS URL on an allowed host. The Broker generates a webhook
   secret, creates the webhook through the provider API when it has a token (otherwise you add
   it by hand), and queues a `probe` job.
2. A worker **probes** it: it reads the default branch's `.graphit/project.json` and reports
   the project ID and name it names.
3. You **confirm** the project. The Broker pins it, creates the bot's managed grant for that
   project and queues a `scan`.
4. Each **scan** fetches every branch and reports its head and marker. For every branch whose
   marker names the pinned project and is not `ephemeral`, and whose head is not yet indexed,
   the Broker queues an `index` job.
5. An **index** job indexes that commit and publishes Knowledge, then AST, to the Hub as
   artifact `branch/<branch>` at version `<sha12>`, which moves the artifact's `latest`.
6. A push to the Git host sends a **webhook**, which queues a new scan. A **reconcile** scan
   also runs every `reconcile_interval` (6 hours), which covers lost webhooks.
7. A branch that is deleted, or whose marker is removed, changes ID or becomes ephemeral or
   excluded, is **retired**: a `retire` job unpublishes every snapshot of its two artifacts. Its
   [service mesh](mesh.md) document leaves the mesh within a minute.
8. After each publication the worker applies **retention**; if that fails, a `prune` job runs it
   again.
9. Snapshots taken out of the catalogue keep their files for `payload_grace` (30 days), since
   installed contexts read them directly; then a `gc` job **deletes their payloads**.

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
- **Reset to an older commit.** When the branch's new head is a snapshot the catalogue still
  holds, the worker only moves `latest` back to it (Graphit Code's `graphit hub set-latest`),
  without indexing again.
- **`branch/default`.** The default branch's snapshots are also published as `branch/default`
  (a server-side copy in the Hub's storage), so `branch/default@latest` follows the default
  branch whatever it is called. Retention, retirement and payload collection apply to it with
  the default branch.
- **Retention.** Each artifact keeps the newest `retain_snapshots` (3) snapshots plus `latest`;
  older ones are unpublished from the catalogue. Their payloads stay in storage for
  `payload_grace`, because installed contexts read them directly.
- **Payload collection.** The Broker records each snapshot a job unpublished (retention,
  `prune`, `retire`) with the time. Once `payload_grace` has passed, the coordinator queues a
  `gc` job for the branch: the worker deletes every object under those versions' prefixes,
  except a version its catalogue lists again (a reset republished it), which is kept and
  forgotten. Republishing a recorded snapshot also forgets it.
- **Retirement.** A deleted branch, or one that lost its marker, has every snapshot unpublished
  after `retire_grace` (0 by default). If the branch is indexed again before that, the retirement
  is dropped.
- **The project name.** Only jobs of the default branch write the Hub project's metadata (its
  name, from that branch's marker). Other branches publish without touching it, so a feature
  branch cannot rename the project.
- **Indexer upgrades.** Each branch records the Graphit Code version that indexed it. When a
  worker newer than every recently seen one registers, every repository is rescanned, and
  branches indexed by an older version are indexed again. **Rolling upgrades are fenced:** an
  `index` job records the newest indexer version online when it is queued, and an older worker
  leases it only if no worker that new is online any more. Older workers keep running probes,
  scans, retirements, retention and payload collection.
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
5. In **Repositories**, register the repository. With a provider API token (below) the Broker
   creates the webhook; otherwise copy the webhook URL and secret and add the webhook on the Git
   host (see the table). Then confirm the probed project.

**Host routing.** A worker that sets Graphit Code's `indexing.allowed_hosts` declares the Git
hosts it can reach, and the Broker leases it only jobs of repositories on those hosts. A worker
without the setting gets jobs for every host. A host no worker declares waits in the queue.

**HTTPS remotes.** Register `https://host[:port]/path` (no credentials, query or fragment in
the URL; plain HTTP is refused). Workers fetch it with their own token
(`indexing.https.token_file`), sent only to the hosts they list; the Broker never sees it.

## Repository options

Each repository has two options, off by default (console: the repository's **Settings**;
API: `options` in the registration or update body). Turning submodules on or off queues a
forced rebuild of every indexed branch, since snapshots change.

Workers index like the Graphit client on a developer's machine: with Docker, the SCIP images
first (Graphit's own, or the ones the repository's `.graphit/project.json` configures), and
Graphit's native AST when Docker or an image is unavailable. There is no per-repository SCIP
switch; the repository's own SCIP settings decide, as they do on a client. See the Graphit Code
guide, *SCIP*.

| Option | Effect |
|---|---|
| `submodules` | Check out the submodules the commit pins, recursively, when they live on the repository's own transport and host (relative URLs resolve there), with the worker's credentials. Others are skipped and listed in the job log |
| `partial_clone` | Workers keep a blob-less partial clone (`--filter=blob:none`) and fetch file contents on demand. For very large repositories; the Git host must allow filters |

## Deleting a repository

- **Delete** removes the repository, its jobs, branches and managed grant at once, and its
  managed webhook. Snapshots stay in the Hub.
- **Delete and retire every branch** (`DELETE …/repositories/{id}?retire=true`, the console's
  default once a project is pinned) first stops the repository: its webhook is removed, queued
  jobs are dropped, and it shows as `deleting` (no scans, webhooks or reconciles). A `retire`
  job unpublishes every indexed branch (and `branch/default`); the payloads are purged after
  `payload_grace`; then the coordinator removes the repository and its managed grant. A
  repository with nothing published goes at once. Deleting a `deleting` repository again
  removes it at once, leaving what is still in the Hub.

Either way the project's [service mesh](mesh.md) documents leave the mesh within a minute of the
repository being deleted or marked `deleting`.

## Automatic webhooks

Give the Broker a provider API token and it manages each repository's webhook:

- **On registration** it creates the webhook with the Broker's URL and the repository's secret,
  and stores the hook ID the provider returns.
- **On removal** it deletes only that hook. If the provider refuses, the repository is still
  removed and the console says to delete the hook by hand.
- **On secret rotation** it creates a new hook with the new secret, then deletes the old one.
- **Without a token** (or for the `generic` provider) the setup stays manual: the console shows
  the URL, the secret and the header to configure.

Each repository shows its webhook state: **active** (created through the API), **failed** (with
the provider's error, and a *Retry*), or **manual**.

**Tokens.** Set one default token per Git host in **Repositories → API tokens**, with an optional
API URL for self-hosted instances. A repository can override it with its own token (in its
detail page, or `api_token` at registration). Tokens are encrypted at rest like webhook secrets
and are never shown again.

| Provider | API base (default) | Minimal permission |
|---|---|---|
| GitHub | `https://api.github.com`; Enterprise Server `https://<host>/api/v3` | Fine-grained token with repository permission **Webhooks: Read and write** (classic token: `admin:repo_hook`) |
| GitLab | `https://<host>/api/v4` | Token with scope `api`, from a user with the **Maintainer** role on the project. Hooks are created as signed webhooks (GitLab 19.1 or newer) |
| Bitbucket Cloud | `https://api.bitbucket.org/2.0` | Repository or workspace access token with the **Webhooks** permission (Bearer), or an Atlassian API token entered as `email:token` with `read:webhook:bitbucket`, `write:webhook:bitbucket` and `delete:webhook:bitbucket`. App passwords no longer work |
| Bitbucket Data Center | `https://<host>/rest/api/latest` | HTTP access token with **Repository admin** permission. Set the API URL when the SSH host is not the web host |
| Gitea / Forgejo | `https://<host>/api/v1` | Token with scope `write:repository`, from a repository admin |

API URLs must be `https://` (`http://` only on a loopback address). The repository is found from
its SSH URL's path: `owner/repo` (GitHub, Gitea, Bitbucket Cloud), the full `group/sub/repo`
path (GitLab), `PROJECT/repo` (Bitbucket Data Center).

## Webhooks

Each repository has its own endpoint, `POST /v1/indexing/webhooks/{repository}`, and its own
secret. The secret is shown once, at registration and at each rotation.

| Provider | Configure on the host | Verified by | Events that queue a scan | Delivery ID header |
|---|---|---|---|---|
| GitHub | Payload URL = the webhook URL, content type `application/json`, the secret, events *Pushes*, *Branch or tag creation* and *Branch or tag deletion* | `X-Hub-Signature-256: sha256=<hex>` | `push` to `refs/heads/*`; `create`/`delete` of a branch | `X-GitHub-Delivery` |
| GitLab | URL, *Push events*, and either a **signing token** (`whsec_…`, shown with the secret; GitLab 19.1+) or the secret as **Secret token** | `webhook-signature: v1,<base64>` over `{webhook-id}.{webhook-timestamp}.{body}`, timestamp within 5 minutes; else `X-Gitlab-Token` | `Push Hook` with `ref` under `refs/heads/` | `webhook-id` (or `Idempotency-Key`) |
| Bitbucket Cloud | URL, the secret, trigger *Repository push* | `X-Hub-Signature: sha256=<hex>` | `repo:push` with a `branch` change | `X-Request-UUID` |
| Bitbucket Data Center | URL, the secret, event *Repository: Push* | `X-Hub-Signature: sha256=<hex>` | `repo:refs_changed` with a `BRANCH` ref | `X-Request-Id` |
| Gitea / Forgejo | Target URL, content type `application/json`, the secret, *Push* and *Create/Delete* events | `X-Forgejo-Signature` or `X-Gitea-Signature: <hex>` | `push` to `refs/heads/*`; `create`/`delete` of a branch | `X-Forgejo-Delivery` / `X-Gitea-Delivery` |
| Generic | Any sender that signs the raw body | `X-Graphit-Signature-256: sha256=<hex>` | `X-Graphit-Event: push` under `refs/heads/`, or no event header | `Idempotency-Key` (optional) |

- HMAC signatures are HMAC-SHA-256 of the raw body with the secret, checked in constant time
  **before** the body is parsed. A bad or missing signature is `401 invalid_signature`. A
  Bitbucket signature with another algorithm than `sha256` is refused.
- Tags and other events are answered `200 {"status":"ignored"}`; so are GitHub `ping` and
  Bitbucket Data Center `diagnostics:ping` (its *Test connection* button).
- **Rotation.** Rotating the secret keeps the previous one valid for `webhook.rotation_grace`
  (1 hour), so deliveries signed with it while you update the Git host still pass.
- **Bad signatures are limited:** after `webhook.bad_signatures_per_minute` (20) in a minute
  for a repository, or three times that from one address, deliveries are refused with
  `429 rate_limited` until the minute ends.
- The payload is only a hint: the scan asks the Git host what exists.
- A repeated delivery ID answers `200 {"status":"duplicate"}`. Deliveries are kept 7 days.
- A queued scan answers `202 {"status":"queued"}`. Scans coalesce: at most one waits per
  repository. It starts after `webhook.debounce`, and no sooner than `webhook.min_scan_interval`
  after the previous scan started.
- Bodies are capped at `webhook.body_bytes` (10 MiB).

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
| `index` | Branch | Indexes one commit and publishes it, or moves `latest` to a snapshot already published; then applies retention |
| `retire` | Branch | Unpublishes every snapshot of both artifacts (and of `branch/default` for the default branch) |
| `prune` | Branch | Applies retention again (after a failure, or *Apply retention* in the console) |
| `gc` | Branch | Deletes the payloads of snapshots unpublished more than `payload_grace` ago |

- **Coalescing:** one queued scan per repository and one queued index job per branch; a newer
  commit replaces the queued one's.
- **One writer:** at most one running scan per repository and one running job per branch.
- **Leasing** filters in SQL: the worker's kinds, its declared hosts, branches and
  repositories with no running job, and the indexer fence. A long queue of jobs other
  workers must take never hides a job this worker can take. Claims lock the job row with
  `FOR UPDATE SKIP LOCKED` on PostgreSQL, MySQL 8 and MariaDB 10.6+, so workers racing for the
  same job never wait on each other; SQLite serialises writes and needs no lock.
- **Leases:** a worker holds a job for `lease_ttl` and renews it with heartbeats. A lease
  that expires (a dead worker) is requeued by the reaper on any Broker replica, and its token is
  revoked.
- **Retries:** a failed job is retried with exponential backoff and jitter (from
  `retry.base_delay` to `retry.max_delay`), up to `retry.max_attempts`. These errors fail at
  once: `host_key_unknown`, `host_key_changed`, `git_auth_failed`, `ssh_key_permissions`,
  `tls_failed`, `repository_not_found`, `invalid_url`.
- **Superseded:** an index job whose branch moved on completes as `superseded`; a new scan
  picks up the new head.
- **Re-run:** scan a repository, or reindex a branch from the console. Reindexing the commit
  already published is a forced rebuild (`<sha12>-2`, …).
- **Queue cap:** at most `max_queued_jobs` (10 000) jobs wait at once. A new job past the cap is
  refused with `503 queue_full` (a webhook is then retried by the Git host); a job that
  coalesces into a queued one is always accepted. Branches a full queue skipped are picked up
  by the next scan.
- **Workers panel.** The console lists each worker's health, version, SSH key fingerprints,
  reachable hosts and the jobs it holds, with the queue's counters.

## Identities

| Principal | What it is | What it can do |
|---|---|---|
| Worker | A service identity with a `gb_sc_` token and `indexing:work` on `*` | Register, lease, heartbeat and complete jobs, and push the [service mesh](mesh.md) document of the branch it is indexing (`PUT /v1/mesh/projects/{id}?version=<branch>`, only while it holds that branch's index job). Nothing else |
| Bot | The service identity `indexing.bot.username` (default `graphit-indexer`), created at startup. It never has a long-lived credential, and administrators cannot change or delete it | Publish, through job tokens and its managed grants |
| Job token | A `gb_ij_` token of the bot, issued when an `index`, `retire`, `prune` or `gc` job is leased; it expires at the job deadline and is revoked when the job ends or its lease is lost | Storage credentials (`/v1/s3/credentials`), embeddings and rerank. No other route accepts it |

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

- The Broker holds no Git credential that can read code. Its indexing secrets are the webhook
  secrets and the optional provider API tokens, encrypted with AES-256-GCM under a key derived
  from `auth.pepper` (domain `graphit-broker indexing webhook v1`, bound to the repository ID
  or to `api-token:host:<host>` / `api-token:repository:<id>`). Give API tokens only the
  webhook permission listed above.
- **The pepper.** Losing or changing `auth.pepper` makes the stored secrets unreadable:
  webhooks then fail with `503 webhook_secret_unreadable`, and hook calls with
  `api_token_unreadable`. Rotate each repository's secret in the console, update it on the Git
  host, and enter the API tokens again.
- The Broker's provider API calls go only to the API URL derived from an allowed host, or to
  one an administrator set; they follow no redirects.
- Repository URLs must be SSH (`ssh://user@host[:port]/path` or `user@host:path`) or HTTPS
  (`https://host[:port]/path`) on a host in `indexing.allowed_hosts`. `file://`, `ext::`, plain
  HTTP, local paths, a leading `-`, control characters, credentials in the URL, queries and
  fragments are refused. Workers check the URL again.
- A leaked job token gives Hub writes for one project until its job ends. A `gc` job's token
  can also delete that project's payloads; workers purge only versions the Broker recorded as
  unpublished for the job's branch, and keep any a catalogue lists.
- Workers run no Git hooks or LFS filters, and check submodules out as plain checkouts.
- SCIP runs in Docker, like on a client: the SCIP images build the repository's code in a
  container that sees a read-only checkout, never the worker's files or credentials. Graphit's
  own images are trusted by Graphit; images a repository configures in its project settings are
  trusted by that repository's owners, as on their own machines. A worker without Docker indexes
  with the native AST only.

## API

Worker endpoints are in the [HTTP API](api.md#repository-indexing); console endpoints in
[administration](administration.md#administration-api).
