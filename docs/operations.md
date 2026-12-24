# Operations

## Databases

The Broker keeps all mutable state in one SQL database: local users and their password
hashes, TOTP secrets (encrypted), roles and assignments, resource grants, sign-in flows,
sessions, OAuth codes and token records, service credentials, instance registrations and the
embeddings cache. Choose the backend with `database.backend`; there is no default.

| Backend | Status | Use it for |
|---|---|---|
| PostgreSQL | Supported | Production and anything with more than one replica |
| SQLite | Supported | A single server, development, small teams |
| MySQL 8 / MariaDB | Supported | Teams that already run MySQL or MariaDB; `backend: mysql` |

The Broker creates its tables on first start and applies any newer numbered migrations on
every start, recording them in `schema_migrations`. Concurrent starters wait for each other,
so replicas can be upgraded together. Data is never dropped or recreated. A database already
migrated by a newer Broker is refused at startup; upgrade the Broker or restore a backup.

**PostgreSQL.** The connection always uses TLS verified against `database.ca_file`. Give the
Broker its own login that owns its schema (it does not need superuser). Size
`pool.max_connections` for your replica count and keep `statement_timeout` and
`lock_timeout` short so a stuck query fails instead of piling up.

**MySQL 8 and MariaDB.** `backend: mysql` takes the same keys as PostgreSQL. The connection
always uses TLS and verifies the server name against `database.ca_file`. Sessions run at READ
COMMITTED with `utf8mb4_bin` and UTC. Give the Broker its own database and a login that can
create tables there. MySQL DDL is not transactional, so each migration is small and
idempotent; a crash between a migration and its record re-runs it harmlessly. Repository
indexing claims jobs with `FOR UPDATE SKIP LOCKED`, so MariaDB must be 10.6 or newer.

**SQLite.** `database.path` must be a file on local disk with working file locks; network
filesystems are not supported, and only one Broker process may use a file. The Broker creates
missing directories with mode `0700` and the database with `0600`, and leaves existing
permissions alone.

What is never stored: raw passwords, raw tokens or codes (only keyed hashes), the
configuration file, the pepper, or provider and storage secrets. Repository secrets and people's
AI credentials are in it, encrypted under the pepper: keep backups and the pepper apart. The embeddings
cache stores vectors keyed by a SHA-256 of the input, never the input text.

## Deployment checklist

- Put TLS in front of the Broker (or terminate it there) and set `server.public_url` to the
  public HTTPS origin. Keep the original host and scheme when proxying so that sign-in
  redirects and `/oauth/oidc/callback` match.
- Bind the container or process to loopback when a reverse proxy is in front.
- Run as a non-root user with a read-only root filesystem. Mount only the configuration
  directory (and the SQLite directory if used).
- Inject the pepper, database password, provider API keys and client secrets from a secret
  manager through `${VAR}` references.
- Give each storage route a dedicated role with only the bucket permissions it needs and a
  short `session_duration`. The Broker's own identity (task role, instance profile or static
  pair) needs only `sts:AssumeRole` on that role, no S3 permission; see
  [storage permissions](authorization.md#storage-permissions).
- Prefer grants for exact projects over `*`.
- Allow egress only to the database, the IdPs, STS/S3 and the AI providers you use.
- Alert on bursts of 401, 403 and 429 responses, STS errors and database errors.

Local sign-in rate limits and the CAPTCHA threshold are per process. With several replicas on
the public internet, add rate limiting at the load balancer or WAF too.

## Monitoring

- **Probes.** Both are unauthenticated `GET`s answered with JSON and never cached.
  - `/healthz` (liveness) returns 200 whenever the process answers HTTP, also while it shuts
    down. Point a liveness probe here: it fails only when the process is stuck.
  - `/readyz` (readiness) returns 200 while the Broker accepts work and its database answers
    a read (`SELECT 1`) within 2 s; it returns 503 `draining` once shutdown begins and 503
    `database_unavailable` when the database does not answer. Point a readiness probe or a
    load balancer's health check here. Object storage and model backends are not checked.
  - `graphit-broker healthcheck --url ...` wraps either for container health checks; the image
    probes `/healthz`.

  In Kubernetes:

  ```yaml
  livenessProbe:
    httpGet: {path: /healthz, port: 8080}
    periodSeconds: 10
  readinessProbe:
    httpGet: {path: /readyz, port: 8080}
    periodSeconds: 5
    timeoutSeconds: 3
  ```
- **Logs** (on stderr; set `GRAPHIT_BROKER_LOG`, see [configuration](configuration.md)) never
  contain tokens, credentials, request bodies or provider responses. Admin responses carry an `X-Request-Id` header to correlate with logs.
- **Response headers** to watch: `X-Graphit-Cache` (HIT/MISS) on embeddings and rerank, and
  `X-Graphit-Space-Id` on embeddings; `revision` in storage responses.
- **Embedding cache.** `GET /admin/api/v1/status` reports under `models.embeddings.cache`
  the limits, the stored entries and vector bytes, and per space the counters of every
  replica (`totals`, written every `flush_interval`) and of the replica that answered
  (`instance`, since it started): `requests`, `inputs`, `hits` (from the cache), `shared`
  (awaited from a concurrent request), `duplicates` (repeated in one request), `misses`
  (sent to the provider), `upstream_bytes` and `upstream_tokens` sent to the provider, and
  `saved_bytes` and `saved_tokens` it did not see. Tokens are those the provider reported
  (shared out over a batch by input bytes) or a local model counted. `cache_space` names the
  space; `current_space` is the one the configuration writes now. The console's Platform page shows,
  for the current space, the share of inputs answered without the provider, the vectors and
  their size.
- **Capacity.** The `embedding_vectors` table holds at most `services.embeddings.cache.max_entries`
  vectors and `max_bytes` vector bytes, plus about 200 bytes of key and index per entry.
  Vectors of an old space are not reused and leave by `ttl` or eviction.

Measure latency and errors separately for the database, IdP discovery and JWKS fetches, token
issuance, STS, embeddings and rerank providers.

## Backups

Back up the database, and separately keep the configuration and the secret-manager entries
it references (both are needed to restore). Encrypt backups: they contain session and
credential records.

- PostgreSQL: any transactionally consistent backup (`pg_dump`, base backups with WAL).
- SQLite: stop the Broker, or use SQLite's online backup API so the WAL is captured.

To restore, use the same Broker version and pepper, start one replica, sign in to the console
and check a storage or AI request before scaling out.

## Key and secret rotation

| Secret | How to rotate | Effect |
|---|---|---|
| Signing key (`auth.pkcs8_file`, `kid`) | Replace the file and `kid`, restart | Existing access tokens stop verifying; clients sign in again |
| Pepper (`auth.pepper`) | Change it, restart | Invalidates every local password, MFA secret, session, token and service credential, and makes repository webhook secrets (rotate each in **Repositories**) and people's saved AI keys (each person saves theirs again) unreadable. Treat it as a full reset |
| A repository's webhook secret | **Repositories**, **Rotate webhook secret**, then update the Git host | Deliveries signed with the old secret are refused at once |
| An indexing worker's credential | Issue a new token for its service identity, replace the worker's secret file, restart it, revoke the old token | Running jobs finish or are requeued |
| Database password, provider API keys, IdP client secrets | Change in the secret manager, restart | None for users |
| Storage route credentials or role | Update the route, restart | Credentials already issued stay valid until they expire |
| Upstream IdP keys | Nothing to do | The Broker follows the IdP's JWKS |
| A user's password | Console, **Local users** | That user's sessions and tokens end |

## Incident response

- **Leaked Broker access or refresh token:** revoke it at `POST /oauth/revoke`. A reused
  refresh token already revokes its whole family. Services that verify access tokens offline
  accept them until they expire, so keep `oidc.access_ttl` short.
- **Leaked service credential:** revoke it in **Local users**; disabling or changing the
  service revokes all of its credentials.
- **Leaked upstream IdP token:** revoke it at the IdP.
- **Leaked provider or storage key:** rotate it at the provider and restart. Issued STS
  credentials last until `session_duration` ends unless the storage platform revokes them.
- **Database exposure:** end all sessions, reset local passwords and review users, roles and
  grants. If the configuration secrets may also be exposed, rotate the pepper.

If the database is unavailable the Broker refuses requests that need authorization. Do not
work around it with cached grants; restore the database.

## Troubleshooting

| Symptom | Likely cause | Check |
|---|---|---|
| `check-config` fails | Unknown or missing key, bad duration, unreadable key or CA file | The message names the category; compare with [configuration](configuration.md) |
| Startup reports an unsupported schema | Database from another Broker version | Use a matching backup or a new database |
| Startup cannot reach the database | Host, TLS CA, credentials or network | `database.*`, the CA file, firewall |
| Every request gets 403 | No matching grant | **Project access**: audience, project, capability |
| A valid user gets 401 | Issuer, audience, expiry or scope mismatch | `auth.audience`, the IdP's `audiences`, clock skew |
| Console shows a section as unavailable | Missing role action | **Admin roles**, or the IdP role claim |
| Storage credentials: 400 | Wrong scope/module pair or field | [API](api.md#storage-credentials) |
| Storage credentials: 403 | No `s3` grant, or grants select different routes | Grants for that project and their `s3_route` |
| Storage credentials: 503 | STS refused: trust policy, role, region, or policy over 2048 bytes | Route settings and STS logs |
| Storage card **Failing**, Projects and Artifacts **Unavailable** | The Hub catalog cannot read through the route's role | `storage.error` and `storage.stage` in the status, the `Hub catalog storage read failed` warning; `forbidden` at `assume_role`: the identity's `sts:AssumeRole` or the role's trust policy; at `read`: the role's `s3:ListBucket`/`s3:GetObject` under `base_prefix` ([storage permissions](authorization.md#storage-permissions)) |
| Embeddings cache misses after a change | Provider, endpoint, model, model revision, recipe, dimensions or `send_dimensions` changed | Expected: these start a new cache space |
| Embeddings cache keeps few vectors | `cache.max_entries`, `cache.max_bytes` or `cache.ttl` too small | `models.embeddings.cache` in the status: `entries` and `bytes` against the limits |
| Local model fails on first request | Missing or corrupt weights, device unavailable | Bundle files, `device`, GPU runtime |
| Local model uses CPU on a GPU host | `device` defaults to `cpu`, or no Vulkan driver is reachable | Set `device: auto` or `vulkan`; the `llama.cpp devices:` log line lists what loaded |
| `device: vulkan` fails | No Vulkan loader or driver, GPU not passed to the container | `vulkaninfo --summary`, `--device /dev/dri` or `--gpus all` with `NVIDIA_DRIVER_CAPABILITIES` including `graphics`, `device_id` |
| A request fails and the log shows `panicked at` | An internal error. Only that request (its task) ends; the Broker keeps serving everyone else | Report the logged message |
