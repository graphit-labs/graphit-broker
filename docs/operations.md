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
configuration file, the pepper, or provider and storage secrets. The embeddings cache stores
vectors keyed by a hash of the input, never the input text.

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
  short `session_duration`.
- Prefer grants for exact projects over `*`.
- Allow egress only to the database, the IdPs, STS/S3 and the AI providers you use.
- Alert on bursts of 401, 403 and 429 responses, STS errors and database errors.

Local sign-in rate limits and the CAPTCHA threshold are per process. With several replicas on
the public internet, add rate limiting at the load balancer or WAF too.

## Monitoring

- **Probe.** `/healthz` returns 200 while the Broker serves and 503 once shutdown begins.
  `graphit-broker healthcheck --url ...` wraps it for container health checks. It does not
  keep checking the database after startup.
- **Logs** never contain tokens, credentials, request bodies or provider
  responses. Admin responses carry an `X-Request-Id` header to correlate with logs.
- **Response headers** to watch: `X-Graphit-Cache` (HIT/MISS) on embeddings and rerank, and
  `X-Graphit-Space-Id` on embeddings; `revision` in storage responses.
- **Capacity.** The `embedding_cache` table has no expiry. Watch database size; changing the
  embeddings model, model revision, recipe or dimensions stops reuse of old vectors but does
  not delete them.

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
| Pepper (`auth.pepper`) | Change it, restart | Invalidates every local password, MFA secret, session, token and service credential, and makes repository webhook secrets unreadable (rotate each in **Repositories**). Treat it as a full reset |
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
| Embeddings cache misses after a change | Provider, model, model revision, recipe or dimensions changed | Expected: these start a new cache namespace |
| Local model fails on first request | Missing or corrupt weights, device unavailable | Bundle files, `device`, GPU runtime |
| Local model uses CPU on a GPU host | `device` defaults to `cpu`, or no Vulkan driver is reachable | Set `device: auto` or `vulkan`; the `llama.cpp devices:` log line lists what loaded |
| `device: vulkan` fails | No Vulkan loader or driver, GPU not passed to the container | `vulkaninfo --summary`, `--device /dev/dri` or `--gpus all` with `NVIDIA_DRIVER_CAPABILITIES` including `graphics`, `device_id` |
| The process exits with `panicked at` in its log | An internal error: release builds stop on a panic instead of continuing | Run under a restart policy (`--restart unless-stopped`, `Restart=on-failure`); report the logged message |
