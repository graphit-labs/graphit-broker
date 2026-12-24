# Configuration

The Broker reads one YAML file. It is the only source of deployment settings: nothing is
read from the database, and changes take effect on restart. The administration console shows
a read-only copy with secrets replaced by `[configured-secret]`.

## How the file is read

- **Location.** `--config FILE`, else `GRAPHIT_BROKER_CONFIG`, else
  `~/.graphit/broker/config.yaml`. `GRAPHIT_GLOBAL_DIR` replaces `~/.graphit`.
- **Environment variables.** `${NAME}`, `${NAME:-fallback}` and `${NAME:?message}` are
  expanded inside unquoted values after the YAML is parsed, so a variable can never add keys.
  A quoted value containing `${` is a startup error naming the key; remove the quotes to
  expand it. An unset variable without a fallback is an error; the
  `?message` text is never printed, so it is safe to describe a secret there.
- **Paths.** Key, CA, database and model paths are relative to the directory that holds the
  config file. Absolute paths and `~/` are also accepted.
- **Durations** use human units: `500ms`, `10s`, `5m`, `8h`, `30d`. Zero is rejected.
- **Logging.** `GRAPHIT_BROKER_LOG` turns on diagnostic logs on stderr with a filter such
  as `info`, `debug` or `warn,broker_presence::embeddings=debug` (the last logs one summary
  line per embeddings request: inputs, cache hits, shared and repeated inputs, and the bytes
  and tokens sent to the provider or saved). Unset, nothing is logged.
- **Strict schema.** Unknown keys, duplicate keys, several YAML documents, and a file over
  4 MiB are rejected.
- **Optional sections.** `storage`, `oidc`, `administration`, `project_access`, `presence`
  and `services` are off when absent and on when present. Add `enabled: false` to keep a
  section in the file but turn it off; its routes then return 404.

Run `graphit-broker check-config --config config.yaml` after every change.

## Annotated example

This file runs a complete deployment: PostgreSQL, the Broker's own OpenID Provider with local
passwords and one company IdP, the administration console, S3 credentials, project and
presence APIs, and a remote embeddings provider. Remove the sections you do not need.

```yaml
server:
  address: 0.0.0.0:8080                  # listener (default 0.0.0.0:8080)
  public_url: https://broker.example.com # public origin; HTTP only for loopback hosts

database:
  backend: postgres                      # postgres | mysql | sqlite (required, no default)
  host: db.internal
  port: 5432
  database: graphit
  username: graphit_broker
  password: ${BROKER_DATABASE_PASSWORD:?required}
  ca_file: postgres-ca.pem               # TLS is always verified against this CA
  pool:
    max_connections: 8                    # every pool key has a default; see below

auth:
  audience: graphit-broker               # audience of Broker access tokens
  kid: broker-2026-11
  pkcs8_file: signing.pk8                # Ed25519 PKCS#8 DER
  pepper: ${BROKER_PEPPER:?at least 32 random bytes}
  local:                                  # local users (passwords + TOTP)
    login:
      enabled: true
    mfa:
      required: true
  oidc:                                   # upstream identity providers
    - id: corp
      enabled: true
      issuer: https://login.example.com
      audiences: [graphit-broker]
      required_scopes: []
      allowed_algorithms: [RS256]
      access_policy:
        type: resource_audience
        id_token_audiences: [graphit-broker-web]
      claims:
        subject: sub
        username: preferred_username
        name: name
        email: email
        organization: "$.org.id"
        teams: "$.groups[*]"
        scope: scope
      limits:
        token_bytes: 16384
        response_bytes: 65536
        keys: 16
        selector_bytes: 512
        claim_string_bytes: 2048
        profile_json_bytes: 8192
        teams: 64
      request_timeout: 5s
      cache_max_age: 5m
      min_refresh_interval: 30s
      allow_loopback_http: false
      browser_clients:
        - display_name: Company account
          client_id: graphit-broker-web
          client_secret: ${BROKER_CORP_CLIENT_SECRET:?required}
          redirect_url: https://broker.example.com/oauth/oidc/callback
          scopes: [profile, email]

oidc:                                     # the Broker's own OpenID Provider
  enabled: true
  cli_client_id: graphit-cli
  cli_redirect_path: /oauth/callback
  accepted_resources: [https://broker.example.com/v1]
  dynamic_registration: false
  json_bytes: 8192
  parameter_bytes: 8192
  request_timeout: 10s

administration:
  enabled: true
  request_timeout: 5s
  response_json_bytes: 1048576
  cookie:
    enabled: true

storage:
  routes:
    primary:
      bucket: graphit-projects
      base_prefix: graphit
      region: eu-west-1
      role_arn: arn:aws:iam::123456789012:role/graphit-broker-sts

project_access:
  enabled: true
  required_scopes: []
  body_bytes: 4096
  request_timeout: 3s

presence:
  enabled: true
  authentication:
    type: broker_jwt
  heartbeat_timeout: 30s
  broadcast_capacity: 32
  publish:
    required_scopes: []
    body_bytes: 1048576
    request_timeout: 5s
  realtime:
    required_scopes: []
    command_bytes: 1048576
    outbound_bytes: 4194304
    operation_timeout: 5s

services:
  embeddings:
    enabled: true
    dimensions: 1536
    required_scopes: []
    request_body_bytes: 2097152
    response_body_bytes: 16777216
    max_input_tokens: 8191
    cache:
      max_bytes: 4294967296
      ttl: 30d
    upstream:
      protocol: openai-embeddings-v1
      model: text-embedding-3-small
      model_revision: "2024-01"
      recipe: openai-document-query-v1
      url: https://api.openai.com/v1/embeddings
      api_key: ${OPENAI_API_KEY:?required}
      transport:
        request_body_bytes: 4194304
        response_body_bytes: 16777216
        url_bytes: 8192
        header_bytes: 32768
        header_count: 128
        max_in_flight: 16
        max_idle_per_host: 16
        idle_timeout: 60s
        max_certificates: 32
        max_certificate_bytes: 1048576
```

Repository indexing (see [repository indexing](indexing.md)) adds:

```yaml
indexing:
  enabled: true
  bot: {username: graphit-indexer}
  allowed_hosts: [github.com, gitlab.com, bitbucket.org]
  job_timeout: 1h
  lease_ttl: 2m
  retry: {max_attempts: 5, base_delay: 30s, max_delay: 30m}
  retain_snapshots: 3
  retire_grace: 1h            # default 0: retire at once
  payload_grace: 30d          # unpublished snapshots' files are deleted after this
  reconcile_interval: 6h
  max_queued_jobs: 10000
  webhook:
    body_bytes: 10485760
    debounce: 10s
    min_scan_interval: 30s
    rotation_grace: 1h
    bad_signatures_per_minute: 20
```

The `*_bytes` keys are hard size caps on request bodies, identity documents, grant lists and
stored values. They protect the server; pick values comfortably above your largest real
input.

## Key reference

"Required" means the key must be present when its section is enabled. Keys with a default may
be omitted. Keys marked "optional" turn a feature on when present.

### `server`

| Key | Default | Meaning |
|---|---|---|
| `address` | `0.0.0.0:8080` | Listen address |
| `public_url` | required | Public origin, no path, query or credentials. `https`, or `http` for a loopback host |
| `read_timeout` | `15s` | Maximum time to receive a request body |
| `write_timeout` | `60s` | Maximum time to send a response body |
| `idle_timeout` | `120s` | Idle keep-alive connection timeout |
| `shutdown_timeout` | `15s` | Drain budget after SIGTERM/SIGINT |
| `body_bytes` | 4 MiB | Default request body cap |
| `instruction_overrides_file` | `agent-instructions.json` | Where the console stores agent-instruction overrides |
| `required_artifacts_file` | `required-artifacts.json` | Where the console stores the [required Hub artifacts](administration.md#required-artifacts) |
| `usage_settings_file` | `usage-settings.json` | Where the console stores the [usage settings](administration.md#usage) |

### `database`

`backend` is required and has no default.

| Backend | Keys |
|---|---|
| `postgres` | `host`, `port`, `database`, `username`, `password`, `ca_file` required; `text_bytes` (256), `ca_bytes` (8192), `pool`, `flows` optional |
| `mysql` | MySQL 8 or MariaDB; the same keys as `postgres` |
| `sqlite` | `path`, `startup_timeout`, `operation_timeout`, `shutdown_timeout` required; `flows` optional |

```yaml
database:
  backend: mysql
  host: mysql.internal
  port: 3306
  database: graphit
  username: graphit_owner
  password: ${BROKER_DATABASE_PASSWORD:?required}
  ca_file: mysql-ca.pem
```

`pool` (PostgreSQL and MySQL) defaults: `max_connections` 8, `min_connections` 0,
`statement_cache_capacity` 100, `connect_timeout` 8s, `acquire_timeout` 5s,
`operation_timeout` 8s, `startup_timeout` 15s, `shutdown_timeout` 5s, `max_lifetime` 30m,
`idle_timeout` 5m, `statement_timeout` 10s, `lock_timeout` 10s, `idle_transaction_timeout` 15s.
`statement_timeout` and `idle_transaction_timeout` apply to PostgreSQL only; on MySQL
`lock_timeout` becomes `innodb_lock_wait_timeout` (whole seconds) and `operation_timeout`
bounds every statement.

`flows` defaults: `provider_bytes` 128, `request_bytes` 1024, `continuation_bytes` 4096. On
MySQL `continuation_bytes` is capped at 65535, the size of a `TEXT` column.

Connection URIs and in-memory SQLite paths are rejected. See
[operations](operations.md#databases) for choosing a backend.

### `auth`

| Key | Default | Meaning |
|---|---|---|
| `issuer` | `server.public_url` | Issuer of Broker tokens. Must equal `server.public_url` exactly when `oidc.enabled` |
| `audience` | required | Audience of Broker access tokens |
| `resource` | unset | A second audience that **every** `/v1` token must also carry. Leave it unset unless all clients request tokens for it: `graphit login` and web MCP tokens do not, so the Broker refuses them while it is set |
| `kid` | required | Key ID published in the JWKS |
| `pkcs8_file` | required | Signing key file |
| `key_bytes` | `8192` | Size cap of the signing key file |
| `pepper` | required | Secret of at least 32 bytes used for every credential digest and to encrypt repository secrets and people's AI credentials |
| `digest.*` | 256 / 8192 / 256 / 256 / 256 | Size caps: `pepper_bytes`, `token_bytes`, `binding_bytes`, `subject_bytes`, `recovery_bytes` |
| `service_credential_max_ttl` | `365d` | Longest lifetime of a service credential (1 hour to 5 years) |
| `local` | optional | Local users; see below |
| `oidc` | optional | List of upstream identity providers; see below |

#### `auth.local`

| Key | Default | Meaning |
|---|---|---|
| `login.enabled` | `true` in `login` | Enables password sign-in |
| `rate_limit.max_failures` | `5` | Failed attempts per username before lockout |
| `rate_limit.window` | `1m` | Window for counting failures |
| `rate_limit.lockout` | `5m` | Lockout duration |
| `rate_limit.max_concurrent` | `2` | Concurrent password hashes per process |
| `rate_limit.saturation_multiplier` | `4` | Queue size as a multiple of `max_concurrent` |
| `mfa.required` | `true` | Require TOTP for human users |
| `mfa.issuer_label` | `Graphit Broker` | Label shown in authenticator apps |
| `mfa.challenge_ttl` | `10m` | Time to finish a password change or MFA step |
| `captcha.enabled` | `true` in `captcha` | Adaptive CAPTCHA on password sign-in |
| `captcha.provider` | required when enabled | `turnstile` or `recaptcha` |
| `captcha.site_key`, `captcha.secret_key` | required when enabled | Provider keys |
| `captcha.trigger_multiplier` | `1.5` | Show the CAPTCHA once in-flight sign-ins reach `max_concurrent * multiplier`; `0` always shows it |
| `captcha.verification_timeout` | `3s` | Provider verification timeout |

#### `auth.oidc[]`

Each entry trusts one upstream issuer, both for bearer tokens sent straight to the Broker
and, when `browser_clients` is set, for browser sign-in.

| Key | Default | Meaning |
|---|---|---|
| `id` | required | Stable provider ID |
| `enabled` | `true` | On/off switch |
| `issuer`, `audiences`, `required_scopes`, `allowed_algorithms` | required | Token checks |
| `access_policy` | required | `{type: resource_audience, id_token_audiences: [...]}` or `{type: signed_marker, typ: ..., claim: {selector, value}}`: how an access token is told apart from an ID token |
| `predicates` | `[]` | Extra `{selector, value}` claims a token must carry |
| `claims` | required | Selectors for `subject`, `username`, `scope` (required) and `name`, `email`, `organization`, `teams`, `roles` (optional). A plain key or an RFC 9535 JSONPath starting with `$` |
| `limits` | required | `token_bytes`, `response_bytes`, `keys`, `selector_bytes`, `claim_string_bytes`, `profile_json_bytes`, `teams` |
| `request_timeout`, `cache_max_age`, `min_refresh_interval` | required | Discovery/JWKS fetch timing |
| `allow_loopback_http` | required | Permit an `http://` loopback issuer (development) |
| `ca_file`, `ca_bytes` | optional, together | Extra CA for the issuer |
| `browser_clients` | `[]` | Browser sign-in clients, below |

Each `browser_clients` entry has `display_name`, `client_id`, `redirect_url` (required;
`https://BROKER/oauth/oidc/callback`), `client_secret` (optional, for confidential clients),
`scopes` (default `[]`), `require_nonce` (default `true`), `claims_source` (`id_token`
default, `access_token` or `userinfo`) and `id_token_additional_audiences` (default `[]`).

When `claims.roles` is set, the token's roles replace the role assignments stored in SQL for
that user; see [authorization](authorization.md#roles).

### `oidc`

The Broker's own OpenID Provider, used by Graphit Code to sign people in.

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | |
| `cli_client_id`, `cli_redirect_path` | required | Public client ID and loopback callback path that Graphit Code uses |
| `accepted_resources` | required | Resource indicators clients may request (may be `[]`). A Graphit Code server needs `https://BROKER/v1` for its web UI sign-in and its MCP URL, such as `https://graphit.example.com/mcp`, for web MCP clients |
| `dynamic_registration` | required | Serve `POST /oauth/register`. Graphit Code's web UI sign-in and web MCP clients (Claude, ChatGPT) register their clients here; see [web MCP clients](authentication.md#web-mcp-clients) |
| `json_bytes`, `parameter_bytes`, `request_timeout` | required | Limits for the OAuth endpoints |
| `authorization_ttl` | `60s` | Lifetime of an authorization code |
| `access_ttl` | `10m` | Lifetime of access and ID tokens |
| `refresh_ttl` | `30d` | Lifetime of a refresh-token family |
| `device_code_ttl` | `10m` | Lifetime of a device code |
| `device_poll_interval` | `5s` | Minimum device polling interval |
| `body_bytes` | 32 KiB | Token endpoint body cap |
| `allowed_origins` | `[]` | Browser origins allowed by CORS; `*` matches any text, as in `https://*.example.com` |

### `administration`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Mounts the console and admin API |
| `request_timeout` | required | Time limit of each admin request |
| `response_json_bytes` | required | Largest admin response document |
| `session_ttl` | `8h` | Console session lifetime |
| `cookie_secure` | `true` | `false` is accepted only with an `http://` loopback `public_url` |
| `cookie` | optional | Browser cookie sessions for the console: `enabled` |
| `local_bearer` | optional | Accept local access and service credentials on the admin API: `enabled`, `audience`, `required_scopes` |
| `cli.provider_name` | `organization-broker` | Name used in the Graphit CLI commands that the console shows |
| `cli.profile_name` | same as `provider_name` | Profile name in those commands |

### `storage`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Serves `/v1/s3/credentials` and the Hub catalog |
| `routes` | none | Map of route name to S3 route |
| `default_route` | the only route | Route used by grants that name none. Required with two or more routes |
| `required_scopes` | `[]` | Scopes a Broker token must carry |
| `request_timeout`, `sts_timeout` | `10s`, `5s` | Request and STS call budgets |
| `head_bytes` | 16384 | Size cap |

Route keys:

| Key | Default | Meaning |
|---|---|---|
| `bucket`, `base_prefix` | required | Bucket and the prefix all object keys live under |
| `role_arn` | required | Role assumed through STS for every bucket access: issued sessions and the Broker's own Hub catalog reads ([permissions](authorization.md#storage-permissions)) |
| `region` | `us-east-1` | |
| `endpoint`, `sts_endpoint` | AWS | Override for S3-compatible services |
| `access_key_id`, `secret_access_key` | AWS default chain | Static source credentials, set both or neither. They (or the default chain) only assume `role_arn` and need no S3 permission |
| `session_duration` | `1h` | Lifetime of issued credentials |
| `session_name` | `graphit-broker` | STS role session name; issued sessions add a hash of the subject, the catalog's add `-catalog` |
| `allow_loopback_http` | `false` | Allow an `http://` loopback endpoint (development) |
| `conditional_delete` | `false` | Tell clients the store supports `If-Match` on DELETE |

### `project_access`

`enabled`, `required_scopes`, `body_bytes` and `request_timeout`, all
required when enabled. Serves `POST /v1/project/access/authorize`.

### `presence`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Serves instance inventory and `/v1/realtime` |
| `authentication.type` | required | `broker_jwt` (Broker access tokens, and local access tokens and service credentials of `auth.audience`, so a Graphit Code server signed in with a service credential publishes presence) or `local_opaque` (only local bearers of `authentication.audience`) |
| `authentication.audience` | required for `local_opaque` | The local bearer audience |
| `heartbeat_timeout`, `broadcast_capacity` | required | Realtime liveness (a connection silent this long is closed; Pings go out every third of it, and each connection's grant is re-checked once per period) and the per-project signal buffer |
| `publish` | required | `required_scopes`, `body_bytes`, `request_timeout` |
| `realtime` | required | `required_scopes`, `command_bytes`, `outbound_bytes`, `operation_timeout` |

Grants, local bearers and inventories are read as plain rows, and the compiled grant policy is
reused while the grants revision is unchanged.

### `services.embeddings`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | |
| `dimensions` | required | Vector length. For a local model it must match the manifest |
| `max_batch` | `256` | Inputs per request |
| `max_input_bytes` | 1 MiB | Total input bytes per request |
| `max_input_tokens` | required for a remote provider; the manifest's `max_tokens` for a local model | The model's input window in tokens. Discovery publishes it so Graphit Code splits texts to fit; a local model may declare less than its manifest, never more |
| `request_timeout` | `45s` | |
| `required_scopes`, `request_body_bytes`, `response_body_bytes` | required | Limits |
| `cache.enabled` | `true` | The persistent cache below. Off, every input goes to the provider and nothing is stored |
| `cache.max_entries` | `1000000` | Most vectors kept, over every space |
| `cache.max_bytes` | `4294967296` (4 GiB) | Most vector bytes kept, over every space (4 bytes per dimension per vector) |
| `cache.ttl` | `30d` | A vector unused for this long is removed |
| `cache.flush_interval` | `30s` | How often each replica writes last-use times and counters, and sweeps |
| `upstream` | required | Provider, below |

**Embedding cache.** Vectors are kept in the Broker database, so every replica behind a load
balancer shares them. An entry is keyed by the embedding space, the input type (`document`
or `query`) and the SHA-256 of the exact input text; the text is never stored. The space is
a digest of the provider protocol, its endpoints (or the local manifest digest), the provider
model, `model`, `model_revision`, `recipe`, `dimensions` and `send_dimensions`: changing any
of them starts an empty space and never reuses a vector. Vectors are stored as little-endian
32-bit floats. A request reads every input from the cache, embeds identical inputs once, waits
for inputs another request of the same replica is already embedding, and sends only the rest
to the provider; the answer keeps the request order. Hits do not write: each replica records
last use in memory and writes it every `flush_interval`. After a flush in which it stored
vectors (and at least hourly), a replica removes entries unused for `ttl`, then the least
recently used ones until the cache fits `max_entries` and `max_bytes`. Replicas sweeping at
once may each evict, so the cache can briefly fall below its limits.

### `services.rerank`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | |
| `max_documents` | `1000` | Documents per request |
| `max_document_bytes` | 1 MiB | Bytes per document |
| `max_batch` | required | Documents per upstream call |
| `request_timeout` | `45s` | |
| `cache.ttl`, `cache.max_entries` | `5m`, `1000` | In-memory response cache |
| `dimensions` | optional | Required when the upstream is an embeddings provider (cosine scoring) |
| `required_scopes`, `request_body_bytes`, `response_body_bytes` | required | Limits |
| `upstream` | required | Provider, below |

### `indexing`

Repository indexing: registration in the console, webhooks and the worker job API. Absent or
`enabled: false`, none of it is served. It needs `administration`. See
[repository indexing](indexing.md).

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | |
| `bot.username` | `graphit-indexer` | The local service identity that publishes; created at startup |
| `allowed_hosts` | `github.com`, `gitlab.com`, `bitbucket.org` | Hosts a repository's SSH or HTTPS URL may name |
| `job_timeout` | `1h` | A job's deadline; its token expires then |
| `lease_ttl` | `2m` | How long a lease lasts without a heartbeat (at least `10s`) |
| `retry.max_attempts` | `5` | Attempts before a job fails (1–20) |
| `retry.base_delay`, `retry.max_delay` | `30s`, `30m` | Exponential backoff with jitter between attempts |
| `retain_snapshots` | `3` | Snapshots per branch and type the catalogue keeps besides `latest` (1–100); workers unpublish older ones |
| `retire_grace` | `0` | How long a deleted or unmarked branch keeps its snapshots before a `retire` job unpublishes them |
| `payload_grace` | `30d` | How long an unpublished snapshot's files stay in storage (installed contexts read them directly) before a `gc` job deletes them |
| `reconcile_interval` | `6h` | Every pinned repository is scanned at least this often (at least `1m`) |
| `max_queued_jobs` | `10000` | Jobs that may wait at once; more are refused with `queue_full` |
| `webhook.body_bytes` | `10485760` | Webhook body cap |
| `webhook.debounce` | `10s` | Delay before a webhook's scan starts |
| `webhook.min_scan_interval` | `30s` | Least time between two scans of one repository |
| `webhook.rotation_grace` | `1h` | How long the previous secret still verifies after a rotation |
| `webhook.bad_signatures_per_minute` | `20` | Bad signatures per repository per minute (three times this per address) before `429 rate_limited` |
| `request_timeout` | `10s` | Worker API requests, besides a lease's long poll |

Job tokens are issued for `auth.audience` with every scope `storage.required_scopes`,
`services.embeddings.required_scopes` and `services.rerank.required_scopes` name, so they pass
those routes. Webhook secrets and provider API tokens are encrypted under `auth.pepper`.
Provider API tokens are set in the console, not in this file.

### `upstream` (embeddings and rerank)

| `protocol` | Service | Provider |
|---|---|---|
| `openai`, `openai-compatible`, `openai-embeddings-v1` | both | OpenAI or any OpenAI-compatible embeddings API |
| `cohere-embed-v2` | both | Cohere embeddings |
| `voyage-embeddings-v1` | both | Voyage embeddings |
| `google`, `gemini`, `google-embed-content-v1beta`, `gemini-embed-content-v1beta` | both | Google Gemini embeddings |
| `cohere`, `cohere-v2` | rerank | Cohere rerank |
| `jina`, `jina-v1` | rerank | Jina rerank |
| `voyage`, `voyage-v1` | rerank | Voyage rerank |
| `graphit-rerank-v1` | rerank | Another Graphit rerank service |
| `gguf-embeddinggemma2` | embeddings | Local GGUF model |
| `gguf-bge-reranker-v2-m3` | rerank | Local GGUF model |

Rerank with an embeddings protocol scores documents by cosine similarity of their vectors.

Remote providers use `model`, `model_revision`, `recipe` and `url` (all required), `api_key`,
`api_key_header` and `api_key_scheme` (default `Authorization: Bearer`, Google uses its own
header), `send_dimensions` (default `false`) and `transport` (required). Every `transport` key
is optional: `request_body_bytes` (4 MiB) and `response_body_bytes` (64 MiB) bound each
provider call, `max_in_flight` (16) caps concurrent calls, `max_idle_per_host` (8) and
`idle_timeout` (`90s`) size the connection pool, `url_bytes`, `header_bytes` and
`header_count` bound the configured endpoint and headers, and `ca_file` adds trusted roots
(at most `max_certificates`, file at most `max_certificate_bytes`). HTTPS is required unless
`allow_loopback_http` is set and the endpoint is a loopback address. Redirects and proxies are
not followed. `graphit-rerank-v1` also takes `max_documents`, which must match the upstream
service, and checks that each answer names the configured `model`.

The model, `model_revision`, `recipe` and dimensions of `services.embeddings` identify the
vector space; discovery advertises it as `space_id`. Changing any of them starts a new space,
and clients reindex. Changing the provider, its endpoint or `send_dimensions` keeps
`space_id` but starts a new cache space, so no vector from the old provider is served.

#### Local models

Local GGUF models run inside the Broker process on llama.cpp (the `llama-cpp-2` crate). They
use `model`, `directory`, `manifest_file` and `max_artifact_bytes` (required), plus `device`
(`cpu` default, `auto`, `vulkan`, `metal`), `device_id` (`0`), `threads` (half the logical CPUs),
`queue_capacity` (`8`), `idle_timeout_seconds` (`300`), `recipe` (derived from the manifest)
and `manifest_limits` (defaults: 64 KiB manifest, 16 artifacts, 8192 tokens).

- `manifest_file` is a `graphit-model/v1` manifest naming the runtime, the GGUF file inside
  `directory`, its SHA-256 digest and its recipe. `model` must equal the manifest `id`.
- Nothing loads at startup. The first request that misses the cache checks the file size
  against the manifest minimum and `max_artifact_bytes`, verifies the digest and loads the
  model. It stays resident until it has been idle for `idle_timeout_seconds`.
- One inference runs at a time per model with `threads` threads; up to `queue_capacity`
  requests wait, and further requests fail with `503 upstream_failed`. A request that times
  out stops its model work at the next text, document or window boundary.
- `gguf-embeddinggemma2` prefixes queries with `task: search result | query: ` and documents
  with `title: none | text: `, mean-pools, L2-normalizes and, for 128/256/512 dimensions,
  truncates and normalizes again. A document longer than the model window is split into
  windows that each repeat the prefix; their means are averaged by token count. A query
  longer than the window fails.
- `gguf-bge-reranker-v2-m3` scores each `<s> query </s></s> document </s>` pair through the
  classification head, truncating the longer side first, and applies the manifest's `score`
  transform (`raw_logit` or `sigmoid`).
- `device: vulkan` needs a Linux or Windows package (or a build with the `vulkan` feature)
  and a Vulkan driver; `metal` is macOS only. `auto` uses the selected GPU when there is one
  and the CPU otherwise. The status page (`models.*.backend`) and the log line
  `local model loaded: … backend=` name the backend in use.

See [getting started](getting-started.md#local-models-optional) and
[`examples/local-models.yaml`](../examples/local-models.yaml).
