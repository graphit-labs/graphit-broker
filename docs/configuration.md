# Configuration

The Broker reads one YAML file. It is the only source of deployment settings: nothing is
read from the database, and changes take effect on restart. The administration console shows
a read-only copy with secrets replaced by `[configured-secret]`.

## How the file is read

- **Location.** `--config FILE`, else `GRAPHIT_BROKER_CONFIG`, else
  `~/.graphit/broker/config.yaml`. `GRAPHIT_GLOBAL_DIR` replaces `~/.graphit`.
- **Environment variables.** `${NAME}`, `${NAME:-fallback}` and `${NAME:?message}` are
  expanded inside unquoted values after the YAML is parsed, so a variable can never add keys.
  Quoted values stay literal. An unset variable without a fallback is an error; the
  `?message` text is never printed, so it is safe to describe a secret there.
- **Paths.** Key, CA, database and model paths are relative to the directory that holds the
  config file. Absolute paths and `~/` are also accepted.
- **Durations** use human units: `500ms`, `10s`, `5m`, `8h`, `30d`. Zero is rejected.
- **Strict schema.** Unknown keys, duplicate keys, several YAML documents, and a file over
  4 MiB are rejected.
- **Optional sections.** `oidc`, `administration`, `project_access`, `presence` and
  `services` are off when absent. Each also has an `enabled` flag; while it is `false` its
  routes return 404.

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
  backend: postgres                      # postgres | sqlite (required, no default)
  host: db.internal
  port: 5432
  database: graphit
  username: graphit_broker
  password: ${BROKER_DATABASE_PASSWORD:?required}
  ca_file: postgres-ca.pem               # TLS is always verified against this CA
  text_bytes: 256
  ca_bytes: 8192
  pool:
    max_connections: 8
    min_connections: 0
    statement_cache_capacity: 100
    connect_timeout: 8s
    acquire_timeout: 5s
    operation_timeout: 8s
    startup_timeout: 15s
    shutdown_timeout: 5s
    max_lifetime: 30m
    idle_timeout: 5m
    statement_timeout: 10s
    lock_timeout: 10s
    idle_transaction_timeout: 15s
  flows:                                  # size caps for stored login-flow fields
    provider_bytes: 128
    request_bytes: 1024
    continuation_bytes: 4096

auth:
  issuer: https://broker.example.com     # must equal server.public_url when oidc is enabled
  audience: graphit-broker               # audience of Broker access tokens
  resource: https://broker.example.com/v1 # optional extra accepted audience
  kid: broker-2026-11
  pkcs8_file: signing.pk8                # Ed25519 PKCS#8 DER
  key_bytes: 8192
  pepper: ${BROKER_PEPPER:?at least 32 random bytes}
  digest:
    pepper_bytes: 256
    token_bytes: 8192
    binding_bytes: 256
    subject_bytes: 256
    recovery_bytes: 256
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
  username_bytes: 128
  subject_bytes: 512
  role_bytes: 128
  roles: 16
  rows: 500
  profile_json_bytes: 8192
  grants_json_bytes: 262144
  response_json_bytes: 1048576
  cookie:
    enabled: true
    text_bytes: 2048
    csrf_bytes: 43
    team_bytes: 512
    max_teams: 64
    teams_json_bytes: 16384
    roles_json_bytes: 8192

storage:
  enabled: true
  required_scopes: []
  request_timeout: 10s
  sts_timeout: 5s
  identity_json_bytes: 8192
  grants_json_bytes: 262144
  head_bytes: 16384
  routes:
    primary:
      bucket: graphit-projects
      base_prefix: graphit
      region: eu-west-1
      role_arn: arn:aws:iam::123456789012:role/graphit-broker-sts

project_access:
  enabled: true
  required_scopes: []
  grants_json_bytes: 262144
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
    grants_json_bytes: 262144
    body_bytes: 1048576
    request_timeout: 5s
  read:
    required_scopes: []
    grants_json_bytes: 262144
    inventory_json_bytes: 1048576
    request_timeout: 5s
  realtime:
    required_scopes: []
    grants_json_bytes: 262144
    inventory_json_bytes: 1048576
    command_bytes: 1048576
    outbound_bytes: 4194304
    operation_timeout: 5s

services:
  embeddings:
    enabled: true
    revision: openai-small-v1             # change it when vectors stop being comparable
    dimensions: 1536
    required_scopes: []
    request_body_bytes: 2097152
    response_body_bytes: 16777216
    identity_json_bytes: 65536
    grants_json_bytes: 1048576
    vector_json_bytes: 65536
    metadata_bytes: 8192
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

### `database`

`backend` is required and has no default.

| Backend | Keys |
|---|---|
| `postgres` | `host`, `port`, `database`, `username`, `password`, `ca_file`, `text_bytes`, `ca_bytes`, `pool`, `flows`, all required |
| `sqlite` | `path`, `startup_timeout`, `operation_timeout`, `shutdown_timeout`, `flows`, all required |

`pool` (PostgreSQL) requires every key: `max_connections`, `min_connections`,
`statement_cache_capacity`, `connect_timeout`, `acquire_timeout`, `operation_timeout`,
`startup_timeout`, `shutdown_timeout`, `max_lifetime`, `idle_timeout`, `statement_timeout`,
`lock_timeout`, `idle_transaction_timeout`.

`flows` requires `provider_bytes`, `request_bytes` and `continuation_bytes`.

Connection URIs and in-memory SQLite paths are rejected. MySQL is not accepted yet; see
[operations](operations.md#databases).

### `auth`

| Key | Default | Meaning |
|---|---|---|
| `issuer` | required | Issuer of Broker tokens. Must equal `server.public_url` exactly when `oidc.enabled` |
| `audience` | required | Audience of Broker access tokens |
| `resource` | optional | Additional accepted audience, for example an MCP resource URL |
| `kid` | required | Key ID published in the JWKS |
| `pkcs8_file`, `key_bytes` | required | Signing key file and its size cap |
| `pepper` | required | Secret of at least 32 bytes used for every credential digest |
| `digest.*` | required | Size caps: `pepper_bytes`, `token_bytes`, `binding_bytes`, `subject_bytes`, `recovery_bytes` |
| `service_credential_max_ttl` | `365d` | Longest lifetime of a service credential (1 hour to 5 years) |
| `local` | optional | Local users; see below |
| `oidc` | optional | List of upstream identity providers; see below |

#### `auth.local`

| Key | Default | Meaning |
|---|---|---|
| `login.enabled` | required in `login` | Enables password sign-in |
| `rate_limit.max_failures` | `5` | Failed attempts per username before lockout |
| `rate_limit.window` | `1m` | Window for counting failures |
| `rate_limit.lockout` | `5m` | Lockout duration |
| `rate_limit.max_concurrent` | `2` | Concurrent password hashes per process |
| `rate_limit.saturation_multiplier` | `4` | Queue size as a multiple of `max_concurrent` |
| `mfa.required` | `true` | Require TOTP for human users |
| `mfa.issuer_label` | `Graphit Broker` | Label shown in authenticator apps |
| `mfa.challenge_ttl` | `10m` | Time to finish a password change or MFA step |
| `captcha.enabled` | required in `captcha` | Adaptive CAPTCHA on password sign-in |
| `captcha.provider` | required when enabled | `turnstile` or `recaptcha` |
| `captcha.site_key`, `captcha.secret_key` | required when enabled | Provider keys |
| `captcha.trigger_multiplier` | `1.5` | Show the CAPTCHA once in-flight sign-ins reach `max_concurrent * multiplier`; `0` always shows it |
| `captcha.verification_timeout` | `3s` | Provider verification timeout |

#### `auth.oidc[]`

Each entry trusts one upstream issuer, both for bearer tokens sent straight to the Broker
and, when `browser_clients` is set, for browser sign-in.

| Key | Default | Meaning |
|---|---|---|
| `id`, `enabled` | required | Stable provider ID and on/off switch |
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
| `enabled` | required | |
| `cli_client_id`, `cli_redirect_path` | required | Public client ID and loopback callback path that Graphit Code uses |
| `accepted_resources` | required | Resource indicators clients may request (may be `[]`) |
| `dynamic_registration` | required | Serve `POST /oauth/register` |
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
| `enabled` | required | Mounts the console and admin API |
| `request_timeout`, `username_bytes`, `subject_bytes`, `role_bytes`, `roles`, `rows`, `profile_json_bytes`, `grants_json_bytes`, `response_json_bytes` | required | Limits for admin reads and writes |
| `session_ttl` | `8h` | Console session lifetime |
| `cookie_secure` | `true` | `false` is accepted only with an `http://` loopback `public_url` |
| `cookie` | optional | Browser cookie sessions for the console: `enabled`, `text_bytes`, `csrf_bytes`, `team_bytes`, `max_teams`, `teams_json_bytes`, `roles_json_bytes` |
| `local_bearer` | optional | Accept local access and service credentials on the admin API: `enabled`, `audience`, `identity_json_bytes`, `required_scopes` |
| `cli.provider_name` | `organization-broker` | Name used in the Graphit CLI commands that the console shows |
| `cli.profile_name` | same as `provider_name` | Profile name in those commands |

### `storage`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | required | Serves `/v1/s3/credentials` and the Hub catalog |
| `routes` | required | Map of route name to S3 route |
| `default_route` | the only route | Route used by grants that name none. Required with two or more routes |
| `required_scopes`, `request_timeout`, `sts_timeout`, `identity_json_bytes`, `grants_json_bytes`, `head_bytes` | required | Limits |

Route keys:

| Key | Default | Meaning |
|---|---|---|
| `bucket`, `base_prefix` | required | Bucket and the prefix all object keys live under |
| `role_arn` | required | Role assumed through STS for every issued session |
| `region` | `us-east-1` | |
| `endpoint`, `sts_endpoint` | AWS | Override for S3-compatible services |
| `access_key_id`, `secret_access_key` | AWS default chain | Static source credentials, set both or neither |
| `session_duration` | `1h` | Lifetime of issued credentials |
| `session_name` | `graphit-broker` | STS role session name |
| `allow_loopback_http` | `false` | Allow an `http://` loopback endpoint (development) |
| `conditional_delete` | `false` | Tell clients the store supports `If-Match` on DELETE |

### `project_access`

`enabled`, `required_scopes`, `grants_json_bytes`, `body_bytes` and `request_timeout`, all
required when enabled. Serves `POST /v1/project/access/authorize`.

### `presence`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | required | Serves instance inventory and `/v1/realtime` |
| `authentication.type` | required | `broker_jwt` (Broker access tokens) or `local_opaque` (local access and service credentials) |
| `authentication.audience`, `.identity_json_bytes`, `.list` | required for `local_opaque` | `list` configures `GET /v1/instances`: `required_scopes`, `grants_json_bytes`, `inventory_json_bytes`, `query_bytes`, `request_timeout` |
| `heartbeat_timeout`, `broadcast_capacity` | required | Publisher liveness and per-channel buffer |
| `publish` | required | `required_scopes`, `grants_json_bytes`, `body_bytes`, `request_timeout` |
| `read` | required | `required_scopes`, `grants_json_bytes`, `inventory_json_bytes`, `request_timeout` |
| `realtime` | required | `required_scopes`, `grants_json_bytes`, `inventory_json_bytes`, `command_bytes`, `outbound_bytes`, `operation_timeout` |

### `services.embeddings`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | required | |
| `revision` | required for remote providers | Name of the vector space. Change it whenever vectors stop being comparable. Local models default to the model ID; the Broker appends the manifest digest |
| `dimensions` | required | Vector length. For a local model it must match the manifest |
| `max_batch` | `256` | Inputs per request |
| `max_input_bytes` | 1 MiB | Bytes per input |
| `request_timeout` | `45s` | |
| `required_scopes`, `request_body_bytes`, `response_body_bytes`, `identity_json_bytes`, `grants_json_bytes`, `vector_json_bytes`, `metadata_bytes` | required | Limits |
| `upstream` | required | Provider, below |

### `services.rerank`

| Key | Default | Meaning |
|---|---|---|
| `enabled` | required | |
| `revision` | required for remote providers | Name of the scoring configuration. Local models default to the model ID plus the manifest digest |
| `max_documents` | `1000` | Documents per request |
| `max_document_bytes` | 1 MiB | Bytes per document |
| `max_batch` | required | Documents per upstream call |
| `request_timeout` | `45s` | |
| `cache.ttl`, `cache.max_entries` | `5m`, `1000` | In-memory response cache |
| `dimensions` | optional | Required when the upstream is an embeddings provider (cosine scoring) |
| `required_scopes`, `request_body_bytes`, `response_body_bytes`, `identity_json_bytes`, `grants_json_bytes` | required | Limits |
| `upstream` | required | Provider, below |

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
header), `send_dimensions` (default `false`) and `transport` (required; the caps shown in the
example plus optional `allow_loopback_http` and `ca_file`). `graphit-rerank-v1` also takes
`service_revision` and `max_documents`, which must match the upstream service.

Local GGUF models use `model`, `directory`, `manifest_file`, `max_artifact_bytes` and
`manifest_limits` (required), plus `device` (`cpu` default, `auto`, `cuda`, `metal`),
`device_id` (`0`), `threads` (half the logical CPUs), `queue_capacity` (`8`),
`idle_timeout_seconds` (`300`) and `recipe` (derived from the manifest). See
[getting started](getting-started.md#local-models-optional) and
[`examples/local-models.yaml`](../examples/local-models.yaml).
