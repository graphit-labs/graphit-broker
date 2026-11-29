# HTTP API

All bodies are JSON. Authenticate with `Authorization: Bearer TOKEN` (see
[authentication](authentication.md#tokens-the-broker-accepts) for which tokens each API
accepts). Requests reject unknown and duplicate fields. A route whose feature is disabled
returns 404.

## Errors

```json
{"error":{"code":"forbidden"}}
```

Embeddings, rerank and admin errors also carry a `message` and a `request_id`. Common codes:
`invalid_json` / `invalid_request` (400), `unauthenticated` (401, with `WWW-Authenticate: Bearer`),
`forbidden` and `insufficient_scope` (403), `capability_disabled` (404), `request_too_large`
(413), `authorization_unavailable` (503), `upstream_failed` (502) and `deadline` (504).
Errors never include tokens, provider responses or secrets.

## Endpoint list

| Method | Path | Enabled by | Purpose |
|---|---|---|---|
| GET | `/healthz` | always | Liveness: `{"status":"ok"}` |
| GET | `/readyz` | always | Readiness: `{"status":"ready"}` or 503 `{"status":"not_ready"}` |
| GET | `/v1/oidc/keys` | always | JWKS of the Broker signing key |
| GET | `/.well-known/graphit-broker` | `oidc` or any service | Graphit client discovery |
| GET | `/.well-known/openid-configuration` | `oidc` | OpenID Provider metadata |
| | `/oauth/*` | `oidc` | OAuth and OIDC endpoints, see [authentication](authentication.md#endpoints) |
| POST | `/v1/s3/credentials` | `storage` | Temporary S3 credentials |
| GET | `/v1/hub/catalog/projects` | `storage` | Projects visible to the caller |
| POST | `/v1/project/access/authorize` | `project_access` | Check one project permission |
| POST | `/v1/embeddings` | `services.embeddings` | Embeddings |
| POST | `/v1/rerank` | `services.rerank` | Rerank |
| PUT, GET, HEAD | `/v1/instances/{id}/inventory` | `presence` | Register or read an instance's inventory |
| GET | `/v1/instances` | `presence` with `local_opaque` | List instances you may read |
| GET | `/v1/realtime` | `presence` | WebSocket for live project state |
| GET | `/v1/agent-instructions` | `administration.cookie` | Active agent-instruction overrides |
| | `/admin/`, `/admin/api/v1/*`, `/admin/auth/*` | `administration` | Console and admin API, see [administration](administration.md#administration-api) |

## Discovery

`GET /.well-known/graphit-broker` tells Graphit Code how to sign in and which services exist:

```json
{
  "version": "1",
  "issuer": "https://broker.example.com",
  "authentication": {
    "type": "oidc",
    "issuer": "https://broker.example.com",
    "client_id": "graphit-cli",
    "scopes": ["openid", "profile", "email", "offline_access"],
    "audiences": ["graphit-broker"],
    "access_token_audience": "graphit-broker",
    "redirect_uri_path": "/oauth/callback",
    "mcp_resources": ["https://broker.example.com/v1"]
  },
  "services": {
    "s3_credentials": {"protocol": "graphit-s3-credentials-v3", "path": "/v1/s3/credentials"},
    "embeddings": {"protocol": "graphit-embeddings-v1", "path": "/v1/embeddings",
      "revision": "openai-small-v1", "model": "text-embedding-3-small", "model_revision": "2024-01",
      "recipe": "openai-document-query-v1", "dimensions": 1536, "max_batch": 256,
      "max_input_bytes": 1048576},
    "rerank": {"protocol": "graphit-rerank-v1", "path": "/v1/rerank", "revision": "rerank-v1",
      "model": "rerank-v3.5", "model_revision": "2024-12", "recipe": "cohere-rerank-v1",
      "max_documents": 1000}
  }
}
```

`authentication` is present only when `oidc` is enabled; each service only when enabled.

## Storage credentials

`POST /v1/s3/credentials`

```json
{"scope":"project","project_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","module":"task"}
{"scope":"user","module":"memory","installation_id":"laptop-1"}
{"scope":"hub","module":"hub"}
```

Project modules are `task`, `memory`, `knowledge`, `ast` and `hub`. See
[authorization](authorization.md#storage-credentials) for how the grant decides the result.

```json
{
  "access_key_id": "ASIA...",
  "secret_access_key": "...",
  "session_token": "...",
  "expires_at": "2026-11-28T18:00:00Z",
  "bucket": "graphit-projects",
  "region": "eu-west-1",
  "endpoint": "https://s3.eu-west-1.amazonaws.com",
  "conditional_delete": false,
  "copy_if_not_exists": "multipart",
  "prefixes": ["graphit"],
  "authorization_revision": "7",
  "scope": "project",
  "project_id": "01ARZ3NDEKTSV4RRFFQ69G5FAV",
  "module": "task"
}
```

`prefixes` holds the route's `base_prefix`; object keys are the scope roots below it.
`conditional_delete` says whether DELETE honours `If-Match`. `copy_if_not_exists` tells the
client how to copy without overwriting. User-scope responses also echo `installation_id`.
Every call issues a new session; the response is `Cache-Control: no-store`.

## Hub catalog

`GET /v1/hub/catalog/projects?name_prefix=plat&limit=50&cursor=...` (also `id=ULID`)

```json
{"v":1,"subject":"https://login.example.com|00u123",
 "projects":[{"id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","name":"platform"}],
 "next_cursor":null}
```

Lists the projects whose `hub` grant matches the caller, read from each project's Hub
metadata in storage. Anonymous calls are allowed when an anonymous grant exists.

## Project access check

`POST /v1/project/access/authorize` with a Broker access token:

```json
{"project_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","module":"memory","action":"write"}
```

200 means allowed:

```json
{"subject":{"issuer":"https://broker.example.com","subject":"..."},
 "project_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","module":"memory","action":"write"}
```

403 means no grant matches. `hub` accepts only `read`.

## Embeddings

`POST /v1/embeddings`

```json
{"input":["first text","second text"],"input_type":"document"}
```

`input_type` is `document` (default) or `query`; the Broker maps it to the provider's
asymmetric modes. The model is chosen by configuration; a `model` field is rejected.

```json
{"object":"list",
 "data":[{"object":"embedding","index":0,"embedding":[0.01,-0.02]}],
 "graphit":{"revision":"openai-small-v1","model":"text-embedding-3-small",
            "model_revision":"2024-01","recipe":"openai-document-query-v1","dimensions":1536}}
```

A `usage` object from the provider is included when it reports one. Headers:
`X-Graphit-Embedding-Revision`, `X-Graphit-Embedding-Dimensions` and
`X-Graphit-Cache: HIT|MISS`. Vectors are cached in the database by input hash and model
identity; only missing inputs go to the provider.

## Rerank

`POST /v1/rerank`

```json
{"query":"atomic authorization","documents":["doc a","doc b"],"top_n":1}
```

`top_n` is optional (all documents when omitted or 0).

```json
{"results":[{"index":1,"relevance_score":0.87}],
 "graphit":{"revision":"rerank-v1","model":"rerank-v3.5","model_revision":"2024-12",
            "recipe":"cohere-rerank-v1"}}
```

Headers: `X-Graphit-Rerank-Revision` and `X-Graphit-Cache: HIT|MISS`. Complete responses are
cached in memory for `cache.ttl`.

## Instance inventory

A Graphit installation (an "instance") registers which projects and versions it serves:

`PUT /v1/instances/{id}/inventory`

```json
{"projects":[{"project_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","versions":["main"]}]}
```

`GET` (or `HEAD`) on the same path returns the stored inventory to its owner. With
`local_opaque` authentication, `GET /v1/instances` lists the instances on projects the
caller may read.

## Realtime

`GET /v1/realtime` upgrades to a WebSocket. Send one `Authorization` header, then send the
first text command right away; the server replies `welcome` once it accepts it.

Publish the full live state of an instance (send the whole snapshot on every update):

```json
{"op":"publish","instance_id":"laptop-1","project_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV",
 "version":"main","snapshot":{"project_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","generated_at":"1000000",
 "sections":{"tasks":{...},"sessions":{...},"memories":{...},"knowledge":{...}}}}
```

Subscribe to a project, optionally narrowed to one instance or version:

```json
{"op":"subscribe","project_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","instance_id":"laptop-1"}
```

```json
{"type":"welcome","heartbeat_timeout_ns":"30000000000"}
```

A subscriber then receives the full view of the matching publishers, and a new full view
whenever one of them changes. A subscriber may send `{"op":"heartbeat"}`: the server checks
its access to the project again and replies only if that fails.

The server sends a WebSocket Ping every third of `heartbeat_timeout`. A connection that sends
no frame at all (a Pong counts) for `heartbeat_timeout` is closed, and its publication leaves
the view; so does one whose token expires. The role and project of a connection cannot
change. On lost authorization the server sends an error frame and closes with code 1008.

## Agent instructions

`GET /v1/agent-instructions` returns the active overrides:

```json
{"version":1,"templates":{"skills/ast/entry.md":"..."}}
```
