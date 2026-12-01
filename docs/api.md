# HTTP API

All bodies are JSON. Authenticate with `Authorization: Bearer TOKEN` (see
[authentication](authentication.md#tokens-the-broker-accepts) for which tokens each API
accepts). Requests reject unknown and duplicate fields. A route whose feature is disabled
returns 404.

## Errors

Every JSON route except the OAuth and OIDC endpoints answers a failure with:

```json
{"error":{"code":"forbidden","message":"access denied"}}
```

The status follows from the kind of failure; clients match on `code`.

| Kind | Status |
|---|---|
| unauthenticated | 401, with `WWW-Authenticate: Bearer` |
| forbidden | 403 |
| not found | 404 |
| conflict | 409 |
| invalid | 400 |
| unavailable | 503 |
| internal | 500 |

Two statuses come from HTTP itself: 413 `body_too_large` for a body over the route's limit
and 405 `method_not_allowed`. Common codes: `invalid_json` and `invalid_request` (400),
`unauthenticated` (401), `forbidden` and `insufficient_scope` (403), `capability_disabled`
(404), `authorization_unavailable`, `upstream_failed` and `deadline` (503). Errors never
include tokens, provider responses or secrets.

## Endpoint list

| Method | Path | Enabled by | Purpose |
|---|---|---|---|
| GET | `/healthz` | always | `{"status":"ok"}` while serving, 503 `{"status":"draining"}` during shutdown |
| GET | `/v1/oidc/keys` | always | JWKS of the Broker signing key |
| GET | `/.well-known/openid-configuration` | `oidc` | OpenID Provider metadata and Graphit client discovery |
| GET | `/.well-known/oauth-authorization-server` | `oidc` | The same document, as OAuth authorization server metadata (RFC 8414) |
| | `/oauth/*` | `oidc` | OAuth and OIDC endpoints, see [authentication](authentication.md#endpoints) |
| POST | `/v1/s3/credentials` | `storage` | Temporary S3 credentials |
| GET | `/v1/hub/catalog/projects` | `storage` | Projects visible to the caller |
| POST | `/v1/project/access/authorize` | `project_access` | Check one project permission |
| POST | `/v1/embeddings` | `services.embeddings` | Embeddings |
| POST | `/v1/rerank` | `services.rerank` | Rerank |
| PUT | `/v1/instances/{id}/inventory` | `presence` | Register an instance's inventory |
| GET | `/v1/realtime` | `presence` | WebSocket for live project state |
| GET | `/v1/agent-instructions` | `administration.cookie` | Active agent-instruction overrides |
| | `/admin/`, `/admin/api/v1/*`, `/admin/auth/*` | `administration` | Console and admin API, see [administration](administration.md#administration-api) |

## Discovery

`GET /.well-known/openid-configuration` is the standard OpenID Provider metadata;
`GET /.well-known/oauth-authorization-server` returns the same document for OAuth clients
such as web MCP connectors. Its `graphit` member tells Graphit Code how to sign in and which
services exist:

```json
{
  "issuer": "https://broker.example.com",
  "scopes_supported": ["openid", "profile", "email", "offline_access"],
  "...": "the other OpenID Provider members",
  "graphit": {
    "client_id": "graphit-code",
    "audience": "graphit-broker",
    "redirect_path": "/callback",
    "resources": ["https://broker.example.com/v1"],
    "services": {
      "storage": true,
      "embeddings": {"model": "embeddinggemma-2",
        "space_id": "9764a330bf9106bd5ac7911874dad4430bd01fbdc24914a76757ff61bf9abae3",
        "dimensions": 768, "max_batch": 64, "max_input_bytes": 8192},
      "rerank": {"model": "bge-reranker-v2-m3", "max_documents": 100}
    }
  }
}
```

`embeddings` and `rerank` appear only when configured; `storage` is `false` when storage
credentials are off. Without `oidc` there is no discovery document.

`space_id` names the vector space: the lowercase hex SHA-256 of
`graphit.embedding.vector-space.v1\0`, then `graphit-embeddings-v1`, the model, the model
revision and the recipe (each as its UTF-8 length in 8 little-endian bytes followed by its
bytes), then the dimensions as 4 little-endian bytes. Graphit Code derives the same value
for the vectors it stores, so a model change shows up as a new space.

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
  "prefix": "graphit",
  "conditional_delete": false,
  "copy_if_not_exists": false,
  "revision": 7
}
```

`prefix` is the route's `base_prefix`; object keys are the scope roots below it. `endpoint`
is `null` for the provider's default endpoint. `conditional_delete` says whether DELETE
honours `If-Match`. `copy_if_not_exists` is `true` when the store refuses an overwriting
copy itself; when `false`, copy without overwriting through a multipart upload. `revision`
is the authorization revision the credentials were issued under. Every call issues a new
session; the response is `Cache-Control: no-store`.

## Hub catalog

`GET /v1/hub/catalog/projects?name_prefix=plat&limit=50&cursor=...` (also `id=ULID`)

```json
{"projects":[{"id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","name":"platform"}],"next_cursor":"..."}
```

`next_cursor` is present only when more projects follow.

Lists the projects whose `hub` grant matches the caller, read from each project's Hub
metadata in storage. Anonymous calls are allowed when an anonymous grant exists.

## Project access check

`POST /v1/project/access/authorize` with a Broker access token:

```json
{"project_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","module":"memory","action":"write"}
```

204 with no body means allowed; 403 `forbidden` means no grant matches. `hub` accepts only
`read`.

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
 "model":"text-embedding-3-small"}
```

A `usage` object from the provider is included when it reports one. Headers:
`X-Graphit-Space-Id` (the discovery `space_id`; a client that sees another value stops,
because the model changed) and `X-Graphit-Cache: HIT|MISS`. Vectors are cached in the
database by input hash and model identity; only missing inputs go to the provider.

## Rerank

`POST /v1/rerank`

```json
{"query":"atomic authorization","documents":["doc a","doc b"],"top_n":1}
```

`top_n` is optional (all documents when omitted or 0).

```json
{"results":[{"index":1,"relevance_score":0.87}],"model":"rerank-v3.5"}
```

Header: `X-Graphit-Cache: HIT|MISS`. Complete responses are cached in memory for
`cache.ttl`.

## Instance inventory

A Graphit installation (an "instance") registers which projects and versions it serves:

`PUT /v1/instances/{id}/inventory`

```json
{"projects":[{"project_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","versions":["main"]}]}
```

A registration answers 204 with no body. The first registration makes the caller the
instance's owner; another caller gets 409 `owner_conflict`.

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
{"type":"welcome"}
```

A subscriber then receives the full view of the matching publishers, and a new full view
whenever one of them changes. Any other command, or an unknown `op`, is an error.

```json
{"type":"snapshot","project_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","instances":[{"instance_id":"laptop-1",
 "version":"main","person":"Carla","now":{"project_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV",...}}]}
```

`person` is the display name of the person who publishes the instance, or their username
when they have no display name; it is left out when the token carries neither.

Liveness is WebSocket ping/pong only. The server sends a Ping every third of
`heartbeat_timeout`; a connection that sends no frame at all (a Pong counts) for
`heartbeat_timeout` is closed, and its publication leaves the view; so does one whose token
expires. Every `heartbeat_timeout` the server also checks a subscriber's access to the
project again, without a new view. The role and project of a connection cannot
change. On lost authorization the server sends an error frame and closes with code 1008.

## Agent instructions

`GET /v1/agent-instructions` returns the active overrides:

```json
{"templates":{"skills/ast/entry.md":"..."}}
```
