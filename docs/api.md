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
| GET | `/healthz` | always | Liveness: `{"status":"ok"}` whenever the process answers, also while it shuts down |
| GET | `/readyz` | always | Readiness: `{"status":"ready"}` while the Broker accepts work and its database answers a read within 2 s; 503 `{"status":"draining"}` once shutdown begins, 503 `{"status":"database_unavailable"}` otherwise |
| GET | `/v1/oidc/keys` | always | JWKS of the Broker signing key |
| GET | `/.well-known/openid-configuration` | `oidc` | OpenID Provider metadata and Graphit client discovery |
| GET | `/.well-known/oauth-authorization-server` | `oidc` | The same document, as OAuth authorization server metadata (RFC 8414) |
| | `/oauth/*` | `oidc` | OAuth and OIDC endpoints, see [authentication](authentication.md#endpoints) |
| POST | `/v1/s3/credentials` | `storage` | Temporary S3 credentials |
| GET | `/v1/hub/catalog/projects` | `storage` | Projects visible to the caller |
| PUT | `/v1/mesh/projects/{project_id}?version=` | `storage` | An indexing worker pushes a project version's mesh document |
| GET | `/v1/mesh`, `/v1/mesh/projects/{project_id}`, `/v1/mesh/impact` | `storage` | The resolved service mesh, a system, the impact of changing an interface; now or at a past moment |
| GET | `/v1/mesh/projects/{project_id}/history`, `/v1/mesh/projects/{project_id}/compare`, `/v1/mesh/search` | `storage` | A system's revisions, what changed between two, a search over every revision |
| GET | `/v1/identity` | always | Who the bearer names: checks a service credential |
| POST | `/v1/project/access/authorize` | `project_access` | Check one project permission |
| GET | `/v1/ai-keys` | always | The AI credentials a person saved, without the secrets |
| PUT, DELETE | `/v1/ai-keys/{provider}` | always | Save or remove one |
| GET | `/v1/ai-key-secrets` | always | The secrets themselves, for one agent run |
| GET | `/v1/usage/policy` | always | Which usage the Broker keeps |
| POST | `/v1/usage/events` | always | A Graphit installation reports its hourly usage counts |
| POST | `/v1/embeddings` | `services.embeddings` | Embeddings |
| POST | `/v1/rerank` | `services.rerank` | Rerank |
| PUT | `/v1/instances/{id}/inventory` | `presence` | Register an instance's inventory |
| GET | `/v1/realtime` | `presence` | WebSocket for live project state |
| GET | `/v1/agent-instructions` | `administration.cookie` | Active agent-instruction overrides |
| GET | `/v1/hub/required-artifacts` | `administration.cookie` | Hub artifacts every client must install and keep |
| PUT | `/v1/indexing/workers/{worker_id}` | `indexing` | Register or refresh an indexing worker |
| POST | `/v1/indexing/jobs/lease` | `indexing` | Lease the next job (long poll) |
| POST | `/v1/indexing/jobs/{id}/heartbeat`, `/v1/indexing/jobs/{id}/complete` | `indexing` | Renew a lease; finish a job |
| POST | `/v1/indexing/webhooks/{repository}` | `indexing` | A Git host's signed push notification |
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
        "dimensions": 768, "max_batch": 64, "max_input_bytes": 8192,
        "max_input_tokens": 2048},
      "rerank": {"model": "bge-reranker-v2-m3", "max_documents": 100}
    }
  }
}
```

`max_batch` is the most inputs per request, `max_input_bytes` the most input bytes per
request, and `max_input_tokens` the model's input window in tokens (the provider's own
query or document prefix included): a client that keeps each input within it is never
truncated or windowed by the provider. `embeddings` and `rerank` appear only when configured; `storage` is `false` when storage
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
{"scope":"user","module":"answer","installation_id":"laptop-1"}
{"scope":"hub","module":"hub"}
```

Project modules are `task`, `memory`, `knowledge`, `ast`, `answer` and `hub`; user (per-caller)
corpora are `memory` and `answer`. Any other module is `400 invalid_scope`. See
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

## Service mesh

The dependency map between Hub projects; see [service mesh](mesh.md) for the model and the
resolution rules. The routes accept a Broker access token and a local bearer or service
credential of the API audience; indexing job tokens are refused. They are served when storage
is enabled, since only projects active in the Hub catalogue take part. Only indexing workers
write the mesh.

| Method and path | Needs |
|---|---|
| `PUT /v1/mesh/projects/{project_id}?version=V` | The indexing worker's credential (`indexing:work`, as for `/v1/indexing/workers/{worker}`) holding the lease of branch `V`'s index job in the repository pinned to the project; the project active in the Hub catalogue |
| `GET /v1/mesh?version=default\|all&kind=K&at=T` | an authenticated caller; systems without `mesh:read` are anonymous |
| `GET /v1/mesh/projects/{project_id}?version=V&at=T\|revision=N` | `mesh:read` on the project |
| `GET /v1/mesh/impact?project=P&version=V&kind=K&identity=I&depth=D&at=T\|revision=N` | `mesh:read` on the project |
| `GET /v1/mesh/projects/{project_id}/history?version=V&before=N&limit=L` | `mesh:read` on the project |
| `GET /v1/mesh/projects/{project_id}/compare?version=V&from=N\|at=T&to=N` | `mesh:read` on the project |
| `GET /v1/mesh/search?q=TEXT&project=P&version=V&kind=K&limit=L` | an authenticated caller; only projects with `mesh:read` are searched |

**`PUT /v1/mesh/projects/{project_id}?version=main`** stores the mesh document of a branch the
worker indexed (at most 8 MiB), built by Graphit Code from the branch's committed
`.graphit/mesh.yaml`, and recomputes the mesh:

```json
{
  "format": "graphit.mesh/v2",
  "project": {"id": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "name": "orders"},
  "version": "main",
  "commit": "9f1c…",
  "generated_at": "2026-12-10T12:00:00Z",
  "digest": "<sha256 hex of the canonical content>",
  "description": "Order management",
  "aliases": ["orders-svc", "orders.internal"],
  "externals": [{"id": "stripe", "name": "Stripe", "aliases": ["api.stripe.com"]}],
  "interfaces": [{"kind": "http", "identity": "GET /orders/{}", "role": "serves",
    "evidence": [{"path": "src/routes.rs", "start_line": 10, "end_line": 12}]}],
  "dependencies": [
    {"kind": "http", "identity": "POST /payments", "role": "calls",
     "target": {"project": "01BX5ZZKBKACTAV9WEVGEMMVRZ", "name": "payments"},
     "note": "found while fixing checkout"},
    {"kind": "http", "identity": "POST /v1/charges", "role": "calls",
     "target": {"external": "stripe"}, "origin": "person"},
    {"kind": "resource", "identity": "postgres://orders-db/orders", "role": "uses"}]
}
```

An item has `kind` (`http`, `grpc`, `graphql`, `topic`, `package`, `database`, `resource`),
`identity`, `role` (interfaces `serves`, `publishes`, `owns`, `exports`; dependencies `calls`,
`subscribes`, `links`, `reads`, `writes`, `uses`) and optionally `version` (a package version
or constraint), `target` (`{"project": ProjectId, "name"?, "version"?}` or
`{"external": id}`, exactly one of `project` and `external`; see
[targets](mesh.md#targets-and-outside-systems)), `origin` (`agent` by default, `person`),
`evidence` (at most 8 repository-relative locations) and `note`. `externals` registers the
outside systems the dependencies use: a lower-case `id` (letters, digits, `-`, `_`, `.`), a
`name`, `aliases` and a `note`. The answer is `204`, also when the document was already
stored. Failures: `403 forbidden` (no `indexing:work`, or no live lease of this branch's index
job held by a worker of this credential, in a registered repository pinned to the project),
`400 invalid_version` (no or a bad `version`), `400 invalid_project`, `400
invalid_mesh_document` with `field` and `reason` (a format other than `graphit.mesh/v2`,
`graphit.mesh/v1` included, is `format`/`unsupported`; another project or version, an
unknown field, a bad digest, time, description, alias, outside system, role, target or
evidence path, more than 100 000 items), `413 body_too_large`,
`503 catalog_unavailable`. A project the Hub catalogue does not list yet is accepted; it shows up
once it is listed.

There is no `DELETE`: the Broker drops a document once its branch is no longer indexed (see
[service mesh](mesh.md#who-feeds-it-and-who-reads-it)).

**`GET /v1/mesh`** answers the graph. `version=default` (the default) draws edges from each
system's default version, `version=all` from every version; `kind` keeps one kind's edges.

```json
{
  "format": "graphit.mesh.graph/v2",
  "scope": "broker",
  "systems": [
    {"id": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "node": "project", "name": "orders",
     "description": "Order management", "anonymous": false, "version": "main",
     "versions": ["main", "release/1"], "aliases": ["orders-svc"], "labels": {},
     "interfaces": 12, "dependencies": 7, "updated_at": "2026-12-10T12:00:00Z", "mapped": true},
    {"id": "anon:1", "node": "project", "name": null, "anonymous": true, "version": null,
     "versions": [], "aliases": [], "labels": {}, "interfaces": 0, "dependencies": 0,
     "mapped": true},
    {"id": "01BX5ZZKBKACTAV9WEVGEMMVRZ", "node": "project", "name": "payments",
     "anonymous": false, "version": null, "versions": [], "aliases": [], "labels": {},
     "interfaces": 0, "dependencies": 0, "mapped": false},
    {"id": "external:stripe", "node": "external", "name": "Stripe", "anonymous": false,
     "version": null, "versions": [], "aliases": ["api.stripe.com"], "labels": {},
     "interfaces": 0, "dependencies": 0, "mapped": true},
    {"id": "resource:postgres://orders-db", "node": "resource", "name": "postgres://orders-db",
     "anonymous": false, "version": null, "versions": [], "aliases": [],
     "labels": {"engine": ["postgres"], "owner": ["01ARZ3NDEKTSV4RRFFQ69G5FAV"]},
     "interfaces": 0, "dependencies": 0, "mapped": true}
  ],
  "edges": [
    {"id": "5d41402abc4b2a76b9719d911017c592", "kind": "http", "identity": "GET /orders/{}",
     "from": {"system": "anon:1", "version": ""},
     "to": {"system": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "version": "main"},
     "status": "resolved", "origins": ["agent"]},
    {"id": "…", "kind": "http", "identity": "POST /payments",
     "from": {"system": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "version": "main"},
     "to": {"system": "01BX5ZZKBKACTAV9WEVGEMMVRZ", "version": ""},
     "status": "unresolved", "origins": ["agent"], "note": "found while fixing checkout"},
    {"id": "…", "kind": "http", "identity": "POST /v1/charges",
     "from": {"system": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "version": "main"},
     "to": {"system": "external:stripe", "version": ""},
     "status": "external", "origins": ["person"]},
    {"id": "…", "kind": "topic", "identity": "kafka:audit",
     "from": {"system": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "version": "main"}, "to": null,
     "status": "unresolved", "origins": ["agent"],
     "evidence": [{"path": "src/audit.rs", "start_line": 9, "end_line": 9}]},
    {"id": "…", "kind": "resource", "identity": "postgres://orders-db/orders",
     "from": {"system": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "version": "main"},
     "to": {"system": "resource:postgres://orders-db", "version": ""},
     "status": "resolved", "origins": ["agent"]}
  ]
}
```

`systems` holds one node per mapped project, also with `version=all`: `version` is its default
version and `versions` every stored one. After them come the unmapped project, resource and
external [nodes](mesh.md#nodes) the edges reach; `node` says which type a node is (`project`,
`resource`, `external`) and `mapped` whether a project has a document on the Broker. Statuses
are `resolved` (the target lists the interface; for a `resource` edge, `to` is its resource
node), `drift` (the target's document does not list it), `external` (`to` is the outside
system's node) and `unresolved` (the target has no document here, `to` its unmapped node, or
the entry names no target, `to` null). An edge carries the consumer's `evidence` and `note`.
Anonymous systems follow the [visibility rules](mesh.md#who-feeds-it-and-who-reads-it). `400
invalid_query` for an unknown or repeated parameter or another `version`, `400 invalid_kind`.

**`GET /v1/mesh/projects/{project_id}?version=V`** answers one system version (`version`
defaults to the default version): `{"format":"graphit.mesh.system/v2","scope":"broker","system",
"document","inbound","outbound"}`, where `system` is the node at that version (with that
version's description), `document` the stored document, `outbound` the edges from that version
and `inbound` the edges from other systems' default versions that bind it. `403 forbidden`
without `mesh:read`; `404 mesh_system_not_found` for an unknown or unmapped system or an
unknown version.

**`GET /v1/mesh/impact?project=orders&kind=http&identity=GET%20%2Forders%2F%7B%7D&depth=3`**
lists the systems that consume the interface, then their consumers, up to `depth` hops (default
3, clamped to 1..8), by depth and then id. Depth 1 is the systems whose default version has an
edge of that kind pointing at the project, whatever its status, whose identity matches the
given one in either direction (no `identity` means any interface of the kind); deeper levels
follow any edge, of any kind, into the systems already found. An edge the project itself
consumes is never followed. `edges` holds every edge on the paths, as in the graph, with each
consumer's evidence. `project` is an id or a name; `version` defaults to the default version.

```json
{"format": "graphit.mesh.impact/v2", "scope": "broker",
 "origin": {"system": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "version": "main"},
 "kind": "http", "identity": "GET /orders/{}",
 "systems": [{"system": {"id": "01BX5ZZKBKACTAV9WEVGEMMVRZ", "name": "shop", "…": "…"},
   "depth": 1, "path": ["5d41402abc4b2a76b9719d911017c592"]}],
 "edges": [{"id": "5d41402abc4b2a76b9719d911017c592", "kind": "http",
   "identity": "GET /orders/{}", "from": {"system": "01BX5ZZKBKACTAV9WEVGEMMVRZ", "version": "main"},
   "to": {"system": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "version": "main"}, "status": "resolved",
   "origins": ["agent"], "evidence": [{"path": "src/orders.ts", "start_line": 4, "end_line": 4}]}]}
```

`path` lists the edge ids from the interface to the system. `400 invalid_identity` (over 4096
bytes), `400 invalid_depth` (not a number), `403 forbidden` (by id) or `404
mesh_system_not_found` (an unknown version, or the name of a system the caller cannot read).

**The past.** `at` (an RFC 3339 time, or a date for the end of that day in UTC) and `revision`
make the graph, a system or an impact answer for a past moment ([history](mesh.md#history)). The
answer carries `as_of`, and a system also `revision: {"revision", "recorded_at"}` (the latest
one's without a moment). `revision` in an impact needs the project's id. `400 invalid_query` for
both at once, `400 invalid_time`, `404 mesh_revision_not_found` for a revision the version does
not have.

**`GET /v1/mesh/projects/{project_id}/history`** lists the revisions of one version, newest
first, 20 by default and at most 100 (`limit`); `next` is the `before` of the next page, or null:

```json
{"format": "graphit.mesh.history/v1", "scope": "broker",
 "system": {"id": "01ARZ3NDEKTSV4RRFFQ69G5FAV", "name": "orders"},
 "version": "main", "versions": ["main", "v2"],
 "revisions": [{"revision": 3, "recorded_at": "2026-12-17T16:20:31.402117Z", "commit": "9f1c2e7",
   "latest": true, "added": 0, "changed": 0, "removed": 1,
   "changes": [{"change": "removed", "part": "dependency", "kind": "http",
     "identity": "DELETE /refunds/{}", "role": "calls",
     "target": "01BX5ZZKBKACTAV9WEVGEMMVRZ", "name": "payments"}]}],
 "next": null}
```

`part` is `description`, `alias`, `external`, `interface` or `dependency`; a `changed` entry
lists in `fields` what differs. `changes` holds the first 50; the counts cover all. A revision
with `retired: true` is where the branch left the mesh.

**`GET /v1/mesh/projects/{project_id}/compare`** answers `{"format":"graphit.mesh.compare/v1",
"scope","system","version","from","to","changes"}` with every change between two revisions: from
`from`, or the one in force `at` a time, or the one before `to`; to `to`, or the latest.

**`GET /v1/mesh/search`** answers `{"format":"graphit.mesh.search/v1","scope","query","total",
"hits"}`, 50 hits by default and at most 200. An entry matches when it, with its system's name,
holds every word of `q`, or is the interface `q` names (`GET /orders/:id`). A hit says whether the
latest revision still has it (`current`), the `first` and `last` revisions that did and, when it is
gone, the one that `removed` it.

What an outage takes down (`graphit.mesh.outage/v2`) is computed by Graphit Code from this
graph; the Broker has no outage route.

## Identity

`GET /v1/identity` with a Broker access token, a local access token, a service credential of
the API audience or an indexing job token answers who it names. A Graphit Code worker signs in
with its service credential, and each job's installation with its job token (the bot, `kind`
`service`, until the job ends):

```json
{"issuer":"local","subject":"9f…","username":"graphit-server","name":"graphit-server",
 "organization":null,"teams":[],"kind":"service","expires_in":7775990}
```

`kind` is `service` for a service identity, otherwise `person`; `expires_in` is the bearer's
remaining lifetime in seconds. Graphit Code calls it once when an installation signs in with a
service credential (`graphit login --service-credential-file`). An unknown, revoked or expired
bearer gets `401`.

## Project access check

`POST /v1/project/access/authorize` with a Broker access token:

```json
{"project_id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","module":"memory","action":"write"}
```

Modules are `task`, `memory`, `knowledge`, `ast`, `answer`, `mesh` and `hub`. 204 with no body means
allowed; 403 `forbidden` means no grant matches. `hub` and `mesh` accept only `read`.

## People's AI keys

A person who signs in to a shared Graphit Code server can save their own AI credential, one per
provider: an API key, a subscription token (such as the one `claude setup-token` prints) or an
agent's login file (such as Codex's `auth.json`). The server then runs their agents with it
instead of its own. The Broker keeps it. Every route needs **two credentials together**:

| Header | Who |
|---|---|
| `Authorization: Bearer gb_sc_…` | The Graphit Code server: a service identity with a grant that has `ai_keys`. A person's bearer or an indexing job token is refused |
| `X-Graphit-User-Token: <access token>` | The person: their Broker access token (JWT), without a scheme. Their identity owns the keys |

So a person's token alone, which web MCP clients also hold, cannot read a key, and the server
alone cannot read anyone's.

| Route | Answer |
|---|---|
| `GET /v1/ai-keys` | `{"keys":[{"provider":"anthropic","kind":"subscription_token","hint":"wxyz","updated_at":"…"}]}`. `hint` is the secret's last 4 characters (empty under 16), or for a login file the last 4 hex characters of its SHA-256 |
| `PUT /v1/ai-keys/{provider}` with `{"kind":"…","key":"…"}` | 204; replaces whatever the person had for that provider, of any kind |
| `DELETE /v1/ai-keys/{provider}` | 204, also when there was none |
| `GET /v1/ai-key-secrets` | `{"keys":[{"provider":"anthropic","kind":"subscription_token","key":"…"}]}` |

`provider` is a name the client chooses: lower-case letters, digits and `-`, at most 32, starting
with a letter. `kind` is one of:

| Kind | Secret |
|---|---|
| `api_key` | 1 to 8192 printable ASCII characters without spaces |
| `subscription_token` | the same shape: a token an agent's subscription issues |
| `auth_file` | a login file as text, up to 64 KiB, without control characters other than newlines and tabs; surrounding whitespace is trimmed |

The Broker does not read the secret: the Graphit Code server decides which agent takes which
kind. A person keeps at most 32. Codes: `user_unauthenticated` (401, the person's token),
`unauthenticated` (401, the server's), `forbidden` (403), `invalid_provider`,
`invalid_ai_key_kind`, `invalid_ai_key`, `too_many_ai_keys` and `ai_key_unreadable` (409, the
pepper changed since the secret was saved: the person saves it again). Answers are never cached
(`Cache-Control: no-store`).

Secrets are stored in `ai_credentials`, sealed with AES-256-GCM under a key derived from
`auth.pepper` and bound to their owner and provider, so a copied row opens for nobody else.
Deleting a local user deletes their credentials. Migration 10 moved the keys earlier versions
kept in `ai_provider_keys` there, as `api_key`.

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

A `usage` object from the provider is included when this request called it. Headers:
`X-Graphit-Space-Id` (the discovery `space_id`; a client that sees another value stops,
because the model changed) and `X-Graphit-Cache`: `HIT` when no input went to the provider,
else `MISS`. Vectors are cached in the database by embedding space, input type and the
SHA-256 of the input text. Only inputs that are in neither the cache nor a concurrent request
go to the provider, each once however often it repeats; see
[configuration](configuration.md#servicesembeddings).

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

## Usage

Graphit installations whose provider is this Broker report what they do, counted per hour, for
the console's [usage dashboard](administration.md#usage). Both routes take a Broker JWT or a
service credential of the local audience, like `/v1/identity`; without one they answer `401`.

`GET /v1/usage/policy` returns what the [usage settings](administration.md#usage) keep:

```json
{"categories":["installation","project","mcp","web"],"people":false}
```

An installation counts only these categories and names people only when `people` is `true`.

`POST /v1/usage/events` takes one report (at most 4 MiB, 5000 counts and 2000 projects):

```json
{
  "batch": "01JFZ0000000000000000000A1",
  "installation": {"id": "ana-laptop", "kind": "local", "version": "0.9.0",
    "os": "linux", "arch": "x86_64", "started_at": 1766400000},
  "projects": [{"id": "01D39ZY06FGSCTVN4T2V9PKHFZ", "version": "main", "name": "orders"}],
  "counts": [
    {"hour": 1766408400, "category": "mcp", "event": "tool_call", "detail": "graphit_search",
     "outcome": "ok", "project": "01D39ZY06FGSCTVN4T2V9PKHFZ", "version": "main", "count": 12,
     "person": {"issuer": "https://broker.example", "subject": "ana", "name": "Ana"}}
  ]
}
```

| Field | Meaning |
|---|---|
| `batch` | A ULID the installation picks. A batch already counted in the last 7 days counts nothing again, so a report can be resent safely |
| `installation` | `id` (1 to 128 letters, digits, `.`, `_` or `-`), `kind` (`local` for a person's own, `server` for a shared Graphit server), the Graphit version, `os`, `arch` and when its daemon started (Unix seconds) |
| `projects` | Every project version the installation serves now; versions it no longer lists leave its list |
| `counts[].hour` | The hour's start in Unix seconds, at most one hour ahead and within the retention |
| `counts[].category` | `installation`, `project`, `mcp` or `web` |
| `counts[].event`, `detail` | A lowercase event name (`daemon_start`, `daemon_stop`, `project_register`, `index`, `tool_call`, `hook`, `live_turn`, `answer_refine`, `api_call`) and its tool, agent, web route or kind, up to 64 characters |
| `counts[].outcome` | `ok`, `error` or `cancelled` |
| `counts[].project`, `version` | The project version the event is for, or empty |
| `counts[].person` | Only from a service credential (a shared server acting for someone signed in to this Broker): who the count is for. A person's own report is always counted as that person |
| `counts[].count` | 1 to 1,000,000 |

The Broker keeps only what the settings keep at the time of the report: counts of other
categories are dropped, people are dropped unless `people` is on, the installation is updated only
with `installation` and the project list only with `project`. It answers
`{"counted":N,"policy":{…}}` with the current policy; `counted` is 0 for a batch already counted.
A malformed report is refused whole with `400 invalid_usage_report`.

## Agent instructions

`GET /v1/agent-instructions` returns the active overrides:

```json
{"templates":{"skills/ast/entry.md":"..."}}
```

## Required artifacts

`GET /v1/hub/required-artifacts` returns the Hub artifacts an administrator requires in every
project (see [administration](administration.md#required-artifacts)). It takes any bearer the
Broker authenticates, like `/v1/agent-instructions`; without one it answers `401`. Only enabled
entries are listed, in the administrator's order, and the list is empty when none are set:

```json
{"v":1,"artifacts":[
  {"producer":"01ARZ3NDEKTSV4RRFFQ69G5FAV","artifact_type":"skill","id":"code-review","version":"latest","exact":false},
  {"producer":"01ARZ3NDEKTSV4RRFFQ69G5FAV","artifact_type":"hook","id":"secrets.pre-commit.md","version":"2.1","exact":false}
]}
```

`producer` is the publishing project's ULID. `artifact_type` is one of `skill`, `command`,
`workflow`, `agent`, `rule`, `mcp`, `ast`, `knowledge`, `language`, `power` (a set of other
artifacts installed together, from its `POWER.json`) or `hook` (a git hook installed under
`.graphit/hooks/`, whose ID ends in `<name>.<event>.sh`, a shell script, or `<name>.<event>.md`,
instructions the client's default agent checks each change against; any other hook ID is
refused). `version` is `latest`, a release line `MAJOR` or `MAJOR.MINOR`, or, when `exact` is
`true`, one concrete version. Graphit Code installs and updates these on every `graphit init`
and `graphit sync` and refuses to remove them; a required power keeps its members installed the
same way. When an entry is no longer required, clients stop protecting the artifact but leave it
installed.

## Repository indexing

Graphit Code workers call these with their worker credential: a local `gb_sc_` bearer (or a
Broker JWT) whose identity holds `indexing:work` on every project (`*`). Bodies are JSON and
unknown request members are refused. A worker ID belongs to the credential that registered it
first. See [repository indexing](indexing.md).

**`PUT /v1/indexing/workers/{worker_id}`** registers or refreshes the worker; `204`.

```json
{"hostname":"worker-1","code_version":"0.1.0","capacity":1,"active_jobs":0,
 "ssh_public_keys":[{"type":"ED25519","fingerprint":"SHA256:…","comment":"graphit-worker"}],
 "last_error_code":null,"hosts":["github.com"]}
```

Only public key fingerprints are sent, never key material. `hosts` lists the Git hosts the
worker can reach: it is leased only jobs of repositories on them (empty: every host). The
worker's `code_version` fences rolling upgrades: an `index` job queued while a newer indexer
was online waits for one.

**`POST /v1/indexing/jobs/lease`** `{"worker_id","kinds":["probe","scan","index","retire","prune","gc"],"wait_ms":20000}`
waits up to `wait_ms` (at most 25 000) for a job. `204` means none; `200` returns it:

```json
{"job":{"id":"01J…","kind":"index","attempt":1,"lease_expires_at":"…","deadline":"…","lease_ttl_ms":120000},
 "repository":{"id":"01J…","url":"git@github.com:org/repo.git","provider":"github","default_branch":"main",
   "branches":{"include":[],"exclude":[],"max":100},"submodules":false,"partial_clone":false},
 "branch":"main","commit":"<40 hex>",
 "project":{"id":"01J…","name":"demo","is_default_branch":true},
 "publication":{"provider_endpoint":"https://broker.example.com","artifact_id":"branch/main",
   "version":"<sha12>","name":"demo","description":"Branch `main` at `<sha12>`",
   "tags":["auto-indexed","branch:main","commit:<sha>"],"author":"graphit-indexer",
   "retain":3,"publish":true,"alias":"branch/default"},
 "token":"gb_ij_…","purge":[]}
```

`branch`, `commit`, `project`, `publication` and `token` are null for `probe` and `scan`.
`retire`, `prune` and `gc` carry `branch`, `project`, `publication` (with an empty `version`;
`retain` is what `prune` keeps) and `token`, but no `commit`. `publication.alias` is
`branch/default` for the default branch's jobs: index jobs copy the snapshot there, `retire` and
`prune` change it too. A `gc` job's `purge` lists the snapshots `[{"type","id","version"}]` whose
payloads to delete.

**`POST /v1/indexing/jobs/{id}/heartbeat`** `{"worker_id","attempt","progress":null}` renews
the lease: `200 {"lease_expires_at"}`. `409 lease_lost` or `409 cancelled` means the worker must
stop the job.

**`POST /v1/indexing/jobs/{id}/complete`**
`{"worker_id","attempt","outcome":"succeeded|failed|superseded","error_code","error_message","log_tail","result"}`
ends the job and revokes its token: `200 {"state":"succeeded|failed|retrying|superseded"}`.
`attempt` fences every call: a stale attempt gets `409 lease_lost`. `log_tail` keeps at most
64 KiB. `result` by kind:

| Kind | `result` |
|---|---|
| `probe` | `{"default_branch","marker":{"id","name","ephemeral"}\|null}` |
| `scan` | `{"default_branch","branches":[{"name","sha","marker":{"id","ephemeral"}\|null}]}` |
| `index` | `{"branch_status":"indexed\|no_marker\|ephemeral\|project_mismatch","embeddings":"vectors\|none","publications":[{"type","id","version","sha256","status":"published\|latest\|alias"}],"unpublished":[{"type","id","version"}],"prune_error":null}`. `latest`: the snapshot existed and only `latest` moved; `alias`: copied to `branch/default`. A `prune_error` queues a `prune` job |
| `retire`, `prune` | `{"unpublished":[{"type","id","version"}]}`: `id` is the branch's artifact or `branch/default` |
| `gc` | `{"purged":[{"type","id","version"}],"kept":[…]}`: `kept` are listed by a catalogue again |

**`POST /v1/indexing/webhooks/{repository}`** carries no bearer: the body is verified with the
repository's secret, with the provider's own header (see
[webhooks](indexing.md#webhooks)). `202 {"status":"queued"}`, `200 {"status":"duplicate"|"ignored"}`,
`401 invalid_signature`, `404 repository_not_found`, `413 body_too_large`,
`429 rate_limited` (too many bad signatures), `503 queue_full`.
