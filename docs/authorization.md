# Authorization

The Broker has two independent layers:

- **Roles** decide what someone may do in the Broker itself: read the configuration, manage
  users, edit grants.
- **Resource grants** decide what someone may do with project data and services: discover
  projects, get storage credentials, use embeddings and rerank, publish live state.

Neither implies the other. An administrator has no project access until a grant gives it,
and a grant never lets anyone into the console.

Both are stored in SQL and read on every request, so a change applies to the next request.
A new database has no grants and denies everything.

## Roles

Every signed-in identity has the built-in `user` role. Further roles come from:

- **Assignments** in **Admin roles**, keyed by the canonical identity (`issuer|subject`, for
  example `local|admin`).
- **An upstream role claim.** If an `auth.oidc[]` entry sets `claims.roles`, the roles in the
  token replace the SQL assignments for identities from that issuer. An empty claim leaves only
  `user`.

| Action | `user` | `admin` | Allows |
|---|---|---|---|
| `session.read` | yes | yes | Read your own console session |
| `projects.read` | yes | yes | List the projects your grants cover |
| `configuration.read` | | yes | Read the redacted configuration, agent instructions and required artifacts |
| `grants.read`, `grants.write` | | yes | Read and change resource grants |
| `roles.read`, `roles.write` | | yes | Read and change roles and assignments |
| `users.read`, `users.write` | | yes | Read and change local users, MFA and service credentials |

Built-in roles cannot be changed or deleted. Custom roles pick any set of these actions.
Editing agent instructions or required artifacts needs the `admin` role. The last explicitly assigned
administrator cannot be removed.

## Resource grants

A grant (also called a rule) says who may use which capabilities on which projects:

```json
{
  "id": "platform-project",
  "name": "Platform team project",
  "access": "team",
  "principal": "platform",
  "capabilities": ["hub", "s3"],
  "projects": ["01ARZ3NDEKTSV4RRFFQ69G5FAV"],
  "s3_operations": ["read", "write"],
  "s3_route": "primary",
  "s3_prefixes": []
}
```

| Field | Meaning |
|---|---|
| `id` | Stable identifier, unique |
| `name` | Label |
| `access` | Who: `global` (everyone, including anonymous), `anonymous`, `authenticated`, `user` (username), `team`, `organization`, `subject` (subject or `issuer\|subject`) |
| `principal` | Value to match for `user`, `team`, `organization` and `subject`. Glob patterns such as `eng-*` are allowed |
| `capabilities` | What, from the table below. Globs such as `presence:*` are allowed |
| `projects` | Project ULIDs, or `*`. Empty means every project |
| `s3_operations` | Storage operations: `read`, `write`, `publish`, `delete`. Empty or `*` means all |
| `s3_route` | Storage route; empty means `storage.default_route` |
| `s3_prefixes` | Optional narrower key templates, with `{project}`, `{username}`, `{organization}` and `{subject}` placeholders |

Grants add up; there is no deny rule. A request that no grant matches is refused.

### Capabilities

| Capability | Used by |
|---|---|
| `hub` | Project discovery (`/v1/hub/catalog/projects`), Hub storage scopes, project Hub reads |
| `s3`, or `s3:read`, `s3:write`, `s3:publish`, `s3:delete` | Storage credentials. The suffixed forms grant one operation |
| `task:read`, `task:write`, `memory:read`, `memory:write`, `knowledge:read`, `knowledge:write`, `ast:read`, `ast:write`, `answer:read`, `answer:write` | `/v1/project/access/authorize` checks for project modules (`answer` is Graphit's saved and shared Live search answers) |
| `mesh:read` | The [service mesh](mesh.md): shows a project in full, with a document on the Broker or only pointed at (others are anonymous nodes) and opens its detail and impact. The mesh is read-only: only indexing workers (`indexing:work`) push documents, so there is no `mesh:write`. The mesh has no storage scope |
| `embeddings` | `/v1/embeddings` |
| `rerank` | `/v1/rerank` (separate from `embeddings`) |
| `presence:read`, `presence:publish` | Instance inventory and realtime |
| `ai_keys` | Keeping people's own AI credentials: API keys, subscription tokens and login files ([`/v1/ai-keys`](api.md#peoples-ai-keys)). Only a **service identity** can use it, together with the person's own token; a person's bearer is refused even under `*`. No preset includes it: it is for the service identity of a Graphit Code server |
| `indexing:work` | Repository indexing workers: register, lease, heartbeat and complete jobs, and push the [service mesh](mesh.md) documents of the projects their registered repositories are pinned to. Grant it on all projects (`*`) |

Embeddings and rerank requests carry no project, so a grant with specific projects still
allows them for its audience.

**Managed grants.** The Broker maintains some grants itself, such as the `indexing-<repository>`
grant that lets the indexing bot publish one repository's project. The grants document marks
them with `managed_by`; administrators cannot change or delete them, and they go away with
their repository. Indexing job tokens (`gb_ij_`) authenticate as the bot only on storage
credentials, embeddings and rerank. See [repository indexing](indexing.md).

### Choices in the console

**Access → Give access** builds grants from a preset. Each preset bundles everything Graphit
checks for that level of work; **AI search** adds `embeddings` and `rerank`.

| Preset | Capabilities | Storage operations |
|---|---|---|
| Read | `hub`, `s3`, `task:read`, `memory:read`, `knowledge:read`, `ast:read`, `answer:read`, `mesh:read`, `presence:read` | `read` |
| Contribute | Read, plus `task:write`, `memory:write`, `knowledge:write`, `ast:write`, `answer:write`, `presence:publish` | `read`, `write` |
| Maintain | Same capabilities as Contribute | `read`, `write`, `publish`, `delete` |

Storage is checked only against the grant being saved: a grant with storage capabilities and no
route needs `storage.default_route` when the Broker has storage routes, and while the Broker has
no storage at all its storage capabilities are inert, so a preset (with or without AI) saves
either way. A grant written earlier that no longer fits the storage configuration (a managed
grant, or one made before storage changed) never blocks saving another grant: a grant that only
gives `embeddings` and `rerank` does not depend on storage. **Advanced** exposes every field
above. Grants that match no preset are shown as **Custom** and can be upgraded to the nearest
preset after reviewing the difference; a grant saved from a preset before the Answer or Mesh
module existed lacks `answer:read` (and `answer:write`) or `mesh:read` and shows as Custom until
it is upgraded.

### A Graphit Code server

A shared Graphit Code server (the web UI and MCP for a team) signs in with a **service
credential** so that it stays signed in: create a service identity under **People & services**
(for example `graphit-server`), issue it a token, and give it one grant for user
`graphit-server` on all projects (`*`) with what the server uses:

```json
{"id":"graphit-server","name":"Graphit Code server","access":"user","principal":"graphit-server",
 "capabilities":["embeddings","rerank","hub","s3","presence:read","presence:publish","ai_keys"],
 "projects":["*"],"s3_operations":["read","write","publish"]}
```

Its indexes are then embedded through the Broker, and everyone who signs in to the server
through the Broker searches them fully. People's own grants still decide which projects each of
them sees. `ai_keys` lets people save their own AI credential (an API key or their agent subscription's
token or login file) in the server's web UI; without it everyone uses the server's. Drop `s3` when the Broker has no storage, and `rerank` when it serves none.

## Storage credentials

`POST /v1/s3/credentials` returns temporary S3 credentials for one scope. The client names
the scope and module; the Broker decides everything else from the caller's grants.

| Scope | Request | Object roots under the route's `base_prefix` |
|---|---|---|
| Project module | `{"scope":"project","project_id":ID,"module":M}`, `M` = `task`, `memory`, `knowledge`, `ast`, `answer` | `v1/projects/{id}/corpora/{M}` |
| Project Hub | same with `"module":"hub"` | `v1/projects/{id}/registry`, `/artifacts`, `/hub/metadata` |
| User corpus | `{"scope":"user","module":M,"installation_id":ID}`, `M` = `memory`, `answer` | `v1/installations/{id}/users/{user}/corpora/{M}` |
| Global Hub | `{"scope":"hub","module":"hub"}` | `v1/hub/global/registry`, `v1/hub/global/rules` |

How the Broker decides:

1. Find the grants that match the caller, have `s3` (or an `s3:<op>`) and cover the project.
   User corpora and global Hub need grants that cover all projects (`[]` or `*`); global Hub
   also needs `hub`.
2. Collect the allowed operations. If `s3_prefixes` are set, intersect them with the roots
   above; a prefix can only narrow access, never widen it.
3. All matching grants must select the same route. If they select different routes the
   request fails rather than guessing.
4. Call STS `AssumeRole` on that route's `role_arn` with an inline session policy built from
   the result, so the credentials can never exceed either the role or the grants.

| Operation | S3 actions |
|---|---|
| `read` | `ListBucket` (on the granted prefixes), `GetObject` (includes HEAD and range reads) |
| `write` | `read` plus `PutObject` and multipart upload |
| `publish` | `write` plus `DeleteObject` |
| `delete` | `DeleteObject` |

Anonymous callers never get storage credentials. Credentials last `session_duration`
(1 hour) and keep their policy until they expire, even if the grant is removed; the next
request uses the new grants. The response includes `revision`, which increases with every
grant change. STS limits an inline policy to 2048 bytes; a larger result is
refused rather than trimmed.

A Graphit module root also covers every version (branch) of its datasets. Creating a version
needs `write`; deleting one, compaction and pruning need `publish` or `delete`.

### Storage permissions

Every bucket access goes through the route's `role_arn`: client credentials are sessions of
that role, and so is the Hub catalog, which the Broker itself reads to list projects, name
them in the console and count artifacts. The catalog's session policy allows only
`s3:ListBucket` under `<base_prefix>/*` and `s3:GetObject` on `<base_prefix>/*`; it uses the
route's `sts_endpoint` (or `endpoint`) and the session name `<session_name>-catalog`, is
renewed 5 minutes before it expires, and `storage.sts_timeout` bounds the STS call and each
bucket request.

**The Broker's identity** (the ECS task role, instance profile or environment credentials of
the default chain, or the route's `access_key_id` pair) needs only:

```json
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole",
  "Resource":"arn:aws:iam::123456789012:role/graphit-broker-sts"}]}
```

It needs no S3 permission. The Broker passes no session tags, so `sts:TagSession` is not
needed.

**The role** trusts that identity (`MaxSessionDuration` at least the route's
`session_duration`):

```json
{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole",
  "Principal":{"AWS":"arn:aws:iam::123456789012:role/graphit-broker-task"}}]}
```

and allows on the bucket what issued sessions can ask for; each session policy narrows it
further:

```json
{"Version":"2012-10-17","Statement":[
  {"Effect":"Allow","Action":"s3:GetBucketLocation","Resource":"arn:aws:s3:::graphit-projects"},
  {"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::graphit-projects",
   "Condition":{"StringLike":{"s3:prefix":["graphit/*"]}}},
  {"Effect":"Allow","Resource":"arn:aws:s3:::graphit-projects/graphit/*",
   "Action":["s3:GetObject","s3:PutObject","s3:DeleteObject",
             "s3:AbortMultipartUpload","s3:ListMultipartUploadParts"]}]}
```

With SSE-KMS on a customer key, the role also needs `kms:Decrypt` and `kms:GenerateDataKey`
on it. On S3-compatible stores (MinIO), a session has the permissions of the user who
assumed it, narrowed by the session policy, so that user's policy plays the role's part.

When the catalog cannot read, the console's storage card shows **Failing** with the category
and stage (`storage.error` and `storage.stage` in `GET /admin/api/v1/status`), and the Broker
logs a warning `Hub catalog storage read failed` with the route, category, stage, provider
error code and HTTP status, once per route, category and stage every 5 minutes:

| `error` | Meaning |
|---|---|
| `forbidden` | Access denied: at `assume_role`, the identity may not assume the role (its policy, the role's trust policy); at `read`, the role may not list or read the bucket under `base_prefix` |
| `credentials` | The identity is missing, invalid or expired (no task role, wrong pair, expired token) |
| `timeout` | STS or S3 did not answer within the timeout |
| `network` | STS or S3 could not be reached (DNS, connection, TLS) |
| `configuration` | STS rejected the request (region disabled, malformed policy) |
| `invalid_metadata` | A project's `hub/metadata/project.json` is invalid |
| `unavailable` | Any other error the provider answered |

## Project access checks

`POST /v1/project/access/authorize` answers "may this caller do this on this project?" for
services that hold a Broker access token. The body names a project, a module (`task`,
`memory`, `knowledge`, `ast`, `answer`, `mesh` or `hub`) and an action (`read` or `write`; Hub and
the mesh are read-only). One grant must match the caller, the project and the exact capability
(`memory:read`, ..., or `hub`). Read and write are independent.

## Embeddings and rerank

Each request needs a grant with `embeddings` or `rerank` respectively, and is checked again on
a cache hit. Rerank checks once more after the model answers and before it returns or caches
the result, so a grant removed mid-request takes effect. The rerank cache is scoped to the
caller. The embeddings cache stores vectors by input hash and embedding space and is shared
between callers (as is a concurrent request's result for the same input), but each caller
still needs the grant.

## Presence

Broker access tokens and, under `presence.authentication.type: broker_jwt`, service credentials
of the API audience (a Graphit Code server's) are accepted. Publishing an instance's inventory or
live state needs `presence:publish` on every project
that instance registers. Reading needs `presence:read` on the project, and a subscriber only
sees publishers who also still hold their grants. An empty inventory needs a grant that covers
all projects.

## Anonymous access

Grants with `access: anonymous` or `global` apply to requests without a token. They can allow
project discovery and AI services, never storage credentials. Serve public objects from a
public bucket or CDN instead.
