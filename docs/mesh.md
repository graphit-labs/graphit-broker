# Service mesh

The Broker keeps the dependency map between the systems of its Hub: for every project version,
what the system **provides** (interfaces) and what it **consumes** (dependencies), and the
consumer → provider edges between them. "Service mesh" means this map, not a runtime proxy.

The mesh is not extracted from code. Agents and people keep each system's mesh in its
repository's `.graphit/mesh.yaml`, committed with the code it describes, so every branch has
its own: agents record what a system provides and consumes as they write, edit and read the
code, and people edit it in Graphit Code's UI or CLI. Every dependency names the system it
points at, a project by id or an outside system the file registers. Graphit Code builds one
`graphit.mesh/v2` document per project version from that committed file. Only
[indexing workers](indexing.md) feed the Broker's mesh: each one pushes the document of every
branch it indexes. Developer daemons never push; they resolve their own partial mesh locally
and read the Broker's. The Broker resolves every document of every Hub project together and
serves the result, filtered by grants, to clients (`/v1/mesh`) and to the console's **Mesh**
page, now or as it was at any [earlier moment](#history).

## Systems, versions and kinds

A **system** is a project (`ProjectId`) active in the Hub catalogue: its
`hub/metadata/project.json` exists with status `active` on one of the storage routes, the
default route first. A document pushed for a project the catalogue does not list is stored but
stays out of resolution until the project is listed: a worker can index another branch before the
default one, which is the one that lists the project. A project that leaves the catalogue keeps
its documents and drops out the same way; it comes back, with its Hub name, when it is listed
again. Every replica checks
the catalogue once a minute and recomputes when a project joined, left or was renamed, the
projects that edges point at included.

Each system has one document per **version** (a branch or release). Its **default version** is
`main` when pushed, else `master`, else the one with the latest `generated_at` (the last by name
on a tie). A system's name is its Hub catalogue name; its description is its default version's.

| Kind | Identity | Example |
|---|---|---|
| `http` | `METHOD /path` with each parameter written `{}`; `*` for an unknown method | `GET /orders/{}` |
| `grpc` | `package.Service/Method`; `Service/Method` without a package; `package.Service/*` for a whole service | `shop.v1.Orders/Get` |
| `graphql` | operation type and field | `query.order` |
| `topic` | `<broker>:<name>`; `topic:<name>` when the broker is unknown | `kafka:orders.created` |
| `package` | `<ecosystem>:<name>` | `cargo:orders-client` |
| `database` | `<engine>:<table>`; `sql:<table>` when the engine is unknown | `sql:orders` |
| `resource` | `<engine>://<host>[/<name>]`, lower case, without user, port, query or credentials | `postgres://orders-db/orders` |

A `resource` is infrastructure a system connects to: a database server, cache, search engine,
object store or message broker. The engine comes from the URL scheme or product name
(`postgresql` and `pg` are `postgres`, `amqp` is `rabbitmq`, `minio` is `s3`, …); `name` is
the database, bucket or index, and a numeric name (a Redis database number) is dropped. A
loopback address, a template placeholder (`${DB_HOST}`), a missing host or a one-label host
named after a product or role (`db`, `redis`, `kafka`, `cache`, …) becomes the host `local`.
A system that owns a resource records it as an interface with role `owns`, naming the server
(`postgres://orders-db`) or one database on it; a system that connects to one records a
dependency with role `uses`. Graphit Code writes identities in this form; the Broker stores
them as pushed.

## Targets and outside systems

A dependency other than a `resource` names its **target**: `{"project": "<ProjectId>",
"name"?, "version"?}` for a Graphit project, or `{"external": "<id>"}` for a system outside
Graphit, exactly one of the two. `name` is the project's name when the entry was recorded, for
reading only; `version` binds a provider version (branch) instead of its default one. An
interface, a `resource` dependency or a dependency nobody pointed anywhere yet has no target.

A document registers the **outside systems** its dependencies use in `externals`: an `id` (a
lower-case slug: `stripe` is the node `external:stripe`), a `name`, `aliases` (host names and
other names it goes by) and an optional `note`.

## Nodes

The graph's `systems` are nodes of three types (`node`):

- `project`: a project, with id its `ProjectId`. A project with a document on the Broker is
  `mapped`; a project that edges point at without a document here (not pushed yet, or not in
  the Hub catalogue) is `mapped: false`, drawn from the entries that point at it: no version,
  versions or aliases, zero counts, and the name the first consumer wrote in its target (in id
  order, over the versions the graph shows), else its Hub name when the catalogue lists it.
- `resource`: a resource systems connect to, with id `resource:<engine>://<host>`, shared by
  every system that names that server whatever database on it they use. A resource on host
  `local` belongs to the system that names it: its id is `resource:<identity>@<ProjectId>`,
  since nothing shows that two systems mean the same one.
- `external`: a system outside Graphit, with id `external:<id>`. It is named, with its aliases
  and its note as `description`, as the default versions of the systems register it, merged
  by id (the first registration in id order gives the name and note; aliases are unioned and
  sorted); one nobody registers is named by its id.

A resource or external node has no version or versions and zero counts. A resource's `name`
is its identity without prefix and without `@<ProjectId>`, and its `labels` hold `engine`,
`local_to` (the system a local resource belongs to) and `owner`: the systems whose default
version has an `owns` interface of kind `resource` that names the node, or that the node
names, by the `resource` matching rule. Mapped projects come first, in id order, then the
other nodes the edges reach, in id order.

## Resolution

The Broker resolves with the same rules as Graphit Code's local partial mesh, so both give the
same edges for the same documents. Nothing is guessed: no host, alias or version range picks a
provider. Systems are taken in id order and each system's versions in name order; with
`version=default` the edges start from each system's default version, with `version=all` from
every version. For every dependency:

1. **Resource.** A `resource` dependency produces a `resolved` edge to its resource node (see
   [nodes](#nodes)), at version `""`. An identity that is not `<engine>://<host>[/<name>]`
   produces no edge.
2. **No target.** A dependency without a target is `unresolved`, with `to: null`.
3. **Itself.** A dependency whose target is the consumer's own project produces no edge.
4. **Outside.** An `external` target is `external`, with `to` the node `external:<id>` at
   version `""`.
5. **Project.** A project target binds the document of the target's `version` when that version
   is pushed, else the project's default version. The edge is `resolved` when that document
   lists an interface matching the dependency, else `drift` (one side is out of date). A
   project with no document in the resolution is `unresolved`, with `to` the project at the
   target's `version` (or `""`): its unmapped node.

**Matching.** An interface of the same kind matches when: `http`, the methods are equal or
either is `*`, and the paths have as many segments, each equal or `{}` on either side; `grpc`,
the identities are equal, or an unqualified `Service/Method` equals the end of a qualified
one, with `pkg.Service/*` matching any method; `topic`, the names are equal and the brokers
are equal or either is the generic `topic`; `graphql`, `package`, `database`, the identities
are equal; `resource`, the identities are equal or the dependency names a database on the
server the interface names (`postgres://db/orders` matches `postgres://db`). Only interfaces
that provide (`serves`, `publishes`, `owns`, `exports`) are matched.

Items of one document that land on the same edge merge: their `origins` (`agent`, `person`)
are unioned, their evidence appended (at most 8 locations), and the edge keeps the first
item's status and provider, and the first `version` and `note` given.

An edge's `id` is the lower-case hex of the first 16 bytes of SHA-256 over the consumer system,
the consumer version, the kind, the identity and the node it points at (empty when none), each
followed by a NUL byte. An unresolved edge to a project keeps its id once that project's
document arrives and the edge resolves.

**Impact** follows every edge that points at a system, whatever its status: a drifted or
unmapped provider is still the one the consumer calls.

## Who feeds it and who reads it

**Push.** `PUT /v1/mesh/projects/{project_id}?version=<branch>` takes the indexing worker's
own long-lived credential, the same bearer it sends to `/v1/indexing/workers/{worker}` (a
`gb_sc_` service credential, or a Broker access token), and needs what the worker routes need:
`indexing:work`. A push is also refused (`403 forbidden`) unless a worker registered by that
credential holds a live lease on the `index` job of that branch, in the registered repository
(not being deleted) pinned to the project: a worker pushes the branch it is indexing, right
after publishing it, and nothing else. The project must be active in the Hub catalogue. No
grant writes the mesh: there is no `mesh:write`, and job tokens and people cannot push; people
change the mesh by committing `.graphit/mesh.yaml`. A `graphit.mesh/v1` document (the former
format, extracted from code) is refused for its format.

**Removal.** Nobody deletes a document. Each minute every replica drops the documents whose
branch is no longer indexed and recomputes: the branch was deleted (before or after its
retirement), retired, or is now `excluded`, `no_marker`, `ephemeral` or `project_mismatch`, or
the repository pinned to the project is gone or being deleted. A branch waiting to be indexed
again (`pending`) keeps its document.

**Read.** Every authenticated caller reads the graph. A project the caller holds `mesh:read`
on is shown in full; any other is an anonymous node (`anon:1`, `anon:2`, … numbered per
answer, the mapped projects in id order first, then the unmapped projects the answer's edges
point at, in id order) without name, description, version, versions, aliases, labels or
counts; it keeps `mapped`. Edges touching an anonymous project lose their evidence and note,
and their anonymous end has version `""`; edges between two anonymous projects are dropped,
and so are anonymous projects no remaining edge names. Resource and external nodes are never
anonymous, but one stays only while a project the caller reads has an edge to it: the edges
of anonymous projects to any other resource or external node are dropped, with the node, so
infrastructure only hidden systems use is not revealed. A resource's `owner` label lists only
projects the caller reads, and an external node takes its name, aliases and note only from
the projects the caller reads.

An unmapped project the Hub catalogue lists is a project like any other: grants decide. One
the Broker does not know at all (not active in the catalogue) has no grants to check, so it is
treated like a resource: it stays, with its id and the name a project the caller reads wrote
for it, only while a project the caller reads points at it. Its id and that name are already
in that project's document. A system's detail and an impact query need `mesh:read` on that
system; by name, a system the caller cannot read is not found.

In the console, `projects.read` opens the **Mesh** page; an administrator who may read every
grant (`grants.read`) sees every system, anyone else sees through their own grants.

## History

A push never overwrites what the mesh said before. Each push that changes a system version's
document (its description, aliases, outside systems, interfaces or dependencies; a new commit
alone does not count) adds a **revision**: numbered from 1 per project and version, dated in UTC
to the microsecond, always later than the one before, with the commit it came from and what it
added, changed and removed. When a branch stops being indexed, its documents end in a revision
marked `retired`.

Reads without a moment answer for the latest mesh. With one, they answer for the past:

- The graph, a system and an impact take `at`, an RFC 3339 time or a date (the end of that day,
  UTC); a system and an impact also take `revision`, which stands for the moment that revision
  was recorded. The Broker resolves the documents in force at that moment with the rules above
  and answers with `as_of`. A graph from before the first revision is empty.
- A system's **history** lists its revisions, a **comparison** says what changed between two of
  them, and a **search** finds entries of any revision, saying since when each was there and,
  when it is gone, which revision removed it.

Who may see what is decided by today's grants and today's Hub catalogue, also for the past: a
project that left the catalogue is not drawn, and history, comparison and search cover only
projects the caller holds `mesh:read` on.

Revisions are never deleted, not even with the branch or the repository. They grow with the
number of changes to the mesh, not with pushes.

## Storage

Documents live in the Broker database (`mesh_documents`), as sent. Each push, removal or
catalogue change recomputes the whole mesh in one transaction that first locks the
`mesh_state` row, so concurrent writers on any replica take turns, and writes only the systems
(`mesh_systems`, with the resources each one's default version owns in
`mesh_system_resources` and, in `mesh_system_details`, its default version's description and
outside systems, the project names its targets write and the unmapped projects its edges point
at with what the catalogue says of each) and edges (`mesh_edges`) that changed. An edge's
`to_project` column holds the project it points at, mapped or not, and is null for resource and
external nodes and for edges without a target. Reads never resolve: they read the stored
systems and edges and add the nodes the edges reach. A document is at most 8 MiB and 100 000
items.

Migration 6 (Graphit Broker 0.7.0) adds `mesh_system_details` and drops every stored
`graphit.mesh/v1` document with its resolution: the v2 resolver cannot read them, and each
indexing worker pushes its branch's v2 document the next time it indexes the branch.

Revisions live in `mesh_revisions` (the document and its changes as JSON), written in the
transaction that changes `mesh_documents`. Migration 8 (Graphit Broker 0.8.1) creates it and
records every stored document as revision 1, so the history starts at the upgrade.

See the [API](api.md#service-mesh) for the routes and shapes.
