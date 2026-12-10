# Service mesh

The Broker keeps the dependency map between the systems of its Hub: for every project version,
what the system **provides** (interfaces) and what it **consumes** (dependencies), and the
consumer → provider edges between them. "Service mesh" means this map, not a runtime proxy.

Graphit Code computes one mesh document per project version from the code (routes, clients,
contracts, topics, manifests, SQL), from `.graphit/mesh.yaml` declarations and from what agents
record (`origin: agent`). Only [indexing workers](indexing.md) feed the Broker's mesh: each one
pushes the document of every branch it indexes. Developer daemons never push; they resolve
their own partial mesh locally and read the Broker's. The Broker resolves every document of
every Hub project together and serves the result, filtered by grants, to clients (`/v1/mesh`)
and to the console's **Mesh** page.

## Systems, versions and kinds

A **system** is a project (`ProjectId`) active in the Hub catalogue: its
`hub/metadata/project.json` exists with status `active` on one of the storage routes, the
default route first. Pushes for any other project are refused with `409
project_not_in_catalog`. A project that leaves the catalogue keeps its documents but drops out
of resolution; it comes back, with its Hub name, when it is listed again. Every replica checks
the catalogue once a minute and recomputes when a project joined, left or was renamed.

Each system has one document per **version** (a branch or release). Its **default version** is
`main` when pushed, else `master`, else the one with the latest `generated_at` (the last by name
on a tie). A system's name is its Hub catalogue name.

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
loopback address, a template placeholder (`${DB_HOST}`) or a missing host becomes the host
`local`. A system that owns a resource declares it as an interface with role `owns`, naming
the server (`postgres://orders-db`) or one database on it; a system that connects to one
declares a dependency with role `uses`.

## Nodes

The graph's `systems` are nodes of three types (`node`):

- `project`: a system, with id its `ProjectId`.
- `resource`: a resource systems connect to, with id `resource:<engine>://<host>`, shared by
  every system that names that server whatever database on it they use. A resource on host
  `local` belongs to the system that names it: its id is `resource:<identity>@<ProjectId>`,
  since nothing shows that two systems mean the same one.
- `external`: a host outside the Hub that systems call, with id `external:<host>`.

A resource or external node has `name` (the resource identity without prefix and without
`@<ProjectId>`, or the host), no version, versions or aliases and zero counts. A resource's
`labels` hold `engine`, `local_to` (the system a local resource belongs to) and `owner`: the
systems whose default version has an `owns` interface of kind `resource` that names the node,
or that the node names, by the `resource` matching rule. Project nodes come first, in id
order, then the resource and external nodes the edges reach, in id order.
## Resolution

The Broker resolves with the same rules as Graphit Code's local partial mesh, so both give the
same edges. Systems are taken in id order and each system's versions in name order; with
`version=default` the edges start from each system's default version, with `version=all` from
every version. For every dependency:

1. **Resource.** A `resource` dependency always produces a `resolved` edge to its resource
   node (see [nodes](#nodes)), at version `""`; a system never provides a resource to itself.
   An identity that is not `<engine>://<host>[/<name>]` produces no edge. Otherwise, **own
   interface**: a dependency the same version's own interfaces satisfy produces no edge.
2. **Matching.** An interface of the same kind matches when: `http`, the methods are equal or
   either is `*`, and the paths have as many segments, each equal or `{}` on either side;
   `grpc`, the identities are equal, or an unqualified `Service/Method` equals the end of a
   qualified one, with `pkg.Service/*` matching any method; `topic`, the names are equal and
   the brokers are equal or either is the generic `topic`; `graphql`, `package`, `database`,
   the identities are equal; `resource`, the identities are equal or the dependency names a
   database on the server the interface names (`postgres://db/orders` matches
   `postgres://db`). Only interfaces that provide (`serves`, `publishes`, `owns`, `exports`)
   are matched.
3. **Pinned provider.** A `target` (`{"project": id or case-insensitive name, "version"?}`)
   pins that system; an unknown project is `unresolved`. Without a target,
   `attributes.host` pins the first system by id whose name, or one of whose aliases, equals
   the host or its first DNS label (case-insensitive); a host naming the consumer itself
   produces no edge. A pinned system is matched at the target's version when it was pushed,
   else at its provider version: `resolved` when it offers the interface, else `drift`.
4. **Candidates.** Otherwise every other system whose provider version offers the interface is
   a candidate. The provider version of a `package` dependency with a semver requirement
   (`^1.2`, `>=1, <2`) is the version whose document exports the package at the highest
   version the requirement accepts; every other dependency binds the default version.
5. **Count.** One candidate is `resolved`; several are `ambiguous`, with `to` the first by
   name and `candidates` listing all by name. No candidate gives no edge for `database`
   (tables nobody owns are private); `external` for `http`, `grpc` or `graphql` with a host,
   with `to` the host's external node at version `""`; `external` for `package` and
   `unresolved` otherwise, both with `to: null`.

An edge's `target` is the project a declaration named, else the host the code called. Items
that land on the same edge merge: their `origins` (`extracted`, `declared`, `agent`) are
unioned, their evidence appended (at most 8 locations), and the edge keeps the first item's
status and version constraint.

An edge's `id` is the lower-case hex of the first 16 bytes of SHA-256 over the consumer system,
the consumer version, the kind, the identity and the provider system (empty when none), each
followed by a NUL byte.

## Who feeds it and who reads it

**Push.** `PUT /v1/mesh/projects/{project_id}?version=<branch>` takes the indexing worker's
own long-lived credential, the same bearer it sends to `/v1/indexing/workers/{worker}` (a
`gb_sc_` service credential, or a Broker access token), and needs what the worker routes need:
`indexing:work`. A push is also refused (`403 forbidden`) unless a worker registered by that
credential holds a live lease on the `index` job of that branch, in the registered repository
(not being deleted) pinned to the project: a worker pushes the branch it is indexing, right
after publishing it, and nothing else. The project must be active in the Hub catalogue. No
grant writes the mesh: there is no `mesh:write`, and job tokens and people cannot push.

**Removal.** Nobody deletes a document. Each minute every replica drops the documents whose
branch is no longer indexed and recomputes: the branch was deleted (before or after its
retirement), retired, or is now `excluded`, `no_marker`, `ephemeral` or `project_mismatch`, or
the repository pinned to the project is gone or being deleted. A branch waiting to be indexed
again (`pending`) keeps its document.

**Read.** Every authenticated caller reads the graph. A system the caller holds `mesh:read` on
is shown in full; any other is an anonymous node (`anon:1`, `anon:2`, … numbered in id order
per answer) without name, version, versions, aliases, labels or counts. Edges touching an
anonymous system lose their evidence and target, and their anonymous end has version `""`;
edges between two anonymous systems are dropped, and so are anonymous systems no remaining
edge names. Resource and external nodes are never anonymous, but one stays only while a
system the caller reads has an edge to it: the edges of anonymous systems to any other
resource or external node are dropped, with the node, so infrastructure only hidden systems
use is not revealed. A resource's `owner` label lists only systems the caller reads. A
system's detail and an impact query need `mesh:read` on that system; by name, a system the
caller cannot read is not found.

In the console, `projects.read` opens the **Mesh** page; an administrator who may read every
grant (`grants.read`) sees every system, anyone else sees through their own grants.

## Storage

Documents live in the Broker database (`mesh_documents`), as sent. Each push, removal or
catalogue change recomputes the whole mesh in one transaction that first locks the
`mesh_state` row, so concurrent writers on any replica take turns, and writes only the systems
(`mesh_systems`, with the resources each one's default version owns in
`mesh_system_resources`) and edges (`mesh_edges`) that changed. An edge's `to_project` column
holds its provider only when that is a project. Reads never resolve: they read the stored
systems and edges and add the resource and external nodes the edges reach. A document is at
most 8 MiB and 100 000 items.

See the [API](api.md#service-mesh) for the routes and shapes.
