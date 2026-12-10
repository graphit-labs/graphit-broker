import type { MeshEdge, MeshExternal, MeshGraph, MeshItem, MeshSystem, SystemNode } from '@/api/schemas'
import { PROJECT } from './fixtures'

/*
 * A small resolved mesh (v2) for the mock Broker: six systems with a mesh file, every edge
 * status, two versions of the field app, a database server two systems share, a cache local to
 * billing, an outside system (Stripe) billing registers, a project others point at that has no
 * mesh file on the Broker yet, and a dependency that names no target. `meshFor` anonymises it
 * the way the Broker does for a caller without `mesh:read` on some systems.
 */

export const MESH = {
  field: PROJECT.field,
  design: PROJECT.design,
  orders: '01JD0A1B2C3D4E5F6G7H8J9K0M',
  billing: '01JD0B2C3D4E5F6G7H8J9K0M1N',
  notifications: '01JD0C3D4E5F6G7H8J9K0M1N2P',
  legacy: '01JD0D4E5F6G7H8J9K0M1N2P3Q',
  /** Unmapped: no mesh file on the Broker, only named by notifications' entries. */
  templates: '01JD0E5F6G7H8J9K0M1N2P3Q4R',
}

const item = (kind: MeshItem['kind'], identity: string, role: string, extra: Partial<MeshItem> = {}): MeshItem => ({
  kind,
  identity,
  role,
  origin: 'agent',
  evidence: [],
  ...extra,
})
const at = (path: string, start_line: number, end_line = start_line) => ({ path, start_line, end_line })

type Source = {
  id: string
  name: string
  description?: string
  versions: string[]
  aliases: string[]
  externals?: MeshExternal[]
  updated_at: string
  interfaces: MeshItem[]
  dependencies: MeshItem[]
}

const STRIPE: MeshExternal = { id: 'stripe', name: 'Stripe', aliases: ['api.stripe.com'], note: 'Card payments and refunds' }

const SOURCES: Source[] = [
  {
    id: MESH.field, name: 'field-app', versions: ['main', 'release/2.4'], aliases: [], updated_at: '2026-12-09T18:20:00Z',
    interfaces: [],
    dependencies: [
      item('http', 'GET /orders/{}', 'calls', { target: { project: MESH.orders, name: 'orders' }, evidence: [at('src/api/orders.ts', 14, 18)] }),
      item('http', 'POST /payments', 'calls', { target: { project: MESH.billing, name: 'billing' }, evidence: [at('src/api/pay.ts', 9)] }),
      item('package', 'npm:@acme/ui-kit', 'links', { version: '^4.2', origin: 'person', target: { project: MESH.design, name: 'design-system' }, evidence: [at('package.json', 21)] }),
      item('http', 'GET /search', 'calls', { note: 'The search service is not registered yet', evidence: [at('src/api/search.ts', 5)] }),
    ],
  },
  {
    id: MESH.orders, name: 'orders', description: 'Takes and tracks customer orders.', versions: ['main'], aliases: ['orders-svc'], updated_at: '2026-12-10T02:02:00Z',
    interfaces: [
      item('http', 'GET /orders/{}', 'serves', { evidence: [at('src/routes.rs', 40, 52)] }),
      item('http', 'POST /orders', 'serves', { evidence: [at('src/routes.rs', 60, 75)] }),
      item('topic', 'kafka:orders.created', 'publishes', { evidence: [at('src/events.rs', 12)] }),
      item('database', 'postgres:orders', 'owns', { evidence: [at('migrations/0001_orders.sql', 1, 20)] }),
      item('resource', 'postgres://orders-db', 'owns', { origin: 'person', evidence: [at('.graphit/mesh.yaml', 3, 6)] }),
    ],
    dependencies: [
      item('resource', 'postgres://orders-db/orders', 'uses', { evidence: [at('config/database.yml', 4)] }),
      item('http', 'POST /charges', 'calls', { origin: 'person', target: { project: MESH.billing, name: 'billing' }, evidence: [at('src/billing.rs', 30, 34)] }),
      item('grpc', 'billing.v1.Invoices/Create', 'calls', {
        target: { project: MESH.billing, name: 'billing', version: 'main' }, note: 'Seen in the invoice job', evidence: [at('src/jobs/invoice.rs', 88)],
      }),
    ],
  },
  {
    id: MESH.billing, name: 'billing', versions: ['main'], aliases: ['billing.internal'], externals: [STRIPE], updated_at: '2026-12-08T14:45:00Z',
    interfaces: [item('http', 'POST /charges', 'serves', { evidence: [at('app/charges.py', 22)] }), item('grpc', 'billing.v1.Invoices/*', 'serves', { evidence: [at('proto/invoices.proto', 5, 30)] })],
    dependencies: [
      item('http', 'POST /v1/charges', 'calls', { target: { external: 'stripe' }, evidence: [at('app/stripe.py', 51)] }),
      item('resource', 'redis://local', 'uses', { evidence: [at('app/settings.py', 12)] }),
    ],
  },
  {
    id: MESH.design, name: 'design-system', versions: ['main'], aliases: [], updated_at: '2026-12-01T10:00:00Z',
    interfaces: [item('package', 'npm:@acme/ui-kit', 'exports', { version: '4.6.1', evidence: [at('package.json', 2)] })],
    dependencies: [],
  },
  {
    id: MESH.notifications, name: 'notifications', versions: ['main'], aliases: [], updated_at: '2026-12-07T08:30:00Z',
    interfaces: [],
    dependencies: [
      item('topic', 'kafka:orders.created', 'subscribes', { target: { project: MESH.orders, name: 'orders' }, evidence: [at('src/consumer.go', 17)] }),
      item('http', 'GET /templates/{}', 'calls', { target: { project: MESH.templates, name: 'templates' }, evidence: [at('src/templates.go', 40)] }),
      item('resource', 'postgres://orders-db/orders', 'uses', { evidence: [at('src/store.go', 9)] }),
    ],
  },
  {
    id: MESH.legacy, name: 'legacy-orders', versions: ['main'], aliases: [], updated_at: '2026-10-02T12:00:00Z',
    interfaces: [item('topic', 'kafka:orders.created', 'publishes', { evidence: [at('lib/publisher.rb', 8)] })],
    dependencies: [],
  },
]

/** Projects other systems point at that have no mesh on the Broker: the name their entries recorded. */
const UNMAPPED: { id: string; name: string }[] = [{ id: MESH.templates, name: 'templates' }]

const end = (system: string, version = 'main') => ({ system, version })
const edge = (id: string, e: Omit<MeshEdge, 'id' | 'evidence' | 'origins'> & Partial<MeshEdge>): MeshEdge => ({
  id: id.padEnd(32, '0'),
  evidence: [],
  origins: ['agent'],
  ...e,
})

const EDGES: MeshEdge[] = [
  edge('e1', { kind: 'http', identity: 'GET /orders/{}', from: end(MESH.field), to: end(MESH.orders), status: 'resolved', evidence: [at('src/api/orders.ts', 14, 18)] }),
  edge('e2', { kind: 'http', identity: 'POST /payments', from: end(MESH.field), to: end(MESH.billing), status: 'drift', evidence: [at('src/api/pay.ts', 9)] }),
  edge('e3', { kind: 'package', identity: 'npm:@acme/ui-kit', from: end(MESH.field), to: end(MESH.design), status: 'resolved', version: '^4.2', origins: ['person'] }),
  edge('e4', { kind: 'http', identity: 'POST /charges', from: end(MESH.orders), to: end(MESH.billing), status: 'resolved', origins: ['person'] }),
  edge('e5', { kind: 'http', identity: 'POST /v1/charges', from: end(MESH.billing), to: end('external:stripe', ''), status: 'external', evidence: [at('app/stripe.py', 51)] }),
  edge('e6', { kind: 'topic', identity: 'kafka:orders.created', from: end(MESH.notifications), to: end(MESH.orders), status: 'resolved', evidence: [at('src/consumer.go', 17)] }),
  edge('e7', { kind: 'http', identity: 'GET /templates/{}', from: end(MESH.notifications), to: end(MESH.templates, ''), status: 'unresolved', evidence: [at('src/templates.go', 40)] }),
  edge('e8', {
    kind: 'grpc', identity: 'billing.v1.Invoices/Create', from: end(MESH.orders), to: end(MESH.billing), status: 'resolved', note: 'Seen in the invoice job',
    evidence: [at('src/jobs/invoice.rs', 88)],
  }),
  edge('e9', { kind: 'http', identity: 'GET /orders/{}', from: end(MESH.field, 'release/2.4'), to: end(MESH.orders), status: 'resolved' }),
  edge('e10', { kind: 'resource', identity: 'postgres://orders-db/orders', from: end(MESH.orders), to: end('resource:postgres://orders-db', ''), status: 'resolved', evidence: [at('config/database.yml', 4)] }),
  edge('e11', { kind: 'resource', identity: 'postgres://orders-db/orders', from: end(MESH.notifications), to: end('resource:postgres://orders-db', ''), status: 'resolved', evidence: [at('src/store.go', 9)] }),
  edge('e12', { kind: 'resource', identity: 'redis://local', from: end(MESH.billing), to: end(`resource:redis://local@${MESH.billing}`, ''), status: 'resolved', evidence: [at('app/settings.py', 12)] }),
  edge('e13', { kind: 'http', identity: 'GET /search', from: end(MESH.field), to: null, status: 'unresolved', note: 'The search service is not registered yet', evidence: [at('src/api/search.ts', 5)] }),
]

const isProject = (id: string) => !id.startsWith('resource:') && !id.startsWith('external:')

/** `engine://host[/name]`: equal, or `owned` names the server of `identity`. */
const ownsResource = (owned: string, identity: string) => identity === owned || identity.startsWith(`${owned}/`)

/**
 * The resource and outside nodes the edges reach: a resource with its engine, the system it is
 * local to and its readable owners; an outside system with the name, host names and note the
 * mesh file registering it gives.
 */
function synthetic(edges: MeshEdge[], visible: (id: string) => boolean): SystemNode[] {
  const ids = [...new Set(edges.flatMap((e) => (e.to && !isProject(e.to.system) ? [e.to.system] : [])))].sort()
  return ids.map((id): SystemNode => {
    const base = { id, anonymous: false, version: null, versions: [], aliases: [], interfaces: 0, dependencies: 0, mapped: true }
    if (id.startsWith('external:')) {
      const slug = id.slice('external:'.length)
      const known = SOURCES.flatMap((s) => (visible(s.id) ? (s.externals ?? []) : [])).find((x) => x.id === slug)
      return { ...base, node: 'external', name: known?.name ?? null, aliases: known?.aliases ?? [], description: known?.note, labels: {} }
    }
    const rest = id.slice('resource:'.length)
    const at = rest.lastIndexOf('@')
    const name = at >= 0 ? rest.slice(0, at) : rest
    const labels: Record<string, string[]> = { engine: [name.split('://')[0]!] }
    if (at >= 0) labels.local_to = [rest.slice(at + 1)]
    const owners = SOURCES.filter(
      (s) => visible(s.id) && s.interfaces.some((i) => i.kind === 'resource' && i.role === 'owns' && (ownsResource(i.identity, name) || ownsResource(name, i.identity))),
    ).map((s) => s.id).sort()
    if (owners.length > 0) labels.owner = owners
    return { ...base, node: 'resource', name, labels }
  })
}

const node = (s: Source): SystemNode => ({
  id: s.id, node: 'project', name: s.name, description: s.description, anonymous: false, version: s.versions[0]!, versions: s.versions, aliases: s.aliases, labels: {},
  interfaces: s.interfaces.length, dependencies: s.dependencies.length, updated_at: s.updated_at, mapped: true,
})

const unmapped = (id: string, name: string | null, anonymous: boolean): SystemNode => ({
  id, node: 'project', name, anonymous, version: null, versions: [], aliases: [], labels: {}, interfaces: 0, dependencies: 0, mapped: false,
})

/**
 * The mesh as a caller who reads the systems `visible` accepts sees it, anonymised like the
 * Broker does: hidden projects (mapped or not) become `anon:<n>` in id order, edges between two
 * of them are dropped, and so are edges from one to a resource or outside system no readable
 * system reaches, edges touching one lose evidence and note, and unnamed hidden or unmapped
 * projects go.
 */
export function meshFor(visible: (id: string) => boolean, version: 'default' | 'all' = 'default'): MeshGraph {
  const projects = [...SOURCES.map((s) => s.id), ...UNMAPPED.map((u) => u.id)].sort()
  const hidden = projects.filter((id) => !visible(id))
  const hides = (id: string) => hidden.includes(id)
  const alias = (id: string) => (hides(id) ? `anon:${hidden.indexOf(id) + 1}` : id)
  const point = (p: { system: string; version: string }) => ({ system: alias(p.system), version: hides(p.system) ? '' : p.version })
  const chosen = EDGES.filter((e) => version === 'all' || e.from.version === 'main')
  const shown = new Set(chosen.filter((e) => !hides(e.from.system) && e.to && !isProject(e.to.system)).map((e) => e.to!.system))
  const edges = chosen
    .filter((e) => !(hides(e.from.system) && (!e.to || hides(e.to.system) || (!isProject(e.to.system) && !shown.has(e.to.system)))))
    .map((e) => {
      const out = { ...e, from: point(e.from), to: e.to && point(e.to) }
      return hides(e.from.system) || (e.to && hides(e.to.system)) ? { ...out, evidence: [], note: undefined } : out
    })
  const named = new Set(edges.flatMap((e) => [e.from.system, ...(e.to ? [e.to.system] : [])]))
  const systems = projects
    .map((id): SystemNode => {
      const source = SOURCES.find((s) => s.id === id)
      if (!hides(id)) return source ? node(source) : unmapped(id, UNMAPPED.find((u) => u.id === id)!.name, false)
      return source ? { ...unmapped(alias(id), null, true), mapped: true } : unmapped(alias(id), null, true)
    })
    .filter((s) => (!s.anonymous && s.mapped) || named.has(s.id))
  return { format: 'graphit.mesh.graph/v2', scope: 'broker', systems: [...systems, ...synthetic(edges, visible)], edges }
}

export const meshGraph = meshFor(() => true)

/** One system version's detail, or null when the mesh has no document for such a system or version. */
export function meshSystem(id: string, version: string | null, visible: (id: string) => boolean): MeshSystem | null {
  const source = SOURCES.find((s) => s.id === id)
  const v = version ?? source?.versions[0]
  if (!source || !v || !source.versions.includes(v)) return null
  const graph = meshFor(visible, 'all')
  const dependencies = v === 'main' ? source.dependencies : source.dependencies.slice(0, 1)
  return {
    format: 'graphit.mesh.system/v2',
    // The system at the version asked for.
    system: { ...node(source), version: v, dependencies: dependencies.length },
    document: {
      format: 'graphit.mesh/v2',
      project: { id, name: source.name }, version: v, commit: '9f1c2e7a4b5d', generated_at: source.updated_at, description: source.description,
      aliases: source.aliases, externals: source.externals ?? [], interfaces: source.interfaces, dependencies,
    },
    // Edges from the other systems' default versions that bind this version.
    inbound: graph.edges.filter((e) => e.from.system !== id && e.from.version !== 'release/2.4' && e.to?.system === id && e.to.version === v),
    outbound: graph.edges.filter((e) => e.from.system === id && e.from.version === v),
  }
}
