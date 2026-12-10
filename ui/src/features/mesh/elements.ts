import type { ElementDefinition } from 'cytoscape'
import { EDGE_STATUSES, type EdgeStatus, type MeshEdge, type MeshGraph, type MeshKind, type SystemNode } from '@/api/schemas'

/*
 * Pure view logic of the Mesh page: filtering, the elements the graph draws and the list of
 * edges that need attention. The Broker already resolved and anonymised everything.
 */

/** The design token each kind's edges are drawn with (light and dark themes alike). */
export const KIND_TOKEN: Record<MeshKind, string> = {
  http: '--accent',
  grpc: '--info',
  graphql: '--syn-keyword',
  topic: '--syn-number',
  package: '--success',
  database: '--syn-comment',
  resource: '--syn-type',
}

export const STATUS_TONE: Record<EdgeStatus, 'success' | 'warning' | 'neutral' | 'danger'> = {
  resolved: 'success',
  drift: 'warning',
  external: 'neutral',
  unresolved: 'danger',
}

/** Statuses listed under "Needs attention". */
export const ISSUE_STATUSES: EdgeStatus[] = ['drift', 'unresolved']

export type MeshFilter = { kinds: ReadonlySet<MeshKind>; statuses: ReadonlySet<EdgeStatus>; query: string }

export type FilteredMesh = { systems: SystemNode[]; edges: MeshEdge[] }

const matches = (system: SystemNode, q: string) =>
  [system.name ?? '', system.id, ...system.aliases].some((value) => value.toLowerCase().includes(q))

/** A project with a mesh on the Broker; every other node only exists because edges reach it. */
const standalone = (system: SystemNode) => system.node === 'project' && system.mapped

/**
 * Edges of the chosen kinds and statuses. A search keeps the systems whose name, id or alias
 * matches and the edges whose identity or note matches, with every system these edges touch;
 * without a search every mapped project stays, connected or not, and a resource, outside system
 * or unmapped project stays while a shown edge reaches it.
 */
export function filterMesh(graph: MeshGraph, filter: MeshFilter): FilteredMesh {
  const q = filter.query.trim().toLowerCase()
  const shown = graph.edges.filter((e) => filter.kinds.has(e.kind) && filter.statuses.has(e.status))
  if (!q) {
    const reached = new Set(shown.flatMap((e) => (e.to ? [e.to.system] : [])))
    return { systems: graph.systems.filter((s) => standalone(s) || reached.has(s.id)), edges: shown }
  }
  const hit = new Set(graph.systems.filter((s) => matches(s, q)).map((s) => s.id))
  const edges = shown.filter(
    (e) => hit.has(e.from.system) || (e.to && hit.has(e.to.system)) || e.identity.toLowerCase().includes(q) || e.note?.toLowerCase().includes(q),
  )
  const keep = new Set(hit)
  for (const e of edges) {
    keep.add(e.from.system)
    if (e.to) keep.add(e.to.system)
  }
  return { systems: graph.systems.filter((s) => keep.has(s.id)), edges }
}

/** The node an edge that names no target points at: what it uses, drawn on its own. */
export const outsideId = (edge: MeshEdge) => `outside:${edge.status}:${edge.identity}`

/**
 * The classes a graph node is drawn with: every selectable node is a `system`, then its type;
 * a project may be anonymous and unmapped (no mesh file on the Broker).
 */
export function nodeClasses(system: Pick<SystemNode, 'node' | 'anonymous' | 'mapped'>): string {
  if (system.node !== 'project') return `system ${system.node}`
  return ['system', system.anonymous && 'anonymous', !system.mapped && 'unmapped'].filter(Boolean).join(' ')
}

/**
 * Cytoscape elements: one node per system, resource and outside system the Broker lists, one
 * per edge that names no target, one edge per mesh edge.
 */
export function toElements({ systems, edges }: FilteredMesh, label: (system: SystemNode) => string): ElementDefinition[] {
  const nodes: ElementDefinition[] = systems.map((s) => ({
    group: 'nodes',
    data: { id: s.id, label: label(s) },
    classes: nodeClasses(s),
  }))
  const outside = new Map<string, ElementDefinition>()
  const links: ElementDefinition[] = edges.map((e) => {
    let target = e.to?.system
    if (!target) {
      target = outsideId(e)
      if (!outside.has(target)) outside.set(target, { group: 'nodes', data: { id: target, label: e.identity }, classes: `outside ${e.status}` })
    }
    return { group: 'edges', data: { id: e.id, source: e.from.system, target, kind: e.kind, status: e.status }, classes: `${e.kind} ${e.status}` }
  })
  return [...nodes, ...outside.values(), ...links]
}

/** Edges that need someone to look: drift first, then unresolved. */
export function issues(edges: MeshEdge[]): MeshEdge[] {
  const rank = (e: MeshEdge) => ISSUE_STATUSES.indexOf(e.status)
  return edges.filter((e) => rank(e) >= 0).sort((a, b) => rank(a) - rank(b) || a.from.system.localeCompare(b.from.system) || a.identity.localeCompare(b.identity))
}

/** Edge counts per status, for the filter chips. */
export function statusCounts(edges: MeshEdge[]): Record<EdgeStatus, number> {
  const counts = Object.fromEntries(EDGE_STATUSES.map((s) => [s, 0])) as Record<EdgeStatus, number>
  for (const e of edges) counts[e.status] += 1
  return counts
}

/** A resource's engine, from its `engine` label. */
export const engineOf = (system: Pick<SystemNode, 'labels'>) => system.labels.engine?.[0]

const PREFIXES = ['external:', 'resource:']

/** A node's id without its `external:` or `resource:` prefix. */
export const bareId = (id: string) => {
  const prefix = PREFIXES.find((p) => id.startsWith(p))
  return prefix ? id.slice(prefix.length) : id
}

/**
 * A system's name (an outside system's display name), its id without prefix when it has none,
 * or "Private system" for one the caller's grants don't cover.
 */
export function systemLabel(system: Pick<SystemNode, 'name' | 'id' | 'anonymous'> | undefined, t: (key: string) => string): string {
  if (!system) return '—'
  if (system.anonymous) return t('mesh.anonymous')
  return system.name ?? bareId(system.id)
}
