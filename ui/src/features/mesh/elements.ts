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
}

export const STATUS_TONE: Record<EdgeStatus, 'success' | 'info' | 'warning' | 'neutral' | 'danger'> = {
  resolved: 'success',
  ambiguous: 'info',
  drift: 'warning',
  external: 'neutral',
  unresolved: 'danger',
}

/** Statuses listed under "Needs attention". */
export const ISSUE_STATUSES: EdgeStatus[] = ['drift', 'unresolved', 'ambiguous']

export type MeshFilter = { kinds: ReadonlySet<MeshKind>; statuses: ReadonlySet<EdgeStatus>; query: string }

export type FilteredMesh = { systems: SystemNode[]; edges: MeshEdge[] }

const matches = (system: SystemNode, q: string) =>
  [system.name ?? '', system.id, ...system.aliases].some((value) => value.toLowerCase().includes(q))

/**
 * Edges of the chosen kinds and statuses. A search keeps the systems whose name, id or alias
 * matches and the edges whose identity or target matches, with every system these edges touch;
 * without a search every system stays, connected or not.
 */
export function filterMesh(graph: MeshGraph, filter: MeshFilter): FilteredMesh {
  const q = filter.query.trim().toLowerCase()
  const shown = graph.edges.filter((e) => filter.kinds.has(e.kind) && filter.statuses.has(e.status))
  if (!q) return { systems: graph.systems, edges: shown }
  const hit = new Set(graph.systems.filter((s) => matches(s, q)).map((s) => s.id))
  const edges = shown.filter(
    (e) => hit.has(e.from.system) || (e.to && hit.has(e.to.system)) || e.identity.toLowerCase().includes(q) || e.target?.toLowerCase().includes(q),
  )
  const keep = new Set(hit)
  for (const e of edges) {
    keep.add(e.from.system)
    if (e.to) keep.add(e.to.system)
  }
  return { systems: graph.systems.filter((s) => keep.has(s.id)), edges }
}

/** The node an edge without a provider points at: its host, package or topic. */
export const outsideId = (edge: MeshEdge) => `outside:${edge.status}:${edge.target ?? edge.identity}`

/** Cytoscape elements: one node per system, one per outside target, one edge per mesh edge. */
export function toElements({ systems, edges }: FilteredMesh, label: (system: SystemNode) => string): ElementDefinition[] {
  const nodes: ElementDefinition[] = systems.map((s) => ({
    group: 'nodes',
    data: { id: s.id, label: label(s) },
    classes: s.anonymous ? 'system anonymous' : 'system',
  }))
  const outside = new Map<string, ElementDefinition>()
  const links: ElementDefinition[] = edges.map((e) => {
    let target = e.to?.system
    if (!target) {
      target = outsideId(e)
      if (!outside.has(target)) outside.set(target, { group: 'nodes', data: { id: target, label: e.target ?? e.identity }, classes: `outside ${e.status}` })
    }
    return { group: 'edges', data: { id: e.id, source: e.from.system, target, kind: e.kind, status: e.status }, classes: `${e.kind} ${e.status}` }
  })
  return [...nodes, ...outside.values(), ...links]
}

/** Edges that need someone to look: drift first, then unresolved, then ambiguous. */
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

/** A system's name, or "Private system" for one the caller's grants don't cover. */
export function systemLabel(system: Pick<SystemNode, 'name' | 'id' | 'anonymous'> | undefined, t: (key: string) => string): string {
  if (!system) return '—'
  return system.anonymous || !system.name ? t('mesh.anonymous') : system.name
}
