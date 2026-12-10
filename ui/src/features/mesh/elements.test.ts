import { describe, expect, it } from 'vitest'
import { EDGE_STATUSES, MESH_KINDS, type MeshGraph } from '@/api/schemas'
import { meshFor, meshGraph, MESH } from '@/mocks/mesh'
import { filterMesh, issues, statusCounts, toElements } from './elements'

const all = { kinds: new Set(MESH_KINDS), statuses: new Set(EDGE_STATUSES), query: '' }
const graph: MeshGraph = meshGraph

describe('mesh elements', () => {
  it('draws every system, an outside node per external or unresolved target, and every edge', () => {
    const elements = toElements(filterMesh(meshFor((id) => id !== MESH.legacy), all), (s) => s.name ?? s.id)
    const nodes = elements.filter((e) => e.group === 'nodes')
    expect(nodes.filter((n) => n.classes?.includes('system'))).toHaveLength(graph.systems.length)
    expect(nodes.find((n) => n.data.id === 'anon:1')?.classes).toBe('system anonymous')
    expect(nodes.some((n) => n.classes === 'outside external' && n.data.label === 'api.stripe.com')).toBe(true)
    expect(elements.filter((e) => e.group === 'edges')).toHaveLength(graph.edges.length)
  })

  it('filters by kind and status, and a search keeps matching systems with their neighbours', () => {
    const topics = filterMesh(graph, { ...all, kinds: new Set(['topic'] as const) })
    expect(topics.edges.every((e) => e.kind === 'topic')).toBe(true)
    expect(topics.systems).toHaveLength(graph.systems.length)
    const drift = filterMesh(graph, { ...all, statuses: new Set(['drift'] as const) })
    expect(drift.edges.map((e) => e.status)).toEqual(['drift'])
    const search = filterMesh(graph, { ...all, query: 'billing' })
    expect(search.systems.map((s) => s.name)).toContain('billing')
    expect(search.edges.every((e) => [e.from.system, e.to?.system].includes(graph.systems.find((s) => s.name === 'billing')!.id))).toBe(true)
  })

  it('lists drift, unresolved and ambiguous edges, drift first', () => {
    expect(issues(graph.edges).map((e) => e.status)).toEqual(['drift', 'unresolved', 'ambiguous'])
    expect(statusCounts(graph.edges)).toMatchObject({ drift: 1, unresolved: 1, ambiguous: 1 })
  })
})
