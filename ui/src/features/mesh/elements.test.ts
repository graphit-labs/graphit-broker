import { describe, expect, it } from 'vitest'
import { EDGE_STATUSES, MESH_KINDS, type MeshGraph } from '@/api/schemas'
import { meshFor, meshGraph, MESH } from '@/mocks/mesh'
import { filterMesh, issues, statusCounts, toElements } from './elements'

const all = { kinds: new Set(MESH_KINDS), statuses: new Set(EDGE_STATUSES), query: '' }
const graph: MeshGraph = meshGraph

describe('mesh elements', () => {
  it('draws every system, resource and outside host, a node per target without a provider, and every edge', () => {
    const elements = toElements(filterMesh(meshFor((id) => id !== MESH.legacy), all), (s) => s.name ?? s.id)
    const nodes = elements.filter((e) => e.group === 'nodes')
    expect(nodes.filter((n) => n.classes?.includes('system'))).toHaveLength(graph.systems.length)
    expect(nodes.find((n) => n.data.id === 'anon:1')?.classes).toBe('system anonymous')
    expect(nodes.find((n) => n.data.id === 'external:api.stripe.com')).toMatchObject({ classes: 'system external', data: { label: 'api.stripe.com' } })
    expect(nodes.find((n) => n.data.id === 'resource:postgres://orders-db')?.classes).toBe('system resource')
    expect(nodes.filter((n) => String(n.classes).startsWith('outside')).map((n) => n.classes)).toEqual(['outside unresolved'])
    expect(elements.filter((e) => e.group === 'edges')).toHaveLength(graph.edges.length)
  })

  it('keeps a resource only while a readable system reaches it, and only readable owners', () => {
    const db = 'resource:postgres://orders-db'
    expect(graph.systems.find((s) => s.id === db)).toMatchObject({ node: 'resource', labels: { engine: ['postgres'], owner: [MESH.orders] } })
    // Hiding orders keeps the server notifications uses, without its hidden owner.
    const noOrders = meshFor((id) => id !== MESH.orders)
    expect(noOrders.systems.find((s) => s.id === db)?.labels.owner).toBeUndefined()
    // Hiding billing drops its local cache and the outside host only billing calls.
    const noBilling = meshFor((id) => id !== MESH.billing)
    expect(noBilling.systems.some((s) => s.id.startsWith('resource:redis://') || s.id.startsWith('external:'))).toBe(false)
    expect(noBilling.edges.some((e) => e.kind === 'resource' && e.identity === 'redis://local')).toBe(false)
  })

  it('filters by kind and status, and a search keeps matching systems with their neighbours', () => {
    const topics = filterMesh(graph, { ...all, kinds: new Set(['topic'] as const) })
    expect(topics.edges.every((e) => e.kind === 'topic')).toBe(true)
    // Every project stays; resources and outside hosts no topic edge reaches go.
    expect(topics.systems).toHaveLength(graph.systems.filter((s) => s.node === 'project').length)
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
