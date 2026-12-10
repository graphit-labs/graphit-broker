import { describe, expect, it } from 'vitest'
import { EDGE_STATUSES, MESH_KINDS, meshGraph as meshGraphSchema, meshSystem as meshSystemSchema, type MeshGraph } from '@/api/schemas'
import { meshFor, meshGraph, meshSystem, MESH } from '@/mocks/mesh'
import { filterMesh, issues, nodeClasses, statusCounts, systemLabel, toElements } from './elements'

const all = { kinds: new Set(MESH_KINDS), statuses: new Set(EDGE_STATUSES), query: '' }
const graph: MeshGraph = meshGraph
const t = (key: string) => (key === 'mesh.anonymous' ? 'Private system' : key)

describe('mesh elements', () => {
  it('draws every system, resource and outside system, a node per edge without a target, and every edge', () => {
    const elements = toElements(filterMesh(meshFor((id) => id !== MESH.notifications), all), (s) => systemLabel(s, t))
    const nodes = elements.filter((e) => e.group === 'nodes')
    expect(nodes.filter((n) => n.classes?.includes('system'))).toHaveLength(graph.systems.length)
    expect(nodes.find((n) => n.data.id === 'anon:1')?.classes).toBe('system anonymous')
    expect(nodes.find((n) => n.data.id === 'resource:postgres://orders-db')?.classes).toBe('system resource')
    expect(nodes.filter((n) => String(n.classes).startsWith('outside')).map((n) => n.data.label)).toEqual(['GET /search'])
    expect(elements.filter((e) => e.group === 'edges')).toHaveLength(graph.edges.length)
  })

  it('labels an outside system by its name, falling back to its id without prefix', () => {
    const stripe = graph.systems.find((s) => s.id === 'external:stripe')!
    expect(stripe).toMatchObject({ node: 'external', name: 'Stripe', aliases: ['api.stripe.com'], description: 'Card payments and refunds' })
    const node = toElements(filterMesh(graph, all), (s) => systemLabel(s, t)).find((n) => n.data.id === 'external:stripe')
    expect(node).toMatchObject({ classes: 'system external', data: { label: 'Stripe' } })
    expect(systemLabel({ ...stripe, name: null }, t)).toBe('stripe')
  })

  it('draws a project without a mesh on the Broker as unmapped, while an edge reaches it', () => {
    expect(graph.systems.find((s) => s.id === MESH.templates)).toMatchObject({ node: 'project', mapped: false, name: 'templates', versions: [] })
    const node = toElements(filterMesh(graph, all), (s) => systemLabel(s, t)).find((n) => n.data.id === MESH.templates)
    expect(node).toMatchObject({ classes: 'system unmapped', data: { label: 'templates' } })
    expect(nodeClasses({ node: 'project', anonymous: true, mapped: false })).toBe('system anonymous unmapped')
    expect(nodeClasses({ node: 'project', anonymous: false, mapped: true })).toBe('system')
    // Without HTTP no edge reaches it, so it goes, while every mapped project stays.
    const noHttp = filterMesh(graph, { ...all, kinds: new Set(MESH_KINDS.filter((k) => k !== 'http')) })
    expect(noHttp.systems.some((s) => s.id === MESH.templates)).toBe(false)
    expect(noHttp.systems.filter((s) => s.node === 'project')).toHaveLength(graph.systems.filter((s) => s.node === 'project' && s.mapped).length)
  })

  it('keeps a resource only while a readable system reaches it, and only readable owners', () => {
    const db = 'resource:postgres://orders-db'
    expect(graph.systems.find((s) => s.id === db)).toMatchObject({ node: 'resource', labels: { engine: ['postgres'], owner: [MESH.orders] } })
    // Hiding orders keeps the server notifications uses, without its hidden owner.
    const noOrders = meshFor((id) => id !== MESH.orders)
    expect(noOrders.systems.find((s) => s.id === db)?.labels.owner).toBeUndefined()
    // Hiding billing drops its local cache and the outside system only billing calls.
    const noBilling = meshFor((id) => id !== MESH.billing)
    expect(noBilling.systems.some((s) => s.id.startsWith('resource:redis://') || s.id.startsWith('external:'))).toBe(false)
    expect(noBilling.edges.some((e) => e.kind === 'resource' && e.identity === 'redis://local')).toBe(false)
  })

  it('filters by kind and status, and a search keeps matching systems with their neighbours', () => {
    const topics = filterMesh(graph, { ...all, kinds: new Set(['topic'] as const) })
    expect(topics.edges.every((e) => e.kind === 'topic')).toBe(true)
    // Every mapped project stays; resources, outside systems and unmapped projects no topic edge reaches go.
    expect(topics.systems).toHaveLength(graph.systems.filter((s) => s.node === 'project' && s.mapped).length)
    const drift = filterMesh(graph, { ...all, statuses: new Set(['drift'] as const) })
    expect(drift.edges.map((e) => e.status)).toEqual(['drift'])
    const search = filterMesh(graph, { ...all, query: 'billing' })
    expect(search.systems.map((s) => s.name)).toContain('billing')
    expect(search.edges.every((e) => [e.from.system, e.to?.system].includes(graph.systems.find((s) => s.name === 'billing')!.id))).toBe(true)
    // A search also matches an edge's note.
    expect(filterMesh(graph, { ...all, query: 'invoice job' }).edges.map((e) => e.identity)).toEqual(['billing.v1.Invoices/Create'])
  })

  it('lists drift then unresolved edges, and has no ambiguous status', () => {
    expect(EDGE_STATUSES).toEqual(['resolved', 'drift', 'external', 'unresolved'])
    expect(issues(graph.edges).map((e) => [e.status, e.identity])).toEqual([
      ['drift', 'POST /payments'],
      ['unresolved', 'GET /search'],
      ['unresolved', 'GET /templates/{}'],
    ])
    expect(statusCounts(graph.edges)).toEqual({ resolved: 8, drift: 1, external: 1, unresolved: 2 })
    expect(graph.edges.find((e) => e.identity === 'GET /search')).toMatchObject({ to: null, note: 'The search service is not registered yet' })
  })
})

describe('mesh wire schemas', () => {
  const detail = meshSystem(MESH.orders, null, () => true)!

  it('accept the v2 graph and system detail, defaulting mapped to true', () => {
    expect(meshGraphSchema.parse(graph).systems).toHaveLength(graph.systems.length)
    expect(meshSystemSchema.parse(detail).document.dependencies.find((d) => d.kind === 'grpc')?.target).toEqual({ project: MESH.billing, name: 'billing', version: 'main' })
    const bare = Object.fromEntries(Object.entries(graph.systems[0]!).filter(([key]) => key !== 'mapped'))
    expect(meshGraphSchema.parse({ ...graph, systems: [bare] }).systems[0]!.mapped).toBe(true)
  })

  it('reject v1 formats and v1-only values', () => {
    expect(meshGraphSchema.safeParse({ ...graph, format: 'graphit.mesh.graph/v1' }).success).toBe(false)
    expect(meshSystemSchema.safeParse({ ...detail, format: 'graphit.mesh.system/v1' }).success).toBe(false)
    expect(meshSystemSchema.safeParse({ ...detail, document: { ...detail.document, format: 'graphit.mesh/v1' } }).success).toBe(false)
    const edge = graph.edges[0]!
    expect(meshGraphSchema.safeParse({ ...graph, edges: [{ ...edge, status: 'ambiguous' }] }).success).toBe(false)
    expect(meshGraphSchema.safeParse({ ...graph, edges: [{ ...edge, origins: ['extracted'] }] }).success).toBe(false)
    const dependency = { ...detail.document.dependencies[0]!, origin: 'declared' }
    expect(meshSystemSchema.safeParse({ ...detail, document: { ...detail.document, dependencies: [dependency] } }).success).toBe(false)
  })
})
