// @vitest-environment node
import cytoscape from 'cytoscape'
import { describe, expect, it } from 'vitest'
import { EDGE_STATUSES, MESH_KINDS } from '@/api/schemas'
import { MESH, meshGraph } from '@/mocks/mesh'
import { filterMesh, toElements } from './elements'
import { LAYOUT } from './layout'

describe('mesh layout', () => {
  it('lays the graph out with ELK, consumers left of their providers', async () => {
    const all = { kinds: new Set(MESH_KINDS), statuses: new Set(EDGE_STATUSES), query: '' }
    const cy = cytoscape({ headless: true, styleEnabled: true, elements: toElements(filterMesh(meshGraph, all), (s) => s.name ?? s.id) })
    const done = new Promise((resolve) => cy.one('layoutstop', resolve))
    cy.layout({ ...LAYOUT, fit: false, nodeDimensionsIncludeLabels: false } as cytoscape.LayoutOptions).run()
    await done
    const x = (id: string) => cy.getElementById(id).position('x')
    expect(x(MESH.field)).toBeLessThan(x(MESH.orders))
    expect(x(MESH.orders)).toBeLessThan(x(MESH.billing))
  })
})
