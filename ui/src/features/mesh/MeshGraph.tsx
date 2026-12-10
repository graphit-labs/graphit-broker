import { useEffect, useRef } from 'react'
import cytoscape, { type Core, type ElementDefinition, type StylesheetJson } from 'cytoscape'
import { MESH_KINDS } from '@/api/schemas'
import { useTheme } from '@/lib/theme'
import { KIND_TOKEN } from './elements'
import { LAYOUT } from './layout'

/** Cytoscape draws on a canvas, so the colours come from the theme's tokens, read at draw time. */
function style(): StylesheetJson {
  const css = getComputedStyle(document.documentElement)
  const token = (name: string) => css.getPropertyValue(name).trim() || '#888888'
  return [
    {
      selector: 'node',
      style: {
        label: 'data(label)',
        'font-family': 'Inter Variable, system-ui, sans-serif',
        'font-size': 12,
        color: token('--fg'),
        'text-valign': 'center',
        'text-halign': 'center',
        'text-wrap': 'ellipsis',
        'text-max-width': '140px',
        width: 'label',
        height: 30,
        padding: '10px',
        shape: 'round-rectangle',
        'background-color': token('--surface'),
        'border-width': 1.5,
        'border-color': token('--border-strong'),
      },
    },
    { selector: 'node.anonymous', style: { color: token('--fg-subtle'), 'background-color': token('--surface-2'), 'border-style': 'dashed' } },
    // A project without a mesh file on the Broker is dotted and dimmed: only others' edges draw it.
    { selector: 'node.unmapped', style: { color: token('--fg-muted'), 'background-color': token('--bg'), 'border-style': 'dotted', 'border-width': 2, opacity: 0.8 } },
    // A resource is a barrel tinted with the resource kind's colour; an outside system is dashed.
    { selector: 'node.resource', style: { shape: 'barrel', height: 38, 'border-color': token(KIND_TOKEN.resource), 'background-color': token('--surface-2') } },
    { selector: 'node.external', style: { 'font-size': 11, color: token('--fg-muted'), 'background-color': token('--bg'), 'border-style': 'dashed' } },
    { selector: 'node.outside', style: { 'font-size': 11, color: token('--fg-muted'), 'background-color': token('--bg'), 'border-style': 'dashed' } },
    { selector: 'node.outside.unresolved', style: { 'border-color': token('--danger'), color: token('--danger') } },
    { selector: 'node:selected', style: { 'border-width': 3, 'border-color': token('--accent'), 'background-color': token('--accent-soft') } },
    {
      selector: 'edge',
      style: {
        width: 1.75,
        'curve-style': 'bezier',
        'target-arrow-shape': 'triangle',
        'arrow-scale': 0.9,
        opacity: 0.9,
      },
    },
    ...MESH_KINDS.map((kind) => ({ selector: `edge.${kind}`, style: { 'line-color': token(KIND_TOKEN[kind]), 'target-arrow-color': token(KIND_TOKEN[kind]) } })),
    { selector: 'edge.drift', style: { 'line-style': 'dashed', 'target-arrow-color': token('--warning'), 'target-arrow-shape': 'tee' } },
    { selector: 'edge.external', style: { 'line-style': 'dashed', opacity: 0.55 } },
    { selector: 'edge.unresolved', style: { 'line-style': 'dashed', 'target-arrow-color': token('--danger'), 'target-arrow-shape': 'square' } },
    { selector: 'edge:selected', style: { width: 3.5, opacity: 1 } },
  ] as StylesheetJson
}

/**
 * The mesh as a graph: systems are nodes, dependencies are edges coloured by kind and drawn
 * by status. Clicking a system selects it; clicking the background clears the selection.
 */
export function MeshGraph({ elements, selected, onSelect, label }: { elements: ElementDefinition[]; selected: string | null; onSelect: (id: string | null) => void; label: string }) {
  const container = useRef<HTMLDivElement>(null)
  const cy = useRef<Core | null>(null)
  const select = useRef(onSelect)
  const { resolved: theme } = useTheme()

  useEffect(() => {
    select.current = onSelect
  }, [onSelect])

  useEffect(() => {
    const core = cytoscape({ container: container.current, style: style(), minZoom: 0.2, maxZoom: 3, boxSelectionEnabled: false, selectionType: 'single' })
    core.on('tap', (event) => {
      const target = event.target as cytoscape.NodeSingular | Core
      if (target === core) select.current(null)
      else if ((target as cytoscape.NodeSingular).isNode?.() && (target as cytoscape.NodeSingular).hasClass('system')) select.current((target as cytoscape.NodeSingular).id())
    })
    cy.current = core
    return () => {
      core.destroy()
      cy.current = null
    }
  }, [])

  useEffect(() => {
    cy.current?.style(style())
  }, [theme])

  useEffect(() => {
    const core = cy.current
    if (!core) return
    core.batch(() => {
      core.elements().remove()
      core.add(elements)
    })
    core.layout(LAYOUT).run()
  }, [elements])

  useEffect(() => {
    const core = cy.current
    if (!core) return
    core.elements(':selected').unselect()
    if (selected) core.getElementById(selected).select()
  }, [selected, elements])

  return <div ref={container} role="img" aria-label={label} className="h-full min-h-[22rem] w-full" />
}
