import cytoscape from 'cytoscape'
import elk from 'cytoscape-elk'

cytoscape.use(elk)

/** ELK's layered layout, left to right: consumers on the left, their providers to the right. */
export const LAYOUT = {
  name: 'elk',
  fit: true,
  padding: 24,
  nodeDimensionsIncludeLabels: true,
  elk: {
    algorithm: 'layered',
    'elk.direction': 'RIGHT',
    'elk.spacing.nodeNode': 28,
    'elk.layered.spacing.nodeNodeBetweenLayers': 72,
    'elk.layered.considerModelOrder.strategy': 'NODES_AND_EDGES',
  },
} as cytoscape.LayoutOptions
