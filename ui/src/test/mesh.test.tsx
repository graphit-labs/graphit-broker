import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it, vi } from 'vitest'
import { API } from '@/api/schemas'
import { setMock, setMockUser } from '@/mocks/control'
import { MESH } from '@/mocks/mesh'
import { server } from '@/mocks/node'
import { renderApp } from './render'

// jsdom has no canvas: the graph is replaced by a list of its nodes, which select like taps do.
vi.mock('@/features/mesh/MeshGraph', () => ({
  MeshGraph: ({ elements, onSelect, label }: { elements: Array<{ group: string; data: { id: string; label: string }; classes?: string }>; onSelect: (id: string | null) => void; label: string }) => (
    <div role="img" aria-label={label}>
      {elements
        .filter((e) => e.group === 'nodes')
        .map((e) => (
          <button key={e.data.id} type="button" data-classes={e.classes} onClick={() => onSelect(e.data.id)}>
            node {e.data.label}
          </button>
        ))}
    </div>
  ),
}))

describe('service mesh', () => {
  it('draws every system and lists the dependencies that need attention', async () => {
    renderApp('/mesh')
    expect(await screen.findByRole('img', { name: 'Dependency graph: 10 systems, 12 dependencies' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'node Stripe' })).toHaveAttribute('data-classes', 'system external')
    expect(screen.getByRole('button', { name: 'node postgres://orders-db' })).toHaveAttribute('data-classes', 'system resource')
    expect(screen.getByRole('button', { name: 'node templates' })).toHaveAttribute('data-classes', 'system unmapped')
    expect(screen.getByRole('button', { name: 'node GET /search' })).toHaveAttribute('data-classes', 'outside unresolved')
    expect(within(screen.getByRole('list', { name: 'Legend' })).getByText('Unmapped')).toBeInTheDocument()
    expect(within(screen.getByRole('list', { name: 'Systems' })).getByRole('button', { name: /templates/ })).toHaveTextContent('Unmapped')
    // Four statuses: nothing is ambiguous any more.
    const statuses = within(screen.getByRole('group', { name: 'Status' })).getAllByRole('button')
    expect(statuses.map((b) => b.textContent)).toEqual(['Resolved8', 'Drift1', 'External1', 'Unresolved2'])
    expect(screen.queryByText(/Ambiguous/)).not.toBeInTheDocument()
    const attention = screen.getByRole('list', { name: 'Needs attention' })
    const rows = within(attention).getAllByRole('listitem')
    expect(rows.map((r) => r.textContent)).toEqual([
      expect.stringContaining('field-app→billingDrift'),
      expect.stringContaining('field-app→No targetUnresolved'),
      expect.stringContaining('notifications→templatesUnresolved'),
    ])
    // An edge's note is shown with it.
    expect(rows[1]).toHaveTextContent('The search service is not registered yet')
  })

  it('filters by kind, status, version mode and search', async () => {
    const user = userEvent.setup()
    renderApp('/mesh')
    await screen.findByRole('img', { name: /10 systems, 12 dependencies/ })
    // Without HTTP the outside system and the unmapped project go with their only edges; the resources stay.
    await user.click(within(screen.getByRole('group', { name: 'Kinds' })).getByRole('button', { name: 'HTTP' }))
    expect(screen.getByRole('img', { name: /8 systems, 6 dependencies/ })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'node templates' })).not.toBeInTheDocument()
    await user.click(within(screen.getByRole('group', { name: 'Status' })).getByRole('button', { name: /Resolved/ }))
    expect(screen.getByRole('img', { name: /6 systems, 0 dependencies/ })).toBeInTheDocument()
    await user.click(within(screen.getByRole('group', { name: 'Kinds' })).getByRole('button', { name: 'HTTP' }))
    await user.click(within(screen.getByRole('group', { name: 'Status' })).getByRole('button', { name: /Resolved/ }))
    await user.click(screen.getByRole('radio', { name: 'All versions' }))
    expect(await screen.findByRole('img', { name: /10 systems, 13 dependencies/ })).toBeInTheDocument()
    await user.type(screen.getByRole('searchbox', { name: /Search systems/ }), 'stripe')
    expect(screen.getByRole('img', { name: /2 systems, 1 dependencies/ })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'node Stripe' })).toBeInTheDocument()
  })

  it('opens a system with what it provides, consumes, and who uses it', async () => {
    const user = userEvent.setup()
    renderApp('/mesh')
    await user.click(await screen.findByRole('button', { name: 'node orders' }))
    expect(await screen.findByRole('heading', { level: 2, name: 'orders' })).toBeInTheDocument()
    expect(await screen.findByText('Takes and tracks customer orders.')).toBeInTheDocument()
    const provides = await screen.findByRole('list', { name: 'Provides' })
    expect(provides.children).toHaveLength(5)
    expect(within(provides).getByText('src/routes.rs:40-52')).toBeInTheDocument()
    const consumes = screen.getByRole('list', { name: 'Consumes' })
    expect(within(consumes).getByText('Seen in the invoice job', { exact: false })).toHaveTextContent('recorded by an agent')
    // A dependency shows its target and the version it is pinned to.
    const grpc = within(consumes).getByText('billing.v1.Invoices/Create').closest('li')!
    expect(within(grpc).getByText('Target:').parentElement).toHaveTextContent('Target:billingmain')
    expect(within(consumes).getByText('POST /charges').closest('li')).toHaveTextContent('recorded by a person')
    const usedBy = screen.getByRole('list', { name: 'Used by' })
    expect(within(usedBy).getByRole('button', { name: 'field-app' })).toBeInTheDocument()
    expect(within(usedBy).getByRole('button', { name: 'notifications' })).toBeInTheDocument()
    const dependsOn = screen.getByRole('list', { name: 'Depends on' })
    expect(within(dependsOn).getByText('Seen in the invoice job')).toBeInTheDocument()
    await user.click(within(dependsOn).getByRole('button', { name: 'postgres://orders-db' }))
    expect(await screen.findByRole('heading', { level: 2, name: 'postgres://orders-db' })).toBeInTheDocument()
    await user.click(within(screen.getByRole('list', { name: 'Used by' })).getByRole('button', { name: 'notifications' }))
    expect(await screen.findByRole('heading', { level: 2, name: 'notifications' })).toBeInTheDocument()
  })

  it('shows a resource with its engine, owner and the systems that use it', async () => {
    const user = userEvent.setup()
    renderApp('/mesh')
    await user.click(await screen.findByRole('button', { name: 'node postgres://orders-db' }))
    expect(await screen.findByRole('heading', { level: 2, name: 'postgres://orders-db' })).toBeInTheDocument()
    expect(screen.getByText(/Systems that name the same server meet here/)).toBeInTheDocument()
    expect(screen.getByText('Engine').nextElementSibling).toHaveTextContent('postgres')
    expect(within(screen.getByText('Owned by').nextElementSibling as HTMLElement).getByRole('button', { name: 'orders' })).toBeInTheDocument()
    const usedBy = screen.getByRole('list', { name: 'Used by' })
    expect(usedBy.children).toHaveLength(2)
    expect(within(usedBy).getByText('config/database.yml:4')).toBeInTheDocument()
    // A cache on a local host belongs to the system that names it.
    await user.click(screen.getByRole('button', { name: 'node redis://local' }))
    expect(screen.getByText('Local to').nextElementSibling).toHaveTextContent('billing')
    await user.click(screen.getByRole('button', { name: 'node Stripe' }))
    expect(await screen.findByRole('heading', { level: 2, name: 'Stripe' })).toBeInTheDocument()
    expect(screen.getByText(/A system outside Graphit that systems use/)).toBeInTheDocument()
    expect(screen.getByText('Card payments and refunds')).toBeInTheDocument()
    expect(screen.getByText('Host names').nextElementSibling).toHaveTextContent('api.stripe.com')
    expect(within(screen.getByRole('list', { name: 'Used by' })).getByRole('button', { name: 'billing' })).toBeInTheDocument()
  })

  it('shows a project without a mesh file as unmapped, without asking for its detail', async () => {
    const user = userEvent.setup()
    const detail = vi.fn(() => HttpResponse.json({ error: { code: 'mesh_system_not_found', message: 'no such system in the mesh' } }, { status: 404 }))
    server.use(http.get(`${API}/mesh/projects/:id`, detail))
    renderApp('/mesh')
    await user.click(await screen.findByRole('button', { name: 'node templates' }))
    expect(await screen.findByRole('heading', { level: 2, name: 'templates' })).toBeInTheDocument()
    expect(screen.getByText(/No mesh file on the Broker yet: drawn from the systems that point at it/)).toBeInTheDocument()
    const usedBy = screen.getByRole('list', { name: 'Used by' })
    expect(within(usedBy).getByRole('button', { name: 'notifications' })).toBeInTheDocument()
    expect(within(usedBy).getByText('GET /templates/{}')).toBeInTheDocument()
    expect(screen.queryByRole('list', { name: 'Provides' })).not.toBeInTheDocument()
    expect(detail).not.toHaveBeenCalled()
  })

  it('shows systems outside a user’s access as private nodes without details', async () => {
    const user = userEvent.setup()
    setMockUser('bruno.lima')
    renderApp(`/mesh?system=${MESH.field}`)
    expect(await screen.findByRole('heading', { level: 2, name: 'field-app' })).toBeInTheDocument()
    const systems = screen.getByRole('list', { name: 'Systems' })
    // orders, billing and design-system: hidden, but named by field-app's edges.
    expect(within(systems).getAllByText('Private system')).toHaveLength(3)
    expect(within(systems).queryByText('orders')).not.toBeInTheDocument()
    await user.click(within(systems).getAllByRole('button', { name: /Private system/ })[0]!)
    expect(await screen.findByText(/its name and details aren't/)).toBeInTheDocument()
  })

  it('shows the mesh as it was at a revision and leads back to the latest', async () => {
    const user = userEvent.setup()
    const { router } = renderApp(`/mesh?system=${MESH.orders}`)
    await user.click(await screen.findByRole('tab', { name: 'History' }))
    const revisions = await screen.findByRole('list', { name: 'Revisions' })
    const [latest, first] = within(revisions).getAllByRole('listitem', { name: /^Revision \d+$/ })
    expect(within(latest!).getByText('Latest')).toBeInTheDocument()
    const removed = within(latest!).getByRole('list', { name: 'Changes in revision 2' })
    expect(removed).toHaveTextContent('RemovedHTTPConsumesGET /legacy/orderslegacy-orders')
    await user.click(within(first!).getByRole('button', { name: 'Compare with the latest' }))
    expect(await within(first!).findByRole('list', { name: 'Changes since revision 1' })).toHaveTextContent('GET /legacy/orders')
    await user.click(within(first!).getByRole('button', { name: 'View the mesh then' }))
    expect(await screen.findByText(/^Mesh as of /)).toBeInTheDocument()
    expect(await screen.findByRole('img', { name: /10 systems, 13 dependencies|11 systems, 13 dependencies/ })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Back to the latest' }))
    expect(router.state.location.search).not.toContain('at=')
    expect(await screen.findByRole('img', { name: /10 systems, 12 dependencies/ })).toBeInTheDocument()
  })

  it('searches every revision and opens a removed entry as it was', async () => {
    const user = userEvent.setup()
    renderApp('/mesh')
    await screen.findByRole('img', { name: /10 systems/ })
    await user.click(screen.getByRole('button', { name: 'History' }))
    const dialog = await screen.findByRole('dialog', { name: 'Mesh history' })
    await user.type(within(dialog).getByRole('searchbox', { name: 'Search every revision' }), 'legacy/orders')
    const hit = within(await within(dialog).findByRole('list', { name: 'Entries found' })).getByRole('button', { name: /GET \/legacy\/orders/ })
    expect(within(hit).getByText('Removed')).toBeInTheDocument()
    await user.click(hit)
    expect(await screen.findByText(/^Mesh as of /)).toBeInTheDocument()
    expect(within(await screen.findByRole('list', { name: 'Consumes' })).getByText('GET /legacy/orders')).toBeInTheDocument()
  })

  it('explains an empty mesh', async () => {
    setMock('scenario', 'empty', false)
    renderApp('/mesh')
    expect(await screen.findByText('No mesh yet')).toBeInTheDocument()
  })

  it('says when the Broker runs without the mesh', async () => {
    server.use(http.get(`${API}/mesh`, () => HttpResponse.json({ error: { code: 'capability_disabled', message: 'the mesh is disabled' } }, { status: 404 })))
    renderApp('/mesh')
    expect(await screen.findByText('The service mesh is off')).toBeInTheDocument()
  })

  it('shows a failed read with a retry', async () => {
    setMock('scenario', 'error', false)
    renderApp('/mesh')
    expect(await screen.findByRole('alert')).toHaveTextContent("The service mesh couldn't be read.")
  })
})
