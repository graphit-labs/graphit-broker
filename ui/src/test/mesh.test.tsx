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
    expect(await screen.findByRole('img', { name: 'Dependency graph: 9 systems, 11 dependencies' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'node api.stripe.com' })).toHaveAttribute('data-classes', 'system external')
    expect(screen.getByRole('button', { name: 'node postgres://orders-db' })).toHaveAttribute('data-classes', 'system resource')
    expect(screen.getByRole('button', { name: 'node GET /templates/{}' })).toHaveAttribute('data-classes', 'outside unresolved')
    const attention = screen.getByRole('list', { name: 'Needs attention' })
    const rows = within(attention).getAllByRole('listitem')
    expect(rows.map((r) => r.textContent)).toEqual([
      expect.stringContaining('field-app→billingDrift'),
      expect.stringContaining('notifications→No providerUnresolved'),
      expect.stringContaining('notifications→legacy-ordersAmbiguous'),
    ])
  })

  it('filters by kind, status, version mode and search', async () => {
    const user = userEvent.setup()
    renderApp('/mesh')
    await screen.findByRole('img', { name: /9 systems, 11 dependencies/ })
    // Without HTTP the outside host goes with its only edge; the resources stay.
    await user.click(within(screen.getByRole('group', { name: 'Kinds' })).getByRole('button', { name: 'HTTP' }))
    expect(screen.getByRole('img', { name: /8 systems, 6 dependencies/ })).toBeInTheDocument()
    await user.click(within(screen.getByRole('group', { name: 'Status' })).getByRole('button', { name: /Resolved/ }))
    expect(screen.getByRole('img', { name: /6 systems, 1 dependencies/ })).toBeInTheDocument()
    await user.click(within(screen.getByRole('group', { name: 'Kinds' })).getByRole('button', { name: 'HTTP' }))
    await user.click(within(screen.getByRole('group', { name: 'Status' })).getByRole('button', { name: /Resolved/ }))
    await user.click(screen.getByRole('radio', { name: 'All versions' }))
    expect(await screen.findByRole('img', { name: /9 systems, 12 dependencies/ })).toBeInTheDocument()
    await user.type(screen.getByRole('searchbox', { name: /Search systems/ }), 'stripe')
    expect(screen.getByRole('img', { name: /2 systems, 1 dependencies/ })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'node api.stripe.com' })).toBeInTheDocument()
  })

  it('opens a system with what it provides, consumes, and who uses it', async () => {
    const user = userEvent.setup()
    renderApp('/mesh')
    await user.click(await screen.findByRole('button', { name: 'node orders' }))
    expect(await screen.findByRole('heading', { level: 2, name: 'orders' })).toBeInTheDocument()
    const provides = await screen.findByRole('list', { name: 'Provides' })
    expect(provides.children).toHaveLength(5)
    expect(within(provides).getByText('src/routes.rs:40-52')).toBeInTheDocument()
    const consumes = screen.getByRole('list', { name: 'Consumes' })
    expect(within(consumes).getByText('Seen in the invoice job', { exact: false })).toHaveTextContent('recorded by an agent')
    const usedBy = screen.getByRole('list', { name: 'Used by' })
    expect(within(usedBy).getByRole('button', { name: 'field-app' })).toBeInTheDocument()
    expect(within(usedBy).getByText(/Candidates: legacy-orders, orders/)).toBeInTheDocument()
    const dependsOn = screen.getByRole('list', { name: 'Depends on' })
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
    await user.click(screen.getByRole('button', { name: 'node api.stripe.com' }))
    expect(await screen.findByText(/A host outside the Hub that systems call/)).toBeInTheDocument()
    expect(within(screen.getByRole('list', { name: 'Used by' })).getByRole('button', { name: 'billing' })).toBeInTheDocument()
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
