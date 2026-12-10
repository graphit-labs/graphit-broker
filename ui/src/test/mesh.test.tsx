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
    expect(await screen.findByRole('img', { name: 'Dependency graph: 6 systems, 8 dependencies' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'node api.stripe.com' })).toHaveAttribute('data-classes', 'outside external')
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
    await screen.findByRole('img', { name: /6 systems, 8 dependencies/ })
    await user.click(within(screen.getByRole('group', { name: 'Kinds' })).getByRole('button', { name: 'HTTP' }))
    expect(screen.getByRole('img', { name: /6 systems, 3 dependencies/ })).toBeInTheDocument()
    await user.click(within(screen.getByRole('group', { name: 'Status' })).getByRole('button', { name: /Resolved/ }))
    expect(screen.getByRole('img', { name: /6 systems, 1 dependencies/ })).toBeInTheDocument()
    await user.click(within(screen.getByRole('group', { name: 'Kinds' })).getByRole('button', { name: 'HTTP' }))
    await user.click(within(screen.getByRole('group', { name: 'Status' })).getByRole('button', { name: /Resolved/ }))
    await user.click(screen.getByRole('radio', { name: 'All versions' }))
    expect(await screen.findByRole('img', { name: /6 systems, 9 dependencies/ })).toBeInTheDocument()
    await user.type(screen.getByRole('searchbox', { name: /Search systems/ }), 'stripe')
    expect(screen.getByRole('img', { name: /1 systems, 1 dependencies/ })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'node api.stripe.com' })).toBeInTheDocument()
  })

  it('opens a system with what it provides, consumes, and who uses it', async () => {
    const user = userEvent.setup()
    renderApp('/mesh')
    await user.click(await screen.findByRole('button', { name: 'node orders' }))
    expect(await screen.findByRole('heading', { level: 2, name: 'orders' })).toBeInTheDocument()
    const provides = await screen.findByRole('list', { name: 'Provides' })
    expect(provides.children).toHaveLength(4)
    expect(within(provides).getByText('src/routes.rs:40-52')).toBeInTheDocument()
    const consumes = screen.getByRole('list', { name: 'Consumes' })
    expect(within(consumes).getByText('Seen in the invoice job', { exact: false })).toHaveTextContent('recorded by an agent')
    const usedBy = screen.getByRole('list', { name: 'Used by' })
    expect(within(usedBy).getByRole('button', { name: 'field-app' })).toBeInTheDocument()
    expect(within(usedBy).getByText(/Candidates: legacy-orders, orders/)).toBeInTheDocument()
    await user.click(within(usedBy).getByRole('button', { name: 'notifications' }))
    expect(await screen.findByRole('heading', { level: 2, name: 'notifications' })).toBeInTheDocument()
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
