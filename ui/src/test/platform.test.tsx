import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { API } from '@/api/schemas'
import { setMock } from '@/mocks/control'
import * as f from '@/mocks/fixtures'
import { server } from '@/mocks/node'
import { renderApp } from './render'

describe('platform status', () => {
  it('shows health, counts and recent changes, and says no audit log is kept', async () => {
    renderApp('/platform')
    expect(await screen.findByText('PostgreSQL', { exact: false })).toBeInTheDocument()
    expect(screen.getByText('1,284')).toBeInTheDocument()
    expect(screen.getByRole('list', { name: 'Recent changes' })).toHaveTextContent('Grant changed: Bruno contributes to the field app')
    expect(screen.getByText(/keeps no audit log/)).toBeInTheDocument()
  })

  it('shows how much of the current vector space the embedding cache reuses', async () => {
    renderApp('/platform')
    expect(await screen.findByText(/84\.9% of inputs reused · 182,406 vectors · 560\.4 MB/)).toBeInTheDocument()
  })

  it('says why storage fails and where', async () => {
    const failing = f.status()
    failing.storage = { ...failing.storage, status: 'error', error: 'forbidden', stage: 'read' }
    server.use(http.get(`${API}/status`, () => HttpResponse.json(failing)))
    renderApp('/platform')
    expect(await screen.findByText('Access denied to the storage role or bucket · while reading the bucket')).toBeInTheDocument()
  })

  it('opens the raw redacted configuration on demand', async () => {
    const user = userEvent.setup()
    renderApp('/platform')
    await user.click(await screen.findByRole('button', { name: 'Raw configuration' }))
    expect(await screen.findByText(/default_route: primary/)).toBeInTheDocument()
  })

  it('shows an error with a retry next to the content', async () => {
    setMock('scenario', 'error', false)
    renderApp('/platform')
    const alert = await screen.findByRole('alert')
    expect(within(alert).getByRole('button', { name: 'Retry' })).toBeInTheDocument()
  })
})
