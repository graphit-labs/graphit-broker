import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { API, type UsageSettings } from '@/api/schemas'
import { usage, usageSettings } from '@/mocks/fixtures'
import { server } from '@/mocks/node'
import { renderApp } from './render'

describe('usage', () => {
  it('shows installations, projects, people and the most counted events', async () => {
    renderApp('/usage')
    const installations = await screen.findByRole('table', { name: 'Installations' })
    expect(within(installations).getByText('srv-graphit-web')).toBeInTheDocument()
    expect(within(installations).getByText('Shared server')).toBeInTheDocument()
    expect(within(screen.getByRole('table', { name: 'Projects' })).getByText('orders')).toBeInTheDocument()
    expect(within(screen.getByRole('table', { name: 'People' })).getByText('Bruno Lima')).toBeInTheDocument()
    expect(within(screen.getByRole('table', { name: 'Most counted events' })).getByText('graphit_search')).toBeInTheDocument()
    await userEvent.setup().click(screen.getByRole('radio', { name: 'Table' }))
    expect(screen.getByRole('table', { name: 'Events per day' })).toBeInTheDocument()
  })

  it('saves which categories are kept and whether people are named', async () => {
    let sent: UsageSettings | undefined
    server.events.on('request:start', async ({ request }) => {
      if (request.method === 'PUT' && request.url.endsWith('/usage/settings')) sent = (await request.clone().json()) as UsageSettings
    })
    const user = userEvent.setup()
    renderApp('/usage')
    await user.click(await screen.findByRole('checkbox', { name: 'MCP tool calls' }))
    await user.click(screen.getByRole('switch', { name: 'Record who did it' }))
    await user.click(screen.getByRole('button', { name: 'Save settings' }))
    await waitFor(() => expect(sent).toEqual({ categories: ['installation', 'project', 'web'], people: false, retention_days: 365 }))
    expect(await screen.findByText('Counts are anonymous: installations and projects only.')).toBeInTheDocument()
    server.events.removeAllListeners()
  })

  it('refuses a retention outside 1 to 3650 days', async () => {
    const user = userEvent.setup()
    renderApp('/usage')
    const retention = await screen.findByLabelText('Keep counts for (days)')
    await user.clear(retention)
    await user.type(retention, '0')
    expect(screen.getByText('Enter a whole number of days from 1 to 3650.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Save settings' })).toBeDisabled()
  })

  it('is read-only without the admin role', async () => {
    server.use(
      http.get(`${API}/session`, () =>
        HttpResponse.json({ subject: 's', username: 'auditor', roles: ['auditor', 'user'], role_source: 'database', permissions: ['configuration.read', 'session.read', 'projects.read'], csrf_token: 'x' }),
      ),
      http.get(`${API}/usage/settings`, () => HttpResponse.json(usageSettings)),
      http.get(`${API}/usage`, () => HttpResponse.json(usage(30))),
    )
    renderApp('/usage')
    expect(await screen.findByText('You can read these settings, but only an administrator can change them.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Save settings' })).not.toBeInTheDocument()
    expect(screen.getByRole('switch', { name: 'Record who did it' })).toBeDisabled()
  })
})
