import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { API, type Instructions } from '@/api/schemas'
import { setMockUser } from '@/mocks/control'
import { server } from '@/mocks/node'
import { renderApp } from './render'

describe('agent instructions', () => {
  it('activates a new override by sending the whole document', async () => {
    let sent: Instructions | undefined
    server.events.on('request:start', async ({ request }) => {
      if (request.method === 'PUT' && request.url.endsWith('/agent-instructions')) sent = (await request.clone().json()) as Instructions
    })
    const user = userEvent.setup()
    renderApp('/instructions')
    await user.click(await screen.findByRole('button', { name: 'New override' }))
    await user.type(screen.getByLabelText('Template path'), 'skills/ast/entry.md')
    await user.type(screen.getByLabelText('Template'), 'Use the graph first.')
    await user.click(screen.getByRole('button', { name: 'Activate' }))
    const list = await screen.findByRole('list', { name: 'Overrides' })
    await waitFor(() => expect(within(list).getByText('skills/ast/entry.md')).toBeInTheDocument())
    expect(Object.keys(sent!.templates).sort()).toEqual(['policy/mandates/task-coordinator.md', 'roles/scout.md', 'skills/ast/entry.md'])
    expect(sent!.templates['skills/ast/entry.md']).toEqual({ markdown: 'Use the graph first.', enabled: true })
    server.events.removeAllListeners()
  })

  it('refuses invalid paths before saving', async () => {
    const user = userEvent.setup()
    renderApp('/instructions')
    await user.click(await screen.findByRole('button', { name: 'New override' }))
    await user.type(screen.getByLabelText('Template path'), 'defaults/x.md')
    expect(screen.getByText(/outside defaults/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Activate' })).toBeDisabled()
  })

  it('asks before discarding unsaved edits', async () => {
    const user = userEvent.setup()
    renderApp('/instructions')
    await user.click(await screen.findByRole('button', { name: /roles\/scout\.md/ }))
    await user.type(screen.getByLabelText('Template'), ' more')
    await user.click(screen.getByRole('button', { name: /task-coordinator\.md/ }))
    expect(await screen.findByRole('alertdialog', { name: 'Discard unsaved changes?' })).toBeInTheDocument()
  })

  it('is read-only without the admin role', async () => {
    server.use(
      http.get(`${API}/session`, () =>
        HttpResponse.json({ subject: 's', username: 'auditor', roles: ['auditor', 'user'], role_source: 'database', permissions: ['configuration.read', 'session.read', 'projects.read'], csrf_token: 'x' }),
      ),
    )
    setMockUser('carla.dias')
    renderApp('/instructions')
    expect(await screen.findByText('You can read these, but only an administrator can change them.')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'New override' })).not.toBeInTheDocument()
  })
})
