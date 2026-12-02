import { cleanup, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { API } from '@/api/schemas'
import { setMock } from '@/mocks/control'
import { server } from '@/mocks/node'
import { renderApp } from './render'

describe('repositories', () => {
  it('lists repositories, flagging a failed webhook', async () => {
    renderApp('/repositories')
    expect(await screen.findByRole('link', { name: 'Field app' })).toBeInTheDocument()
    expect(screen.getAllByText('Indexing')).toHaveLength(2)
    expect(screen.getByText('Webhook failed')).toBeInTheDocument()
  })

  it('shows worker health, reachable hosts, current jobs and the queue', async () => {
    renderApp('/repositories?view=workers')
    const workers = await screen.findByRole('list', { name: 'Workers' })
    expect(within(workers).getByText(/SHA256:q8Yf6m0y/)).toBeInTheDocument()
    expect(within(workers).getByText('Every allowed host')).toBeInTheDocument()
    expect(within(workers).getByText('gitlab.acme.dev')).toBeInTheDocument()
    expect(within(workers).getByText('Offline')).toBeInTheDocument()
    expect(within(workers).getByText('host_unreachable')).toBeInTheDocument()
    const jobs = within(workers).getByRole('list', { name: 'Jobs on graphit-worker' })
    expect(within(jobs).getByRole('link', { name: 'Field app' })).toHaveAttribute('href', '/repositories/01JREPO0000000000000000001')
    expect(within(jobs).getByText('feature/offline-sync')).toBeInTheDocument()
    expect(within(jobs).getByText('Indexing 412 of 1,280 files')).toBeInTheDocument()
    const queue = screen.getByRole('region', { name: 'Queue' })
    expect(within(queue).getByText('Queued').nextSibling).toHaveTextContent('3')
    expect(within(queue).getByText('Failed in 24 h').nextSibling).toHaveTextContent('2')
    expect(within(queue).getByText('Queue limit').nextSibling).toHaveTextContent('1000')
  })

  it('registers a repository, shows the webhook secret once and confirms the probed project', async () => {
    const user = userEvent.setup()
    renderApp('/repositories')
    await user.click(await screen.findByRole('button', { name: 'Register repository' }))
    await user.type(screen.getByLabelText('Name'), 'Payments')
    await user.type(screen.getByLabelText('Repository URL'), 'http://github.com/org/payments')
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Register repository' }))
    expect(await screen.findByText('Use an SSH or HTTPS URL, such as git@github.com:org/repo.git or https://github.com/org/repo.git.')).toBeInTheDocument()
    await user.clear(screen.getByLabelText('Repository URL'))
    await user.type(screen.getByLabelText('Repository URL'), 'git@git.acme.dev:org/payments.git')
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Register repository' }))
    expect(await screen.findByLabelText('Webhook secret')).toHaveTextContent('whsec-shown-once')
    expect(screen.getByText(/Add this webhook to the Git host now/)).toBeInTheDocument()
    await user.click(screen.getByRole('link', { name: 'Open repository' }))
    expect(await screen.findByText('01JNEWPROJ0000000000000001')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Confirm project' }))
    expect(await screen.findByText('Indexing')).toBeInTheDocument()
  })

  it('shows the managed grant of a confirmed repository as read-only in Access', async () => {
    const user = userEvent.setup()
    renderApp('/repositories')
    await user.click(await screen.findByRole('button', { name: 'Register repository' }))
    await user.type(screen.getByLabelText('Name'), 'Payments')
    await user.type(screen.getByLabelText('Repository URL'), 'git@github.com:org/payments.git')
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Register repository' }))
    await user.click(await screen.findByRole('link', { name: 'Open repository' }))
    await user.click(await screen.findByRole('button', { name: 'Confirm project' }))
    expect(await screen.findByText('Indexing')).toBeInTheDocument()
    cleanup()
    renderApp('/access')
    const managed = await screen.findByText('Indexing payments')
    const row = managed.closest('li')!
    expect(within(row).getByText('Managed')).toBeInTheDocument()
    expect(within(row).queryByRole('button', { name: /Actions for/ })).toBeNull()
  })

  it('shows branches with their snapshot and the jobs', async () => {
    renderApp('/repositories/01JREPO0000000000000000001')
    expect(await screen.findByText('main@4f2a9c1e7b3d')).toBeInTheDocument()
    expect(screen.getByText('branch/feature/offline-sync')).toBeInTheDocument()
    const jobs = screen.getByRole('list', { name: 'Jobs' })
    expect(within(jobs).getByText('Running')).toBeInTheDocument()
  })

  it('says jobs wait when no worker is connected', async () => {
    setMock('scenario', 'empty', false)
    renderApp('/repositories')
    expect(await screen.findByText(/No worker is connected/)).toBeInTheDocument()
  })

  it('says when the webhook was created on the Git host at registration', async () => {
    const user = userEvent.setup()
    renderApp('/repositories')
    await user.click(await screen.findByRole('button', { name: 'Register repository' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'Billing')
    await user.type(within(dialog).getByLabelText('Repository URL'), 'git@github.com:org/billing.git')
    await user.click(within(dialog).getByRole('button', { name: 'Register repository' }))
    expect(await within(dialog).findByText('The Broker created the webhook on github.com.')).toBeInTheDocument()
    expect(within(dialog).queryByLabelText('Webhook secret')).toBeNull()
  })

  it('shows a failed webhook with its error and retries it', async () => {
    let retried = false
    server.events.on('request:start', ({ request }) => {
      if (request.method === 'POST' && request.url.endsWith('/repositories/01JREPO0000000000000000002/webhook')) retried = true
    })
    const user = userEvent.setup()
    renderApp('/repositories/01JREPO0000000000000000002')
    const panel = await screen.findByRole('region', { name: 'Webhook' })
    expect(within(panel).getByText('Failed')).toBeInTheDocument()
    expect(within(panel).getByRole('alert')).toHaveTextContent('Maintainer role')
    expect(within(panel).getByText("This repository's own token")).toBeInTheDocument()
    await user.click(within(panel).getByRole('button', { name: 'Retry' }))
    expect(await within(panel).findByText('Active')).toBeInTheDocument()
    expect(within(panel).getByText('77')).toBeInTheDocument()
    expect(retried).toBe(true)
    server.events.removeAllListeners()
  })

  it('rotates the secret, with the GitLab signing token and the grace window', async () => {
    const user = userEvent.setup()
    renderApp('/repositories/01JREPO0000000000000000002')
    const panel = await screen.findByRole('region', { name: 'Webhook' })
    await user.click(within(panel).getByRole('button', { name: 'Rotate webhook secret' }))
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByLabelText('Webhook secret')).toHaveTextContent('whsec-rotated')
    expect(within(dialog).getByLabelText('Signing token')).toHaveTextContent(/^whsec_/)
    expect(within(dialog).getByText(/grace period/)).toBeInTheDocument()
  })

  it('edits name, branch filters, on/off and API URL with one PUT of what changed', async () => {
    let sent: unknown
    server.use(
      http.put(`${API}/repositories/:id`, async ({ request, params }) => {
        sent = { id: params.id, ...((await request.json()) as object) }
        return HttpResponse.json({ error: { code: 'stop', message: 'captured' } }, { status: 409 })
      }),
    )
    const user = userEvent.setup()
    renderApp('/repositories/01JREPO0000000000000000001')
    const settings = await screen.findByRole('region', { name: 'Settings' })
    expect(within(settings).getByText('dependabot/**')).toBeInTheDocument()
    await user.click(within(settings).getByRole('button', { name: 'Edit' }))
    const dialog = await screen.findByRole('dialog')
    await user.clear(within(dialog).getByLabelText('Name'))
    await user.type(within(dialog).getByLabelText('Name'), 'Field')
    await user.type(within(dialog).getByLabelText('Branches to index'), 'main{Enter}release/*')
    await user.clear(within(dialog).getByLabelText('Maximum branches'))
    await user.type(within(dialog).getByLabelText('Maximum branches'), '10')
    await user.click(within(dialog).getByRole('switch', { name: /^Index this repository/ }))
    await user.type(within(dialog).getByLabelText('API URL'), 'https://ghe.acme.dev/api/v3')
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() =>
      expect(sent).toEqual({
        id: '01JREPO0000000000000000001',
        name: 'Field',
        branches: { include: ['main', 'release/*'], exclude: ['dependabot/**'], max: 10 },
        enabled: false,
        api_url: 'https://ghe.acme.dev/api/v3',
      }),
    )
  })

  it('saves the edit and shows the new settings', async () => {
    const user = userEvent.setup()
    renderApp('/repositories/01JREPO0000000000000000001')
    const settings = await screen.findByRole('region', { name: 'Settings' })
    await user.click(within(settings).getByRole('button', { name: 'Edit' }))
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText('Branches to index'), 'main')
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(await within(settings).findByText('main')).toBeInTheDocument()
    expect(await screen.findAllByText('Scan')).toHaveLength(2)
  })

  it('queues retention for a branch', async () => {
    const user = userEvent.setup()
    renderApp('/repositories/01JREPO0000000000000000001')
    const row = (await screen.findByText('branch/feature/offline-sync')).closest('tr')!
    await user.click(within(row).getByRole('button', { name: 'Apply retention' }))
    const jobs = screen.getByRole('list', { name: 'Jobs' })
    expect(await within(jobs).findByText('Retention')).toBeInTheDocument()
  })

  it('warns when the hook could not be removed with the repository', async () => {
    const user = userEvent.setup()
    server.use(http.delete(`${API}/repositories/:id`, () => HttpResponse.json({ state: 'deleted', webhook: { state: 'delete_failed', error: 'GitHub answered 404' } })))
    renderApp('/repositories/01JREPO0000000000000000001')
    await user.click(await screen.findByRole('button', { name: 'Delete' }))
    const dialog = await screen.findByRole('alertdialog')
    await user.click(within(dialog).getByRole('switch', { name: /Retire every branch/ }))
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }))
    expect(await screen.findByText('The webhook is still on the Git host. Remove it there by hand.')).toBeInTheDocument()
    expect(screen.getByText('GitHub answered 404')).toBeInTheDocument()
  })

  it('deletes with retirement: the repository stays, deleting, until its payloads are purged', async () => {
    const user = userEvent.setup()
    const deletes: string[] = []
    const record = ({ request }: { request: Request }) => {
      if (request.method === 'DELETE') deletes.push(new URL(request.url).search)
    }
    server.events.on('request:start', record)
    renderApp('/repositories/01JREPO0000000000000000001')
    await user.click(await screen.findByRole('button', { name: 'Delete' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(within(dialog).getByRole('switch', { name: /Retire every branch/ })).toBeChecked()
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }))
    expect(await screen.findByText(/Every branch is being retired/)).toBeInTheDocument()
    server.events.removeListener('request:start', record)
    expect(deletes).toEqual(['?retire=true'])
    expect(screen.getAllByText('Deleting').length).toBeGreaterThan(0)
    expect(screen.queryByRole('button', { name: 'Scan' })).not.toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Delete now' })).toBeInTheDocument()
  })

  it('turns SCIP and submodules on and off, which rebuilds the branches', async () => {
    const bodies: unknown[] = []
    const record = ({ request }: { request: Request }) => {
      if (request.method === 'PUT') void request.clone().json().then((body) => bodies.push(body))
    }
    server.events.on('request:start', record)
    const user = userEvent.setup()
    renderApp('/repositories/01JREPO0000000000000000001')
    const settings = await screen.findByRole('region', { name: 'Settings' })
    expect(within(settings).getByText('SCIP')).toBeInTheDocument()
    await user.click(within(settings).getByRole('button', { name: 'Edit' }))
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByText(/turning SCIP or submodules on or off rebuilds every branch/)).toBeInTheDocument()
    expect(within(dialog).getByRole('switch', { name: /^SCIP/ })).toBeChecked()
    await user.click(within(dialog).getByRole('switch', { name: /^SCIP/ }))
    await user.click(within(dialog).getByRole('switch', { name: /^Submodules/ }))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(bodies).toEqual([{ options: { scip: false, submodules: true, partial_clone: false } }]))
    server.events.removeListener('request:start', record)
  })

  it('shows which workers have a SCIP sandbox', async () => {
    renderApp('/repositories?view=workers')
    const workers = await screen.findByRole('list', { name: 'Workers' })
    expect(within(workers).getByText('Rootless Docker')).toBeInTheDocument()
    expect(within(workers).getByText('None: no SCIP jobs')).toBeInTheDocument()
  })

  it('sets a host API token, write-only, with the minimal permissions as help', async () => {
    let sent: unknown
    server.use(
      http.put(`${API}/indexing/api-tokens/:host`, async ({ request, params }) => {
        sent = { host: params.host, ...((await request.json()) as object) }
        return new HttpResponse(null, { status: 204 })
      }),
    )
    const user = userEvent.setup()
    renderApp('/repositories?view=tokens')
    const tokens = await screen.findByRole('list', { name: 'API tokens' })
    expect(within(tokens).getByText('github.com')).toBeInTheDocument()
    expect(screen.getByText(/Webhooks: write/)).toBeInTheDocument()
    await user.click(within(tokens).getByRole('button', { name: 'Replace' }))
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText('Token'), 'github_pat_123')
    await user.click(within(dialog).getByRole('button', { name: 'Save token' }))
    await waitFor(() => expect(sent).toEqual({ host: 'github.com', token: 'github_pat_123' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(screen.queryByText('github_pat_123')).toBeNull()
  })

  it('adds a token for another allowed host', async () => {
    const user = userEvent.setup()
    renderApp('/repositories?view=tokens')
    await user.click(await screen.findByRole('button', { name: 'Add token' }))
    const dialog = await screen.findByRole('dialog')
    await user.click(within(dialog).getByRole('combobox', { name: 'Host' }))
    await user.click(await screen.findByRole('option', { name: 'gitlab.acme.dev' }))
    await user.type(within(dialog).getByLabelText('API URL'), 'https://gitlab.acme.dev/api/v4')
    await user.type(within(dialog).getByLabelText('Token'), 'glpat-123')
    await user.click(within(dialog).getByRole('button', { name: 'Save token' }))
    const tokens = await screen.findByRole('list', { name: 'API tokens' })
    expect(await within(tokens).findByText('gitlab.acme.dev')).toBeInTheDocument()
    expect(within(tokens).getByText('https://gitlab.acme.dev/api/v4')).toBeInTheDocument()
  })

  it('hides every write from a read-only session', async () => {
    server.use(
      http.get(`${API}/session`, () =>
        HttpResponse.json({
          subject: 'local|identity-c4d802', roles: ['auditor'], role_source: 'database', csrf_token: 'csrf-mock-token',
          permissions: ['session.read', 'repositories.read'],
        }),
      ),
    )
    renderApp('/repositories/01JREPO0000000000000000002')
    expect(await screen.findByRole('region', { name: 'Webhook' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Retry' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Edit' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Apply retention' })).toBeNull()
  })
})
