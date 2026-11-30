import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { API, type UserInput } from '@/api/schemas'
import { server } from '@/mocks/node'
import { renderApp } from './render'

describe('people & services', () => {
  it('filters accounts by state', async () => {
    const user = userEvent.setup()
    renderApp('/people')
    const list = await screen.findByRole('list', { name: 'Accounts' })
    expect(within(list).getAllByRole('link')).toHaveLength(5)
    await user.click(screen.getByRole('combobox', { name: 'Show' }))
    await user.click(await screen.findByRole('option', { name: 'MFA not set up' }))
    expect(within(list).getAllByRole('link').map((l) => l.textContent)).toEqual([expect.stringContaining('Bruno Lima'), expect.stringContaining('Carla Dias')])
  })

  it('adds a person with a temporary password they must change', async () => {
    let sent: UserInput | undefined
    server.events.on('request:start', async ({ request }) => {
      if (request.method === 'POST' && request.url.endsWith('/local-users')) sent = (await request.clone().json()) as UserInput
    })
    const user = userEvent.setup()
    renderApp('/people')
    await user.click(await screen.findByRole('button', { name: 'Add person' }))
    const sheet = await screen.findByRole('dialog')
    await user.type(within(sheet).getByLabelText('Username'), 'eva.melo')
    await user.type(within(sheet).getByLabelText('Full name'), 'Eva Melo')
    await user.type(within(sheet).getByLabelText('Teams'), 'mobile{Enter}')
    await user.click(within(sheet).getByRole('button', { name: 'Add person' }))
    expect(await screen.findByRole('heading', { name: 'Eva Melo' })).toBeInTheDocument()
    expect(sent).toMatchObject({ username: 'eva.melo', kind: 'human', teams: ['mobile'], password_change_required: true })
    expect(sent!.password!.length).toBeGreaterThanOrEqual(15)
    expect(sent!.subject).toMatch(/^[0-9a-f-]{36}$/)
    server.events.removeAllListeners()
  })

  it('names the refused field when the Broker rejects a username', async () => {
    const user = userEvent.setup()
    renderApp('/people')
    await user.click(await screen.findByRole('button', { name: 'Add service' }))
    const sheet = await screen.findByRole('dialog')
    await user.type(within(sheet).getByLabelText('Username'), 'ci-bot')
    await user.click(within(sheet).getByRole('button', { name: 'Add service' }))
    expect(await within(sheet).findByText('This is already in use.')).toBeInTheDocument()
  })

  it('turns a person off after stating the impact, keeping their admin roles in the update', async () => {
    let sent: UserInput | undefined
    server.use(
      http.put(`${API}/local-users/:username`, async ({ request }) => {
        sent = (await request.json()) as UserInput
        return new HttpResponse(null, { status: 204 })
      }),
    )
    const user = userEvent.setup()
    renderApp('/people/carla.dias')
    await user.click(await screen.findByRole('button', { name: 'Turn off' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('signed out everywhere')
    await user.click(within(dialog).getByRole('button', { name: 'Turn off' }))
    await waitFor(() => expect(sent).toMatchObject({ username: 'carla.dias', enabled: false, teams: ['platform', 'docs'], roles: ['auditor'] }))
  })

  it('refuses to turn off the last administrator, saying why', async () => {
    const user = userEvent.setup()
    renderApp('/people/ana.souza')
    await user.click(await screen.findByRole('button', { name: 'Turn off' }))
    const dialog = await screen.findByRole('alertdialog')
    await user.click(within(dialog).getByRole('button', { name: 'Turn off' }))
    expect(await within(dialog).findByText(/This is the last administrator/)).toBeInTheDocument()
  })

  it('issues a service token, shows it once, then lists it', async () => {
    const user = userEvent.setup()
    renderApp('/people/ci-bot')
    await user.click(await screen.findByRole('button', { name: 'Issue token' }))
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText('Scopes'), 'storage')
    await user.click(within(dialog).getByRole('button', { name: 'Issue token' }))
    expect(await within(dialog).findByLabelText('Token')).toHaveTextContent(/^gb_sc_/)
    const done = within(dialog).getByRole('button', { name: 'Done' })
    expect(done).toBeDisabled()
    await user.click(within(dialog).getByRole('checkbox', { name: 'I stored the token somewhere safe' }))
    await user.click(done)
    const tokens = await screen.findByRole('list', { name: 'Tokens' })
    await waitFor(() => expect(within(tokens).getAllByText('Active')).toHaveLength(2))
  })

  it('lists teams with their members and adds a member', async () => {
    const user = userEvent.setup()
    renderApp('/people?view=teams')
    const docs = await screen.findByRole('list', { name: 'Members of docs' })
    expect(within(docs).getAllByRole('listitem')).toHaveLength(1)
    const card = docs.closest('.rounded-lg') as HTMLElement
    await user.click(within(card).getByRole('button', { name: 'Add member' }))
    const dialog = await screen.findByRole('dialog')
    await user.click(within(dialog).getByRole('combobox'))
    await user.click(await screen.findByRole('option', { name: 'Bruno Lima' }))
    await user.click(within(dialog).getByRole('button', { name: 'Add member' }))
    await waitFor(() => expect(within(screen.getByRole('list', { name: 'Members of docs' })).getAllByRole('listitem')).toHaveLength(2))
  })
})
