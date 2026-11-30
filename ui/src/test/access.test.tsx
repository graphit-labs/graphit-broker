import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { API } from '@/api/schemas'
import { server } from '@/mocks/node'
import { renderApp } from './render'

describe('access', () => {
  it('lists grants under project names from the Broker, and ids only where the Hub has no name', async () => {
    renderApp('/access')
    expect(await screen.findByRole('heading', { name: 'field-app' })).toBeInTheDocument()
    expect(screen.getByRole('heading', { name: 'Project without a Hub name' })).toBeInTheDocument()
  })

  it('upgrades an old-preset grant after showing what changes', async () => {
    const user = userEvent.setup()
    renderApp('/access')
    const group = (await screen.findByRole('heading', { name: 'docs-site' })).closest('[id]') as HTMLElement
    await user.click(within(group).getByRole('button', { name: 'Upgrade' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(within(dialog).getByRole('list', { name: 'Changes' })).toHaveTextContent('task:read')
    await user.click(within(dialog).getByRole('button', { name: 'Upgrade to Read' }))
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument())
    expect(within(group).queryByRole('button', { name: 'Upgrade' })).not.toBeInTheDocument()
    expect(within(group).getByText('Read')).toBeInTheDocument()
  })

  it('states who loses what before a removal, from the Broker', async () => {
    const user = userEvent.setup()
    renderApp('/access')
    const group = (await screen.findByRole('heading', { name: 'field-app' })).closest('[id]') as HTMLElement
    const row = within(group).getByText('Mobile team reads the field app').closest('li')!
    await user.click(within(row).getByRole('button', { name: /Actions for/ }))
    await user.click(await screen.findByRole('menuitem', { name: 'Remove' }))
    const dialog = await screen.findByRole('alertdialog')
    const losses = await within(dialog).findByRole('list', { name: 'Who loses what' })
    // Bruno keeps everything through his own grant; the rest of the team loses its rights.
    expect(losses).not.toHaveTextContent('Bruno Lima')
    expect(losses).toHaveTextContent('Team mobile will lose')
  })

  it('answers "what can they do?" with the Broker evaluation and the grants behind each right', async () => {
    let asked = ''
    server.use(
      http.get(`${API}/access`, ({ request }) => {
        asked = new URL(request.url).search
        return HttpResponse.json({
          principal: 'user:bruno.lima',
          project: { id: '01JC1B7N8P9Q0R1S2T3V4W5X6Y', name: 'field-app' },
          known: true,
          enabled: true,
          capabilities: [
            { capability: 'hub', allowed: true, grants: ['mobile-read'] },
            { capability: 'presence:publish', allowed: true, grants: ['mobile-contribute-field'] },
          ],
        })
      }),
    )
    renderApp('/access?who=user%3Abruno.lima&on=01JC1B7N8P9Q0R1S2T3V4W5X6Y')
    const sheet = await screen.findByRole('dialog')
    const allowed = await within(sheet).findByRole('list', { name: 'Allowed' })
    expect(allowed).toHaveTextContent('Find it in the Hub')
    expect(allowed).toHaveTextContent('From: Mobile team reads the field app')
    expect(allowed).toHaveTextContent('Share their own activity')
    expect(asked).toContain('principal=user%3Abruno.lima')
  })

  it('keeps the single sign-on note for people, not teams', async () => {
    server.use(
      http.get(`${API}/access`, () =>
        HttpResponse.json({ principal: 'team:mobile', project: { id: '01JC1B7N8P9Q0R1S2T3V4W5X6Y', name: 'field-app' }, known: false, enabled: true, capabilities: [] }),
      ),
    )
    renderApp('/access?who=team%3Amobile&on=01JC1B7N8P9Q0R1S2T3V4W5X6Y')
    const sheet = await screen.findByRole('dialog')
    expect(await within(sheet).findByText(/Shows what the team's grants give/)).toBeInTheDocument()
    expect(within(sheet).queryByText(/Not a local account/)).not.toBeInTheDocument()
  })

  it('shows a refused field next to the field, in words', async () => {
    const user = userEvent.setup()
    renderApp('/access')
    await user.click(await screen.findByRole('button', { name: 'Give access' }))
    const sheet = await screen.findByRole('dialog')
    await user.click(within(sheet).getByRole('radio', { name: /Other/ }))
    await user.click(within(sheet).getByLabelText('On which projects'))
    await user.click(await screen.findByRole('option', { name: /All projects/ }))
    await user.keyboard('{Escape}')
    await user.click(within(sheet).getByRole('button', { name: 'Advanced' }))
    await user.type(within(sheet).getByLabelText('Storage route'), 'cold')
    await user.click(within(sheet).getByRole('button', { name: 'Give access' }))
    expect(await within(sheet).findByText("This storage route isn't configured on this Broker.")).toBeInTheDocument()
    expect(within(sheet).getByLabelText('Storage route')).toHaveAttribute('aria-invalid', 'true')
  })
})
