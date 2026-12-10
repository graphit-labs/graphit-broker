import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { setMockUser } from '@/mocks/control'
import { renderApp } from './render'

describe('shell', () => {
  it('shows every admin area to an administrator and lands on My projects', async () => {
    renderApp('/')
    const nav = (await screen.findAllByRole('navigation', { name: 'Main' }))[0]!
    for (const name of ['My projects', 'Access', 'People & services', 'Admins', 'Platform status', 'Agent instructions']) {
      expect(within(nav).getByRole('link', { name })).toBeInTheDocument()
    }
    expect(await screen.findByRole('heading', { level: 1, name: 'My projects' })).toBeInTheDocument()
  })

  it('hides areas the session has no permission for', async () => {
    setMockUser('bruno.lima')
    renderApp('/access')
    const nav = (await screen.findAllByRole('navigation', { name: 'Main' }))[0]!
    expect(within(nav).getAllByRole('link').map((l) => l.textContent)).toEqual(['My projects', 'Service mesh'])
    expect(await screen.findByText("This page doesn't exist")).toBeInTheDocument()
  })

  it('lists project names, plain-language rights and the connect commands', async () => {
    setMockUser('bruno.lima')
    renderApp('/projects')
    expect(await screen.findByRole('heading', { name: 'field-app' })).toBeInTheDocument()
    expect(screen.getByText('Write tasks, memory, answers and docs')).toBeInTheDocument()
    expect(screen.getByText(/graphit login --provider/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Copy both' })).toBeInTheDocument()
  })

  it('opens the command palette with Ctrl+K and finds a project by name', async () => {
    const user = userEvent.setup()
    renderApp('/projects')
    await screen.findByRole('heading', { level: 1, name: 'My projects' })
    await user.keyboard('{Control>}k{/Control}')
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByRole('combobox'), 'design')
    expect(await within(dialog).findByRole('option', { name: /design-system/ })).toBeInTheDocument()
  })
})
