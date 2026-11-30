import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { renderApp } from './render'

describe('admins', () => {
  it('names local admins and shows identity-provider subjects as they are', async () => {
    renderApp('/admins')
    const list = await screen.findByRole('list', { name: 'Role assignments' })
    expect(within(list).getByRole('link', { name: 'Ana Souza' })).toBeInTheDocument()
    expect(list).toHaveTextContent('https://login.acme.dev|00u1f2g3h4')
  })

  it('gives a local account the admin role', async () => {
    const user = userEvent.setup()
    renderApp('/admins')
    await user.click(await screen.findByRole('button', { name: 'Add admin' }))
    const dialog = await screen.findByRole('dialog')
    await user.click(within(dialog).getByRole('combobox', { name: 'Account' }))
    await user.click(await screen.findByRole('option', { name: 'Bruno Lima' }))
    await user.click(within(dialog).getByRole('button', { name: 'Add admin' }))
    const list = await screen.findByRole('list', { name: 'Role assignments' })
    await waitFor(() => expect(within(list).getByRole('link', { name: 'Bruno Lima' })).toBeInTheDocument())
  })

  it('says why the last administrator cannot be removed', async () => {
    const user = userEvent.setup()
    renderApp('/admins')
    await user.click(await screen.findByRole('button', { name: 'Remove admin from https://login.acme.dev|00u1f2g3h4' }))
    await user.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Remove role' }))
    await waitFor(() => expect(screen.queryByRole('alertdialog')).not.toBeInTheDocument())
    await user.click(screen.getByRole('button', { name: 'Remove admin from Ana Souza' }))
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog).toHaveTextContent('This is you')
    await user.click(within(dialog).getByRole('button', { name: 'Remove role' }))
    expect(await within(dialog).findByText(/This is the last administrator\. Add another/)).toBeInTheDocument()
  })

  it('keeps built-in roles read-only and creates a custom role', async () => {
    const user = userEvent.setup()
    renderApp('/admins')
    const roles = await screen.findByRole('list', { name: 'Custom roles' })
    expect(within(roles).queryByRole('button', { name: 'Edit role admin' })).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'New role' }))
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText('Role name'), 'support')
    await user.click(within(dialog).getByRole('checkbox', { name: /See people and services/ }))
    await user.click(within(dialog).getByRole('button', { name: 'Save role' }))
    await waitFor(() => expect(within(screen.getByRole('list', { name: 'Custom roles' })).getByText('support')).toBeInTheDocument())
  })
})
