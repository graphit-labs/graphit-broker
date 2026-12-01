import { cleanup, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { setMock } from '@/mocks/control'
import { renderApp } from './render'

describe('repositories', () => {
  it('lists repositories and the keys workers fetch with', async () => {
    renderApp('/repositories')
    expect(await screen.findByRole('link', { name: 'Field app' })).toBeInTheDocument()
    expect(screen.getByText('Indexing')).toBeInTheDocument()
    const workers = await screen.findByRole('list', { name: 'Workers' })
    expect(within(workers).getByText(/SHA256:q8Yf6m0y/)).toBeInTheDocument()
  })

  it('registers a repository, shows the webhook secret once and confirms the probed project', async () => {
    const user = userEvent.setup()
    renderApp('/repositories')
    await user.click(await screen.findByRole('button', { name: 'Register repository' }))
    await user.type(screen.getByLabelText('Name'), 'Payments')
    await user.type(screen.getByLabelText('SSH URL'), 'https://github.com/org/payments')
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Register repository' }))
    expect(await screen.findByText('Use an SSH URL, such as git@github.com:org/repo.git.')).toBeInTheDocument()
    await user.clear(screen.getByLabelText('SSH URL'))
    await user.type(screen.getByLabelText('SSH URL'), 'git@github.com:org/payments.git')
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Register repository' }))
    expect(await screen.findByLabelText('Webhook secret')).toHaveTextContent('whsec-shown-once')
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
    await user.type(screen.getByLabelText('SSH URL'), 'git@github.com:org/payments.git')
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
})
