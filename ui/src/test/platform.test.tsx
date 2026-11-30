import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { setMock } from '@/mocks/control'
import { renderApp } from './render'

describe('platform status', () => {
  it('shows health, counts and recent changes, and says no audit log is kept', async () => {
    renderApp('/platform')
    expect(await screen.findByText('PostgreSQL', { exact: false })).toBeInTheDocument()
    expect(screen.getByText('1,284')).toBeInTheDocument()
    expect(screen.getByRole('list', { name: 'Recent changes' })).toHaveTextContent('Grant changed: Bruno contributes to the field app')
    expect(screen.getByText(/keeps no audit log/)).toBeInTheDocument()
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
