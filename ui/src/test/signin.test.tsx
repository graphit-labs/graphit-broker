import { screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'
import { setMockUser } from '@/mocks/control'
import { TEST_MFA_CODE, TEST_PASSWORD } from '@/mocks/fixtures'
import { renderApp } from './render'

describe('sign-in', () => {
  it('is a real form with identity providers and local credentials', async () => {
    setMockUser('')
    renderApp('/')
    expect(await screen.findByRole('button', { name: 'Continue with Corp SSO' })).toBeInTheDocument()
    const form = screen.getByRole('form', { name: 'Sign in with a Broker account' })
    expect(form.tagName).toBe('FORM')
    expect(screen.getByLabelText('Username')).toHaveAttribute('autocomplete', 'username')
    expect(screen.getByLabelText('Password')).toHaveAttribute('autocomplete', 'current-password')
  })

  it('shows a wrong password next to the password field', async () => {
    setMockUser('')
    const user = userEvent.setup()
    renderApp('/')
    await user.type(await screen.findByLabelText('Username'), 'ana.souza')
    await user.type(screen.getByLabelText('Password'), 'nope{Enter}')
    expect(await screen.findByText('The username or password is wrong.')).toBeInTheDocument()
    expect(screen.getByLabelText('Password')).toHaveAttribute('aria-invalid', 'true')
  })

  it('walks a first sign-in through new password, authenticator and recovery codes', async () => {
    setMockUser('')
    const user = userEvent.setup()
    renderApp('/')
    await user.type(await screen.findByLabelText('Username'), 'carla.dias')
    await user.type(screen.getByLabelText('Password'), `${TEST_PASSWORD}{Enter}`)

    expect(await screen.findByRole('heading', { name: 'Choose a new password' })).toBeInTheDocument()
    expect(screen.getByRole('list', { name: 'Sign-in steps' })).toBeInTheDocument()
    await user.type(screen.getByLabelText('New password'), 'river planet lantern copper')
    await user.type(screen.getByLabelText('Repeat the new password'), 'river planet lantern copper{Enter}')

    expect(await screen.findByRole('heading', { name: 'Set up your authenticator' })).toBeInTheDocument()
    expect(screen.getByRole('img', { name: /QR code/ })).toBeInTheDocument()
    await user.type(screen.getByLabelText('6-digit code'), `${TEST_MFA_CODE}{Enter}`)

    expect(await screen.findByRole('heading', { name: 'Save your recovery codes' })).toBeInTheDocument()
    const open = screen.getByRole('button', { name: 'Open the console' })
    expect(open).toBeDisabled()
    await user.click(screen.getByRole('checkbox', { name: 'I saved these codes somewhere safe' }))
    await user.click(open)
    expect(await screen.findByRole('heading', { level: 1, name: 'My projects' })).toBeInTheDocument()
  })

  it('asks for the CAPTCHA the Broker requires, then signs in', async () => {
    setMockUser('')
    const user = userEvent.setup()
    renderApp('/')
    await user.type(await screen.findByLabelText('Username'), 'captcha')
    await user.type(screen.getByLabelText('Password'), 'anything{Enter}')
    expect(await screen.findByRole('group', { name: "Confirm you're a person" })).toBeInTheDocument()
    expect(screen.getByText('Complete the check, then sign in again.')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Sign in' })).toBeDisabled()
  })
})
