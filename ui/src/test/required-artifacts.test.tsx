import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { API, type RequiredArtifacts } from '@/api/schemas'
import { setMockUser } from '@/mocks/control'
import { PROJECT, requiredArtifacts } from '@/mocks/fixtures'
import { server } from '@/mocks/node'
import { problems } from '@/features/artifacts/validate'
import { renderApp } from './render'

describe('required artifacts', () => {
  it('adds, reorders and saves the whole list', async () => {
    let sent: RequiredArtifacts | undefined
    server.events.on('request:start', async ({ request }) => {
      if (request.method === 'PUT' && request.url.endsWith('/required-artifacts')) sent = (await request.clone().json()) as RequiredArtifacts
    })
    const user = userEvent.setup()
    renderApp('/required-artifacts')
    const table = await screen.findByRole('table', { name: 'Required artifacts' })
    expect(within(table).getByDisplayValue('code-review')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()

    await user.click(screen.getByRole('button', { name: 'Add artifact' }))
    await user.type(screen.getByLabelText('Producer, row 4'), PROJECT.broker)
    await user.click(screen.getByRole('combobox', { name: 'Type, row 4' }))
    await user.click(await screen.findByRole('option', { name: 'hook' }))
    await user.type(screen.getByLabelText('Artifact ID, row 4'), 'lint.pre-push.sh')
    await user.clear(screen.getByLabelText('Version, row 4'))
    await user.type(screen.getByLabelText('Version, row 4'), '3.1')
    await user.click(screen.getByRole('button', { name: 'Move row 4 up' }))
    await user.click(screen.getByRole('switch', { name: 'Enabled, row 1' }))
    await user.click(screen.getByRole('button', { name: 'Remove row 2' }))
    expect(screen.getByText('Unsaved')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(screen.queryByText('Unsaved')).not.toBeInTheDocument())
    expect(sent!.artifacts).toEqual([
      { producer: PROJECT.code, artifact_type: 'skill', id: 'code-review', version: 'latest', exact: false, enabled: false },
      { producer: PROJECT.broker, artifact_type: 'hook', id: 'lint.pre-push.sh', version: '3.1', exact: false, enabled: true },
      { producer: PROJECT.docs, artifact_type: 'rule', id: 'style/writing', version: '2.3.1', exact: true, enabled: false },
    ])
    server.events.removeAllListeners()
  })

  it('shows what is wrong in a row and keeps Save disabled', async () => {
    const user = userEvent.setup()
    renderApp('/required-artifacts')
    await screen.findByRole('table', { name: 'Required artifacts' })
    await user.click(screen.getByRole('button', { name: 'Add artifact' }))
    await user.type(screen.getByLabelText('Producer, row 4'), 'not-a-ulid')
    await user.type(screen.getByLabelText('Artifact ID, row 4'), 'a|b')
    await user.click(screen.getByRole('checkbox', { name: 'Exact, row 4' }))
    const alert = screen.getByRole('alert')
    expect(alert).toHaveTextContent(/ULID/)
    expect(alert).toHaveTextContent(/Hub name/)
    expect(alert).toHaveTextContent(/latest can't be exact/)
    expect(screen.getByLabelText('Producer, row 4')).toHaveAttribute('aria-invalid', 'true')
    expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled()
  })

  it('mirrors the Broker rules', () => {
    const row = { producer: PROJECT.code, artifact_type: 'skill' as const, id: 'a', version: 'latest', exact: false, enabled: true }
    const check = (change: Partial<typeof row>) => problems([{ ...row, ...change }])[0]
    expect(check({})).toEqual({})
    expect(check({ producer: '0'.repeat(26) }).producer).toBe('producer')
    expect(check({ producer: PROJECT.code.toLowerCase() }).producer).toBe('producer')
    for (const id of ['', 'a//b', 'con', 'COM1.txt', 'x.', ' a', 'a*b']) expect(check({ id }).id, id).toBe('id')
    expect(check({ id: 'team/a.b' }).id).toBeUndefined()
    expect(check({ version: '2' }).version).toBeUndefined()
    expect(check({ version: '2.1' }).version).toBeUndefined()
    expect(check({ version: '2.1.3' }).version).toBe('version')
    expect(check({ version: '+1' }).version).toBe('version')
    expect(check({ version: '2.1.3', exact: true }).version).toBeUndefined()
    expect(check({ version: 'Latest', exact: true }).version).toBe('latestExact')
    expect(check({ version: '1 2', exact: true }).version).toBe('version')
    const hook = (id: string) => problems([{ ...row, artifact_type: 'hook', id }])[0]!.id
    for (const id of ['lint.pre-commit', 'lint.nope.sh', 'team/x.pre-commit.txt', 'x.proc-receive.md']) expect(hook(id), id).toBe('hookId')
    for (const id of ['team/lint.pre-commit.sh', 'review.pre-push.md', 'x.proc-receive.sh']) expect(hook(id), id).toBeUndefined()
    expect(problems([row, { ...row, version: '2', enabled: false }])[1]!.duplicate).toBe(true)
    expect(problems([row, { ...row, artifact_type: 'rule' }])[1]!.duplicate).toBeUndefined()
  })

  it('is read-only without the admin role', async () => {
    server.use(
      http.get(`${API}/session`, () =>
        HttpResponse.json({ subject: 's', username: 'auditor', roles: ['auditor', 'user'], role_source: 'database', permissions: ['configuration.read', 'session.read', 'projects.read'], csrf_token: 'x' }),
      ),
      http.get(`${API}/required-artifacts`, () => HttpResponse.json(requiredArtifacts)),
    )
    setMockUser('carla.dias')
    renderApp('/required-artifacts')
    expect(await screen.findByText('You can read these, but only an administrator can change them.')).toBeInTheDocument()
    expect(await screen.findByLabelText('Producer, row 1')).toHaveAttribute('readonly')
    expect(screen.queryByRole('button', { name: 'Add artifact' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Save' })).not.toBeInTheDocument()
  })
})
