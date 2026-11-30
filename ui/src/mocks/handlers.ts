import { delay, http, HttpResponse } from 'msw'
import { API, type GrantRule } from '@/api/schemas'
import { allProjects, callerFromUser, evaluate, GRANT_ID } from '@/lib/access'
import { mockScenario, mockUser, setMockUser } from './control'
import {
  ALL_PERMISSIONS,
  catalog,
  grants as seedGrants,
  PROVIDER_COMMAND,
  QR_DATA_URL,
  RECOVERY_CODES,
  TEST_MFA_CODE,
  TEST_PASSWORD,
  USER_PERMISSIONS,
  users,
} from './fixtures'

/*
 * Mock Broker for development and tests. Paths, bodies, status codes and shapes follow the
 * real admin API (crates/broker-presence/src/admin*.rs, crates/broker-control/src/admin_*.rs).
 */

const db = { grants: structuredClone(seedGrants), revision: 7 }
const challenges = new Map<string, { username: string; next: 'password-change' | 'mfa' | 'mfa-enrollment' }>()

export function resetMockDb() {
  db.grants = structuredClone(seedGrants)
  db.revision = 7
  challenges.clear()
}

const fail = (status: number, code: string, message: string, extra: Record<string, unknown> = {}) =>
  HttpResponse.json({ error: { code, message }, ...extra }, { status })

async function latency() {
  if (import.meta.env.MODE === 'test') return
  await delay(200 + Math.random() * 350)
}

function signedIn() {
  return users.find((u) => u.username === mockUser())
}

function permissionsOf(username: string) {
  return users.find((u) => u.username === username)?.roles.includes('admin') ? ALL_PERMISSIONS : USER_PERMISSIONS
}

/** Admin reads: session required, permission required, plus the dev "error" scenario. */
function admin(permission: string, handler: (req: Request) => Response | Promise<Response>) {
  return async ({ request }: { request: Request }) => {
    await latency()
    const user = signedIn()
    if (!user) return fail(401, 'admin_unauthorized', 'Administrative authentication required')
    if (!permissionsOf(user.username).includes(permission)) return fail(403, 'admin_forbidden', 'Administrative access denied')
    if (request.method !== 'GET' && request.headers.get('x-csrf-token') !== 'csrf-mock-token') {
      return fail(403, 'csrf_failed', 'CSRF token missing or invalid')
    }
    if (mockScenario() === 'error' && permission !== 'session.read') {
      return fail(503, 'administration_unavailable', 'Administration is temporarily unavailable')
    }
    return handler(request)
  }
}

const grantsDoc = () => ({
  v: 1,
  revision: db.revision,
  updated_at: new Date().toISOString().replace(/\.\d+Z$/, 'Z'),
  rules: mockScenario() === 'empty' ? [] : db.grants.map(compact),
})

/** The Broker omits empty optional fields. */
function compact(rule: GrantRule): GrantRule {
  const out: GrantRule = { id: rule.id, name: rule.name, access: rule.access, capabilities: rule.capabilities }
  if (rule.principal) out.principal = rule.principal
  if (rule.projects?.length) out.projects = rule.projects
  if (rule.s3_operations?.length) out.s3_operations = rule.s3_operations
  if (rule.s3_prefixes?.length) out.s3_prefixes = rule.s3_prefixes
  if (rule.s3_route) out.s3_route = rule.s3_route
  return out
}

function normalize(body: Partial<GrantRule>): GrantRule | null {
  const list = (v?: string[]) => [...new Set((v ?? []).map((s) => s.trim()).filter(Boolean))].sort()
  const rule: GrantRule = {
    id: (body.id ?? '').trim(),
    name: (body.name ?? '').trim(),
    access: (body.access ?? 'user').toLowerCase() as GrantRule['access'],
    principal: body.principal?.trim() || undefined,
    capabilities: list(body.capabilities),
    projects: list(body.projects),
    s3_operations: list(body.s3_operations),
    s3_prefixes: list(body.s3_prefixes),
    s3_route: body.s3_route?.trim() || undefined,
  }
  const needsPrincipal = ['user', 'team', 'organization', 'subject'].includes(rule.access)
  const ulid = /^[0-9A-HJKMNP-TV-Z]{26}$/
  if (!GRANT_ID.test(rule.id) || !rule.name || rule.name.length > 256) return null
  if (rule.capabilities.length === 0) return null
  if (needsPrincipal !== !!rule.principal) return null
  if (rule.projects!.some((p) => p !== '*' && !ulid.test(p))) return null
  if (rule.s3_route && rule.s3_route !== 'primary' && rule.s3_route !== 'archive') return null
  return rule
}

export const handlers = [
  http.get(`${API}/login-options`, async () => {
    await latency()
    return HttpResponse.json({
      oidc_providers: [
        { id: 'corp', name: 'Corp SSO' },
        { id: 'partner', name: 'Partner SSO' },
      ],
      local: true,
      captcha: { provider: 'turnstile', site_key: '0x4AAAAAAAmock', action: 'admin-login' },
    })
  }),

  http.post('/admin/auth/local', async ({ request }) => {
    await latency()
    const body = (await request.json().catch(() => null)) as { username?: string; password?: string; captcha_token?: string } | null
    if (!body?.username || !body.password) return fail(400, 'invalid_request', 'The request is invalid')
    if (body.username === 'captcha' && !body.captcha_token) {
      return fail(403, 'captcha_required', 'Local authentication requires CAPTCHA', {
        captcha: { provider: 'turnstile', site_key: '0x4AAAAAAAmock', action: 'admin-login' },
      })
    }
    const user = users.find((u) => u.username === body.username)
    if (!user || body.password !== TEST_PASSWORD || !user.enabled) {
      return fail(401, 'local_login_failed', 'The local Broker credentials or challenge are invalid')
    }
    if (user.password_change_required) {
      const token = `chal-${crypto.randomUUID()}`
      challenges.set(token, { username: user.username, next: 'password-change' })
      return HttpResponse.json({ status: 'password-change', challenge_token: token })
    }
    if (user.mfa_enabled) {
      const token = `chal-${crypto.randomUUID()}`
      challenges.set(token, { username: user.username, next: 'mfa' })
      return HttpResponse.json({ status: 'mfa', challenge_token: token })
    }
    setMockUser(user.username)
    return new HttpResponse(null, { status: 204 })
  }),

  http.post('/admin/auth/local/continue', async ({ request }) => {
    await latency()
    const body = (await request.json().catch(() => null)) as { challenge_token?: string; new_password?: string; code?: string } | null
    const challenge = body?.challenge_token ? challenges.get(body.challenge_token) : undefined
    if (!body || !!body.new_password === !!body.code) return fail(400, 'invalid_request', 'The request is invalid')
    if (!challenge) return fail(401, 'local_login_step_failed', 'The local Broker credentials or challenge are invalid')
    challenges.delete(body.challenge_token!)
    if (challenge.next === 'password-change') {
      if (!body.new_password || body.new_password.length < 15 || body.new_password === TEST_PASSWORD) {
        challenges.set(body.challenge_token!, challenge)
        return fail(400, 'local_login_step_failed', 'The new password is invalid or unchanged')
      }
      const token = `chal-${crypto.randomUUID()}`
      challenges.set(token, { username: challenge.username, next: 'mfa-enrollment' })
      return HttpResponse.json({
        status: 'mfa-enrollment',
        challenge_token: token,
        secret: 'JBSWY3DPEHPK3PXP',
        otpauth_uri: `otpauth://totp/Graphit%20Broker:${challenge.username}?secret=JBSWY3DPEHPK3PXP&issuer=Graphit%20Broker`,
        qr_code_data_url: QR_DATA_URL,
      })
    }
    if (body.code !== TEST_MFA_CODE) {
      challenges.set(body.challenge_token!, challenge)
      return fail(401, 'local_login_step_failed', 'The local Broker credentials or challenge are invalid')
    }
    setMockUser(challenge.username)
    if (challenge.next === 'mfa-enrollment') return HttpResponse.json({ status: 'complete', recovery_codes: RECOVERY_CODES })
    return new HttpResponse(null, { status: 204 })
  }),

  http.post('/admin/auth/logout', async () => {
    await latency()
    setMockUser('')
    return new HttpResponse(null, { status: 204 })
  }),

  http.get(
    `${API}/session`,
    admin('session.read', () => {
      const user = signedIn()!
      return HttpResponse.json({
        subject: user.subject,
        name: user.name,
        email: user.email,
        username: user.username,
        organization: user.organization,
        teams: user.teams ?? [],
        roles: user.roles,
        role_source: 'database',
        permissions: permissionsOf(user.username),
        csrf_token: 'csrf-mock-token',
      })
    }),
  ),

  http.get(
    `${API}/projects`,
    admin('projects.read', () => {
      const user = signedIn()!
      const caller = callerFromUser(user)
      const rules = mockScenario() === 'empty' ? [] : db.grants
      const items = catalog
        .map((p) => {
          const hub = evaluate(rules, caller, p.id).find((e) => e.right === 'hub')!.grants
          return { id: p.id, capabilities: [...new Set(hub.flatMap((r) => r.capabilities))].sort() }
        })
        .filter((p) => p.capabilities.length > 0)
      const all = rules.some((r) => allProjects(r) && evaluate([r], caller, catalog[0]!.id).find((e) => e.right === 'hub')!.grants.length > 0)
      return HttpResponse.json({ projects: items, all_projects: all, authorization_revision: db.revision, provider_command: PROVIDER_COMMAND })
    }),
  ),

  // Real Hub endpoint. It accepts Broker JWTs and local bearers, not the admin cookie (open question).
  http.get('/v1/hub/catalog/projects', async ({ request }) => {
    await latency()
    const url = new URL(request.url)
    const prefix = url.searchParams.get('name_prefix')?.toLowerCase()
    const id = url.searchParams.get('id')
    const projects = catalog.filter((p) => (!prefix || p.name.startsWith(prefix)) && (!id || p.id === id))
    return HttpResponse.json({ projects })
  }),

  http.get(`${API}/grants`, admin('grants.read', () => HttpResponse.json(grantsDoc()))),

  http.post(
    `${API}/grants`,
    admin('grants.write', async (request) => {
      const rule = normalize((await request.json().catch(() => ({}))) as Partial<GrantRule>)
      if (!rule) return fail(400, 'invalid_grant', 'Invalid resource grant')
      if (db.grants.some((g) => g.id === rule.id)) return fail(400, 'grant_write_failed', 'The grant could not be written')
      db.grants.push(rule)
      db.revision++
      return HttpResponse.json(grantsDoc(), { status: 201 })
    }),
  ),

  http.put(
    `${API}/grants/:id`,
    admin('grants.write', async (request) => {
      const id = decodeURIComponent(new URL(request.url).pathname.split('/').pop()!)
      const rule = normalize({ ...((await request.json().catch(() => ({}))) as Partial<GrantRule>), id })
      const index = db.grants.findIndex((g) => g.id === id)
      if (!rule) return fail(400, 'invalid_grant', 'Invalid resource grant')
      if (index < 0) return fail(400, 'grant_write_failed', 'The grant could not be written')
      db.grants[index] = rule
      db.revision++
      return HttpResponse.json(grantsDoc())
    }),
  ),

  http.delete(
    `${API}/grants/:id`,
    admin('grants.write', (request) => {
      const id = decodeURIComponent(new URL(request.url).pathname.split('/').pop()!)
      if (!db.grants.some((g) => g.id === id)) return fail(400, 'grant_write_failed', 'The grant could not be written')
      db.grants = db.grants.filter((g) => g.id !== id)
      db.revision++
      return HttpResponse.json(grantsDoc())
    }),
  ),

  http.get(`${API}/local-users`, admin('users.read', () => HttpResponse.json({ users: mockScenario() === 'empty' ? [] : users }))),
]
