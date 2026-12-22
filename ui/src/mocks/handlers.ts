import { delay, http, HttpResponse } from 'msw'
import { API, type GrantRule, type IndexingJob, type LocalUser, type Repository, type RepositoryInput, type RepositoryUpdate, type UserInput } from '@/api/schemas'
import { allProjects, GRANT_ID } from '@/lib/access'
import { hasProblems, MAX_ENTRIES, problems } from '@/features/artifacts/validate'
import { mockScenario, mockUser, setMockUser } from './control'
import { callerFor, callerOf, evaluate } from './evaluate'
import * as f from './fixtures'
import { meshCompareOf, meshFor, meshHistoryOf, meshSearchOf, meshSystem } from './mesh'

/*
 * Mock Broker for development and tests. Paths, bodies, status codes and shapes follow the
 * real admin API (crates/broker-presence/src/admin*.rs, crates/broker-control/src/admin_*.rs).
 */

const fresh = () => ({
  grants: structuredClone(f.grants),
  users: structuredClone(f.users),
  credentials: structuredClone(f.credentials),
  roles: structuredClone(f.roles),
  assignments: structuredClone(f.assignments),
  instructions: structuredClone(f.instructions),
  requiredArtifacts: structuredClone(f.requiredArtifacts),
  usageSettings: structuredClone(f.usageSettings),
  passwords: new Map<string, string>(),
  repositories: structuredClone(f.repositories),
  branches: structuredClone(f.repositoryBranches),
  jobs: structuredClone(f.repositoryJobs),
  apiTokens: structuredClone(f.apiTokens.tokens),
})
let db = fresh()
const challenges = new Map<string, { username: string; next: 'password-change' | 'mfa' | 'mfa-enrollment' }>()

export function resetMockDb() {
  db = fresh()
  challenges.clear()
}

const fail = (status: number, code: string, message: string, extra: Record<string, unknown> = {}) =>
  HttpResponse.json({ error: { code, message }, ...extra }, { status })
const fieldFail = (code: string, message: string, field: string, reason: string, status = 400) =>
  HttpResponse.json({ error: { code, message, field, reason } }, { status })
const noContent = () => new HttpResponse(null, { status: 204 })

async function latency() {
  if (import.meta.env.MODE === 'test') return
  await delay(200 + Math.random() * 350)
}

const signedIn = () => db.users.find((u) => u.username === mockUser())
const permissionsOf = (username: string) => (db.users.find((u) => u.username === username)?.roles.includes('admin') ? f.ALL_PERMISSIONS : f.USER_PERMISSIONS)
const isEmpty = () => mockScenario() === 'empty'

/** Systems the signed-in user reads in full: every one with grants.read, else through mesh:read. */
function meshReadable(): (id: string) => boolean {
  const user = signedIn()!
  if (permissionsOf(user.username).includes('grants.read')) return () => true
  return (id) => evaluate(db.grants, callerOf(user), id).some((c) => c.capability === 'mesh:read' && c.allowed)
}

/** Admin reads and writes: session, permission, CSRF on writes, plus the dev "error" scenario. */
function admin(permission: string, handler: (req: Request, params: Record<string, string>) => Response | Promise<Response>) {
  return async ({ request, params }: { request: Request; params: Record<string, string | readonly string[] | undefined> }) => {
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
    const flat = Object.fromEntries(Object.entries(params).map(([k, v]) => [k, decodeURIComponent(String(v))]))
    return handler(request, flat)
  }
}
const body = async <T,>(request: Request) => ((await request.json().catch(() => ({}))) as T)

// ── Grants ──────────────────────────────────────────────────────────────────

const name = (id: string) => f.catalog.find((p) => p.id === id)?.name
const ref = (id: string) => ({ id, ...(name(id) ? { name: name(id) } : {}) })

function directory() {
  const ids = new Set([...f.catalog.map((p) => p.id), ...db.grants.flatMap((r) => (r.projects ?? []).filter((p) => p !== '*'))])
  return [...ids].sort().map(ref)
}

const grantsDoc = () => ({
  v: 1,
  revision: 7,
  updated_at: new Date().toISOString(),
  rules: isEmpty() ? [] : db.grants.map(compact),
  projects: isEmpty() ? [] : directory(),
})

/** The Broker omits empty optional fields. */
function compact(rule: GrantRule): GrantRule {
  const out: GrantRule = { id: rule.id, name: rule.name, access: rule.access, capabilities: rule.capabilities }
  if (rule.principal) out.principal = rule.principal
  if (rule.projects?.length) out.projects = rule.projects
  if (rule.s3_operations?.length) out.s3_operations = rule.s3_operations
  if (rule.s3_prefixes?.length) out.s3_prefixes = rule.s3_prefixes
  if (rule.s3_route) out.s3_route = rule.s3_route
  if (rule.managed_by) out.managed_by = rule.managed_by
  return out
}

/** Normalizes a grant body, or answers with the field the Broker would name. */
function normalize(raw: Partial<GrantRule>): GrantRule | Response {
  const list = (v?: string[]) => [...new Set((v ?? []).map((s) => s.trim()).filter(Boolean))].sort()
  const rule: GrantRule = {
    id: (raw.id ?? '').trim(),
    name: (raw.name ?? '').trim(),
    access: (raw.access ?? 'user').toLowerCase() as GrantRule['access'],
    principal: raw.principal?.trim() || undefined,
    capabilities: list(raw.capabilities),
    projects: list(raw.projects),
    s3_operations: list(raw.s3_operations),
    s3_prefixes: list(raw.s3_prefixes),
    s3_route: raw.s3_route?.trim() || undefined,
  }
  const bad = (field: string, reason: string, message: string) => fieldFail('invalid_grant', message, field, reason)
  const needsPrincipal = ['user', 'team', 'organization', 'subject'].includes(rule.access)
  if (!GRANT_ID.test(rule.id)) return bad('id', 'invalid', 'The grant id is invalid')
  if (!rule.name) return bad('name', 'required', 'The grant needs a name')
  if (rule.name.length > 256) return bad('name', 'too_long', 'The grant name is too long')
  if (rule.capabilities.length === 0) return bad('capabilities', 'required', 'The grant gives nothing')
  if (needsPrincipal && !rule.principal) return bad('principal', 'required', 'This audience needs a principal')
  if (!needsPrincipal && rule.principal) return bad('principal', 'not_allowed', 'This audience takes no principal')
  if (rule.principal?.includes('[')) return bad('principal', 'invalid_pattern', 'The principal is not a valid pattern')
  if (rule.projects!.some((p) => p !== '*' && !/^[0-9A-HJKMNP-TV-Z]{26}$/.test(p))) return bad('projects', 'invalid_project', 'A project id is invalid')
  if (rule.s3_prefixes!.some((p) => p.includes('..'))) return bad('s3_prefixes', 'invalid_prefix', 'A storage path is invalid')
  if (rule.s3_route && rule.s3_route !== 'primary' && rule.s3_route !== 'archive') return bad('s3_route', 'unknown_route', 'The storage route is not configured')
  return rule
}

function impactOf(id: string) {
  const rule = db.grants.find((g) => g.id === id)
  if (!rule) return null
  const others = db.grants.filter((g) => g.id !== id)
  const projects: Array<string | null> = allProjects(rule) ? [...directory().map((p) => p.id), null] : (rule.projects ?? [])
  const lostFor = (caller: ReturnType<typeof callerOf>) => {
    const lost = projects
      .map((project) => {
        const before = evaluate([rule], caller, project).filter((c) => c.allowed && c.capability !== 'embeddings' && c.capability !== 'rerank')
        const after = new Set(evaluate(others, caller, project).filter((c) => c.allowed).map((c) => c.capability))
        return { project: project ? ref(project) : null, capabilities: before.map((c) => c.capability).filter((c) => !after.has(c)) }
      })
      .filter((e) => e.capabilities.length > 0)
    const ai = ['embeddings', 'rerank'].filter(
      (cap) => evaluate([rule], caller, null).find((c) => c.capability === cap)?.allowed && !evaluate(others, caller, null).find((c) => c.capability === cap)?.allowed,
    )
    const global = lost.find((e) => e.project === null)
    if (ai.length && global) global.capabilities.push(...ai)
    else if (ai.length) lost.push({ project: null, capabilities: ai })
    return lost
  }
  const people = db.users.filter((u) => evaluate([rule], callerOf(u), allProjects(rule) ? null : (rule.projects ?? [])[0] ?? null).some((c) => c.allowed))
  const affected = people.map((u) => ({ principal: `user:${u.username}`, label: u.name ?? u.username, lost: lostFor(callerOf(u)) })).filter((p) => p.lost.length > 0)
  if (rule.access !== 'user') {
    const principal = rule.principal ? `${rule.access}:${rule.principal}` : rule.access
    const lost = lostFor(callerFor(principal, []).caller)
    if (lost.length) affected.push({ principal, label: rule.principal ?? rule.access, lost })
  }
  return { grant: id, affected, unaffected: people.length - affected.filter((a) => a.principal.startsWith('user:')).length }
}

// ── People ──────────────────────────────────────────────────────────────────

const adminCount = (except?: string) => db.users.filter((u) => u.username !== except && u.enabled && u.roles.includes('admin')).length

function userFrom(input: UserInput, current?: LocalUser): LocalUser | Response {
  const bad = (field: string, reason: string) => fieldFail(current ? 'user_update_failed' : 'user_create_failed', 'Could not save local user', field, reason)
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(input.username ?? '')) return bad('username', 'invalid')
  if (!input.subject) return bad('subject', 'invalid')
  if (input.kind === 'service' && input.password) return bad('password', 'not_allowed')
  if (input.kind === 'human' && (!current || input.password) && (input.password ?? '').length < 15) return bad('password', 'too_short')
  return {
    username: input.username,
    subject: input.subject,
    kind: input.kind,
    name: input.name || undefined,
    email: input.email || undefined,
    organization: input.organization || undefined,
    teams: [...new Set(input.teams ?? [])].sort(),
    roles: [...new Set(['user', ...(input.roles ?? [])])].sort(),
    enabled: input.enabled ?? true,
    password_change_required: input.kind === 'human' && (!current || !!input.password || !!input.password_change_required || current.password_change_required),
    mfa_enabled: current?.mfa_enabled ?? false,
    created_at: current?.created_at ?? new Date().toISOString(),
    updated_at: new Date().toISOString(),
  }
}

// ── Repository indexing ─────────────────────────────────────────────────────

const signatureHeader = (provider: string) =>
  ({ github: 'X-Hub-Signature-256', gitlab: 'X-Gitlab-Token', bitbucket_cloud: 'X-Hub-Signature', bitbucket_dc: 'X-Hub-Signature', gitea: 'X-Gitea-Signature' })[provider] ??
  'X-Graphit-Signature-256'

/** The secret shown once; GitLab signed webhooks also get a signing token. */
const secretOf = (repository: Repository, secret: string) => ({
  url: repository.webhook_url,
  secret,
  signature_header: repository.webhook.signature_header,
  ...(repository.provider === 'gitlab' ? { signing_token: 'whsec_c2lnbmluZy10b2tlbg==' } : {}),
})

function queueJob(repositoryId: string, kind: string, over: Partial<IndexingJob> = {}): IndexingJob {
  const now = new Date().toISOString()
  const job: IndexingJob = {
    id: `${repositoryId}-${kind}-${Date.now()}`, repository_id: repositoryId, kind, branch: null, commit: null, force: false,
    state: 'queued', attempts: 0, max_attempts: 5, trigger: 'admin', run_after: now, created_at: now, ...over,
  }
  db.jobs[repositoryId] = [job, ...(db.jobs[repositoryId] ?? [])]
  return job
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
    })
  }),

  http.post('/admin/auth/local', async ({ request }) => {
    await latency()
    const input = await body<{ username?: string; password?: string; captcha_token?: string }>(request)
    if (!input.username || !input.password) return fail(400, 'invalid_request', 'The request is invalid')
    if (input.username === 'captcha' && !input.captcha_token) {
      return fail(403, 'captcha_required', 'Local authentication requires CAPTCHA', {
        captcha: { provider: 'turnstile', site_key: '0x4AAAAAAAmock', action: 'admin-login' },
      })
    }
    const user = db.users.find((u) => u.username === input.username)
    const password = user ? (db.passwords.get(user.username) ?? f.TEST_PASSWORD) : ''
    if (!user || input.password !== password || !user.enabled) {
      return fail(401, 'local_login_failed', 'The local Broker credentials or challenge are invalid')
    }
    const step = user.password_change_required ? 'password-change' : user.mfa_enabled ? 'mfa' : null
    if (step) {
      const token = `chal-${crypto.randomUUID()}`
      challenges.set(token, { username: user.username, next: step })
      return HttpResponse.json({ status: step, challenge_token: token })
    }
    setMockUser(user.username)
    return noContent()
  }),

  http.post('/admin/auth/local/continue', async ({ request }) => {
    await latency()
    const input = await body<{ challenge_token?: string; new_password?: string; code?: string }>(request)
    const challenge = input.challenge_token ? challenges.get(input.challenge_token) : undefined
    if (!!input.new_password === !!input.code) return fail(400, 'invalid_request', 'The request is invalid')
    if (!challenge) return fail(401, 'local_login_step_failed', 'The local Broker credentials or challenge are invalid')
    challenges.delete(input.challenge_token!)
    if (challenge.next === 'password-change') {
      if (!input.new_password || input.new_password.length < 15 || input.new_password === f.TEST_PASSWORD) {
        challenges.set(input.challenge_token!, challenge)
        return fail(400, 'local_login_step_failed', 'The new password is invalid or unchanged')
      }
      const token = `chal-${crypto.randomUUID()}`
      challenges.set(token, { username: challenge.username, next: 'mfa-enrollment' })
      return HttpResponse.json({
        status: 'mfa-enrollment',
        challenge_token: token,
        secret: 'JBSWY3DPEHPK3PXP',
        otpauth_uri: `otpauth://totp/Graphit%20Broker:${challenge.username}?secret=JBSWY3DPEHPK3PXP&issuer=Graphit%20Broker`,
        qr_code_data_url: f.QR_DATA_URL,
      })
    }
    if (input.code !== f.TEST_MFA_CODE) {
      challenges.set(input.challenge_token!, challenge)
      return fail(401, 'local_login_step_failed', 'The local Broker credentials or challenge are invalid')
    }
    setMockUser(challenge.username)
    if (challenge.next === 'mfa-enrollment') return HttpResponse.json({ status: 'complete', recovery_codes: f.RECOVERY_CODES })
    return noContent()
  }),

  http.post('/admin/auth/logout', async () => {
    await latency()
    setMockUser('')
    return noContent()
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
      const caller = callerOf(signedIn()!)
      const rules = isEmpty() ? [] : db.grants
      const reached = rules.filter((r) => evaluate([r], caller, null).some((c) => c.capability === 'hub' && c.allowed) || ((r.projects ?? []).length > 0 && evaluate([r], caller, r.projects![0]!).some((c) => c.capability === 'hub' && c.allowed)))
      const ids = new Set(reached.flatMap((r) => (r.projects ?? []).filter((p) => p !== '*')))
      const items = [...ids].sort().map((id) => ({
        ...ref(id),
        capabilities: [...new Set(reached.filter((r) => r.projects?.includes(id)).flatMap((r) => r.capabilities))].sort(),
        allowed: evaluate(rules, caller, id).filter((c) => c.allowed).map((c) => c.capability),
      }))
      return HttpResponse.json({ projects: items, all_projects: reached.some(allProjects), authorization_revision: 7, provider_command: f.PROVIDER_COMMAND })
    }),
  ),

  http.get(`${API}/grants`, admin('grants.read', () => HttpResponse.json(grantsDoc()))),

  http.post(
    `${API}/grants`,
    admin('grants.write', async (request) => {
      const rule = normalize(await body<Partial<GrantRule>>(request))
      if (rule instanceof Response) return rule
      if (db.grants.some((g) => g.id === rule.id)) return fieldFail('grant_write_failed', 'Resource grant write failed', 'id', 'taken')
      db.grants.push(rule)
      return HttpResponse.json(grantsDoc(), { status: 201 })
    }),
  ),

  http.put(
    `${API}/grants/:id`,
    admin('grants.write', async (request, { id }) => {
      const rule = normalize({ ...(await body<Partial<GrantRule>>(request)), id })
      if (rule instanceof Response) return rule
      const index = db.grants.findIndex((g) => g.id === id)
      if (index < 0) return fieldFail('grant_write_failed', 'Resource grant write failed', 'id', 'not_found')
      db.grants[index] = rule
      return HttpResponse.json(grantsDoc())
    }),
  ),

  http.delete(
    `${API}/grants/:id`,
    admin('grants.write', (_request, { id }) => {
      if (!db.grants.some((g) => g.id === id)) return fieldFail('grant_write_failed', 'Resource grant write failed', 'id', 'not_found')
      db.grants = db.grants.filter((g) => g.id !== id)
      return HttpResponse.json(grantsDoc())
    }),
  ),

  http.get(
    `${API}/grants/:id/impact`,
    admin('grants.read', (_request, { id }) => {
      const impact = impactOf(id!)
      return impact ? HttpResponse.json(impact) : fail(404, 'grant_not_found', 'Resource grant not found')
    }),
  ),

  http.get(
    `${API}/access`,
    admin('grants.read', (request) => {
      const url = new URL(request.url)
      const principal = url.searchParams.get('principal') ?? ''
      const project = url.searchParams.get('project')
      if (!principal) return fieldFail('invalid_request', 'A principal is required', 'principal', 'required')
      const { caller, user } = callerFor(principal, db.users)
      return HttpResponse.json({
        principal,
        project: project ? ref(project) : null,
        known: !!user,
        enabled: user?.enabled ?? true,
        capabilities: evaluate(isEmpty() ? [] : db.grants, caller, project),
      })
    }),
  ),

  http.get(`${API}/local-users`, admin('users.read', () => HttpResponse.json({ users: isEmpty() ? [] : db.users }))),

  http.post(
    `${API}/local-users`,
    admin('users.write', async (request) => {
      const input = await body<UserInput>(request)
      const user = userFrom({ ...input, kind: input.kind ?? 'human' })
      if (user instanceof Response) return user
      if (db.users.some((u) => u.username === user.username)) return fieldFail('user_create_failed', 'Could not create local user', 'username', 'taken')
      db.users.push(user)
      if (input.password) db.passwords.set(user.username, input.password)
      return new HttpResponse(null, { status: 201 })
    }),
  ),

  http.put(
    `${API}/local-users/:username`,
    admin('users.write', async (request, { username }) => {
      const index = db.users.findIndex((u) => u.username === username)
      if (index < 0) return fieldFail('user_update_failed', 'Could not update local user', 'username', 'not_found')
      const current = db.users[index]!
      const input = await body<UserInput>(request)
      const user = userFrom(input, current)
      if (user instanceof Response) return user
      const losesAdmin = current.roles.includes('admin') && (!user.enabled || !user.roles.includes('admin'))
      if (losesAdmin && adminCount(current.username) === 0) {
        return fieldFail('user_update_failed', 'Could not update local user', user.enabled ? 'roles' : 'enabled', 'last_admin')
      }
      db.users[index] = user
      if (input.password) db.passwords.set(user.username, input.password)
      return noContent()
    }),
  ),

  http.delete(
    `${API}/local-users/:username`,
    admin('users.write', (_request, { username }) => {
      const user = db.users.find((u) => u.username === username)
      if (!user) return fieldFail('user_delete_failed', 'Could not delete local user', 'username', 'not_found')
      if (user.roles.includes('admin') && adminCount(user.username) === 0) return fieldFail('user_delete_failed', 'Could not delete local user', 'username', 'last_admin')
      db.users = db.users.filter((u) => u !== user)
      return noContent()
    }),
  ),

  http.post(
    `${API}/local-users/:username/mfa/reset`,
    admin('users.write', (_request, { username }) => {
      const user = db.users.find((u) => u.username === username)
      if (!user || user.kind !== 'human') return fail(400, 'mfa_reset_failed', 'Could not reset local MFA')
      user.mfa_enabled = false
      return noContent()
    }),
  ),

  http.get(
    `${API}/local-users/:username/credentials`,
    admin('users.read', (_request, { username }) => {
      const user = db.users.find((u) => u.username === username)
      if (!user || user.kind !== 'service') return fail(404, 'service_identity_not_found', 'Service identity does not exist')
      return HttpResponse.json({ credentials: db.credentials.filter((c) => c.client_id === username || username === 'ci-bot') })
    }),
  ),

  http.post(
    `${API}/local-users/:username/credentials`,
    admin('users.write', async (request, { username }) => {
      const user = db.users.find((u) => u.username === username)
      if (!user || user.kind !== 'service') return fieldFail('service_identity_not_found', 'Service identity does not exist', 'username', 'not_found', 404)
      if (!user.enabled) return fieldFail('credential_create_failed', 'Could not create service credential', 'username', 'disabled')
      const input = await body<{ expires_in?: number; scopes?: string[]; client_id?: string }>(request)
      const seconds = input.expires_in || 90 * 86400
      if (seconds < 3600 || seconds > 365 * 86400) return fieldFail('invalid_credential', 'Invalid service credential request', 'expires_in', 'out_of_range')
      const id = crypto.randomUUID().replaceAll('-', '').slice(0, 16)
      const expires_at = new Date(Date.now() + seconds * 1000).toISOString()
      const scopes = [...new Set(input.scopes ?? [])].sort()
      db.credentials.push({ id, client_id: input.client_id || user.username, scopes, created_at: new Date().toISOString(), expires_at })
      return HttpResponse.json({ id, token: `gb_sc_${crypto.randomUUID().replaceAll('-', '')}`, token_type: 'Bearer', expires_at, scopes }, { status: 201 })
    }),
  ),

  http.delete(
    `${API}/local-users/:username/credentials/:id`,
    admin('users.write', (_request, { id }) => {
      const credential = db.credentials.find((c) => c.id === id && !c.revoked_at)
      if (!credential) return fail(400, 'credential_revoke_failed', 'Could not revoke service credential')
      credential.revoked_at = new Date().toISOString()
      return noContent()
    }),
  ),

  http.get(`${API}/roles`, admin('roles.read', () => HttpResponse.json({ roles: db.roles, actions: f.ALL_PERMISSIONS }))),

  http.put(
    `${API}/roles/:name`,
    admin('roles.write', async (request, { name: role }) => {
      if (role === 'admin' || role === 'user') return fieldFail('invalid_role', 'Invalid system role definition', 'name', 'builtin')
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(role!)) return fieldFail('invalid_role', 'Invalid system role definition', 'name', 'invalid')
      const { permissions = [] } = await body<{ permissions?: string[] }>(request)
      if (permissions.length === 0) return fieldFail('invalid_role', 'Invalid system role definition', 'permissions', 'required')
      if (permissions.some((p) => !f.ALL_PERMISSIONS.includes(p))) return fieldFail('invalid_role', 'Invalid system role definition', 'permissions', 'invalid')
      db.roles = [...db.roles.filter((r) => r.name !== role), { name: role!, permissions: [...new Set(permissions)].sort() }].sort((a, b) => a.name.localeCompare(b.name))
      return noContent()
    }),
  ),

  http.delete(
    `${API}/roles/:name`,
    admin('roles.write', (_request, { name: role }) => {
      if (role === 'admin' || role === 'user') return fieldFail('role_delete_failed', 'Could not delete system role', 'name', 'builtin')
      if (!db.roles.some((r) => r.name === role)) return fieldFail('role_delete_failed', 'Could not delete system role', 'name', 'not_found')
      db.roles = db.roles.filter((r) => r.name !== role)
      db.assignments = db.assignments.filter((a) => a.role !== role)
      return noContent()
    }),
  ),

  http.get(
    `${API}/role-assignments`,
    admin('roles.read', () => HttpResponse.json({ bootstrap_only: db.assignments.length === 0, assignments: db.assignments })),
  ),

  http.post(
    `${API}/role-assignments`,
    admin('roles.write', async (request) => {
      const { subject = '', role = '' } = await body<{ subject?: string; role?: string }>(request)
      if (!subject.trim()) return fieldFail('assignment_failed', 'System role assignment failed', 'subject', 'invalid')
      if (!db.roles.some((r) => r.name === role)) return fieldFail('assignment_failed', 'System role assignment failed', 'role', 'not_found')
      if (!db.assignments.some((a) => a.subject === subject && a.role === role)) db.assignments.push({ subject, role, created_at: new Date().toISOString() })
      const user = db.users.find((u) => `local|${u.subject}` === subject)
      if (user && !user.roles.includes(role)) user.roles = [...user.roles, role].sort()
      return noContent()
    }),
  ),

  http.delete(
    `${API}/role-assignments`,
    admin('roles.write', async (request) => {
      const { subject = '', role = '' } = await body<{ subject?: string; role?: string }>(request)
      if (role === 'admin' && db.assignments.filter((a) => a.role === 'admin' && a.subject !== subject).length === 0) {
        return fieldFail('assignment_failed', 'System role assignment failed', 'subject', 'last_admin')
      }
      db.assignments = db.assignments.filter((a) => !(a.subject === subject && a.role === role))
      const user = db.users.find((u) => `local|${u.subject}` === subject)
      if (user) user.roles = user.roles.filter((r) => r !== role)
      return noContent()
    }),
  ),

  http.get(`${API}/status`, admin('configuration.read', () => HttpResponse.json(f.status()))),
  http.get(`${API}/config`, admin('configuration.read', () => HttpResponse.json({ source: 'deployment', restart_required: true, yaml: f.CONFIG_YAML }))),

  http.get(`${API}/agent-instructions`, admin('configuration.read', () => HttpResponse.json(isEmpty() ? { templates: {} } : db.instructions))),
  http.put(
    `${API}/agent-instructions`,
    admin('configuration.read', async (request) => {
      if (!signedIn()!.roles.includes('admin')) return fail(403, 'instructions_forbidden', 'access denied')
      const doc = await body<typeof db.instructions>(request)
      const bad = Object.keys(doc.templates ?? {}).find((p) => !p.endsWith('.md') || p.startsWith('defaults/') || p.split('/').some((s) => !s || s === '..'))
      if (bad) return fail(400, 'invalid_instruction_template', 'invalid instruction template path')
      if (Object.values(doc.templates).some((d) => d.enabled && d.markdown.includes('{%') && !d.markdown.includes('%}'))) {
        return fail(400, 'invalid_instruction_syntax', 'invalid instruction template syntax')
      }
      db.instructions = doc
      return HttpResponse.json(doc)
    }),
  ),

  http.get(`${API}/usage`, admin('configuration.read', (request) => {
    const days = Number(new URL(request.url).searchParams.get('days') ?? 30)
    if (!Number.isInteger(days) || days < 1 || days > 366) return fail(400, 'invalid_query', 'days must be a number from 1 to 366')
    const summary = f.usage(days)
    return HttpResponse.json(isEmpty() ? { ...summary, totals: { installations: 0, active_installations: 0, projects: 0, people: 0, events: 0 }, daily: [], installations: [], projects: [], people: [], events: [] } : summary)
  })),
  http.get(`${API}/usage/settings`, admin('configuration.read', () => HttpResponse.json(db.usageSettings))),
  http.put(
    `${API}/usage/settings`,
    admin('configuration.read', async (request) => {
      if (!signedIn()!.roles.includes('admin')) return fail(403, 'usage_settings_forbidden', 'access denied')
      const doc = await body<typeof db.usageSettings>(request)
      if (!Number.isInteger(doc.retention_days) || doc.retention_days < 1 || doc.retention_days > 3650) return fail(400, 'invalid_usage_retention', 'keep usage between 1 and 3650 days')
      db.usageSettings = doc
      return HttpResponse.json(doc)
    }),
  ),

  http.get(`${API}/required-artifacts`, admin('configuration.read', () => HttpResponse.json(isEmpty() ? { artifacts: [] } : db.requiredArtifacts))),
  http.put(
    `${API}/required-artifacts`,
    admin('configuration.read', async (request) => {
      if (!signedIn()!.roles.includes('admin')) return fail(403, 'required_artifacts_forbidden', 'access denied')
      const doc = await body<typeof db.requiredArtifacts>(request)
      if (!Array.isArray(doc.artifacts)) return fail(400, 'invalid_json', 'the request body is not valid')
      if (doc.artifacts.length > MAX_ENTRIES) return fail(400, 'too_many_required_artifacts', `at most ${MAX_ENTRIES} required artifacts are allowed`)
      const bad = problems(doc.artifacts).findIndex(hasProblems)
      if (bad >= 0) return fail(400, 'invalid_required_artifact', `artifact ${bad + 1}: invalid entry`)
      db.requiredArtifacts = doc
      return HttpResponse.json(doc)
    }),
  ),

  // ── Repository indexing ─────────────────────────────────────────────────────
  http.get(`${API}/repositories`, admin('repositories.read', () => HttpResponse.json({ repositories: isEmpty() ? [] : db.repositories }))),
  http.post(
    `${API}/repositories`,
    admin('repositories.write', async (request) => {
      const { name = '', url = '', provider, api_url, api_token, options } = await body<Partial<RepositoryInput>>(request)
      if (!/^((ssh:\/\/)?[\w.-]+@[\w.-]+[:/]|https:\/\/[\w.-]+(:\d+)?\/)/.test(url))
        return fieldFail('invalid_repository', 'This is not a valid SSH or HTTPS repository URL', 'url', 'unsupported_scheme')
      if (db.repositories.some((r) => r.url === url)) return fieldFail('invalid_repository', 'This repository is already registered', 'url', 'taken')
      const id = `01JREPO${String(db.repositories.length + 1).padStart(19, '0')}`
      const host = url.startsWith('https://') ? url.slice(8).split(/[:/]/)[0] : url.replace(/^ssh:\/\//, '').split('@')[1].split(/[:/]/)[0]
      const detected = provider ?? (host === 'github.com' ? 'github' : host === 'gitlab.com' ? 'gitlab' : host === 'bitbucket.org' ? 'bitbucket_cloud' : 'generic')
      const token = api_token ? 'repository' : db.apiTokens.some((t) => t.host === host) ? 'host' : 'none'
      const managed = detected !== 'generic' && token !== 'none'
      const repository: Repository = {
        id,
        name,
        url,
        host,
        provider: detected,
        status: 'awaiting_confirmation',
        project: null,
        default_branch: 'main',
        branches: { include: [], exclude: [], max: 100 },
        options: options ?? { submodules: false, partial_clone: false },
        deleting_since: null,
        webhook_url: `https://broker.example.com/v1/indexing/webhooks/${id}`,
        webhook: {
          state: managed ? 'active' : 'manual',
          hook_id: managed ? '90210' : null,
          error: null,
          token,
          api_url: detected === 'generic' ? null : (api_url ?? `https://api.${host}`),
          api_url_override: api_url ?? null,
          signature_header: signatureHeader(detected),
          previous_secret_expires_at: null,
        },
        probe: {
          id: `${id}-probe`, repository_id: id, kind: 'probe', state: 'succeeded', force: false, attempts: 1, max_attempts: 5,
          trigger: 'registration', run_after: new Date().toISOString(), created_at: new Date().toISOString(),
          result: { default_branch: 'main', marker: f.PROBED_MARKER },
        },
        created_at: new Date().toISOString(),
        updated_at: new Date().toISOString(),
      }
      db.repositories.push(repository)
      db.branches[id] = []
      db.jobs[id] = [repository.probe!]
      return HttpResponse.json({ repository, webhook: secretOf(repository, 'whsec-shown-once') }, { status: 201 })
    }),
  ),
  http.get(
    `${API}/repositories/:id`,
    admin('repositories.read', (_request, { id }) => {
      const repository = db.repositories.find((r) => r.id === id)
      if (!repository) return fail(404, 'repository_not_found', 'no such repository')
      return HttpResponse.json({ repository, branches: db.branches[id] ?? [], jobs: db.jobs[id] ?? [] })
    }),
  ),
  http.put(
    `${API}/repositories/:id`,
    admin('repositories.write', async (request, { id }) => {
      const repository = db.repositories.find((r) => r.id === id)
      if (!repository) return fail(404, 'repository_not_found', 'no such repository')
      const input = await body<RepositoryUpdate>(request)
      if (input.name !== undefined) {
        if (!input.name.trim()) return fieldFail('invalid_repository', 'The name is required', 'name', 'required')
        repository.name = input.name
      }
      if (input.branches) {
        if (JSON.stringify(input.branches) !== JSON.stringify(repository.branches)) queueJob(id, 'scan')
        repository.branches = input.branches
      }
      if (input.options) {
        // Submodules change what a snapshot holds: every indexed branch is rebuilt.
        if (input.options.submodules !== repository.options.submodules) {
          for (const branch of db.branches[id] ?? []) if (branch.status === 'indexed') queueJob(id, 'index')
        }
        repository.options = input.options
      }
      if (input.enabled !== undefined) repository.status = input.enabled ? (repository.project ? 'active' : 'awaiting_confirmation') : 'disabled'
      if (input.api_url !== undefined) {
        repository.webhook.api_url_override = input.api_url || null
        repository.webhook.api_url = input.api_url || (repository.provider === 'generic' ? null : `https://api.${repository.host}`)
      }
      repository.updated_at = new Date().toISOString()
      return HttpResponse.json({ repository })
    }),
  ),
  http.delete(
    `${API}/repositories/:id`,
    admin('repositories.write', (request, { id }) => {
      const repository = db.repositories.find((r) => r.id === id)
      if (!repository) return fail(404, 'repository_not_found', 'no such repository')
      const webhook =
        repository.webhook.state !== 'active'
          ? { state: 'manual', error: null }
          : repository.provider === 'gitlab'
            ? { state: 'delete_failed', error: 'GitLab answered 403: the token cannot delete hooks' }
            : { state: 'deleted', error: null }
      const retire = new URL(request.url).searchParams.get('retire') === 'true'
      const published = (db.branches[id] ?? []).filter((b) => b.ast_version || b.knowledge_version)
      if (retire && repository.project && repository.status !== 'deleting' && published.length > 0) {
        // Every branch is retired first; the repository goes once their payloads are purged.
        Object.assign(repository, { status: 'deleting', deleting_since: new Date().toISOString() })
        repository.webhook = { ...repository.webhook, state: 'manual', hook_id: null }
        for (const _ of published) queueJob(id, 'retire')
        return HttpResponse.json({ state: 'retiring', webhook }, { status: 202 })
      }
      db.repositories = db.repositories.filter((r) => r.id !== id)
      return HttpResponse.json({ state: 'deleted', webhook })
    }),
  ),
  http.post(
    `${API}/repositories/:id/webhook`,
    admin('repositories.write', (_request, { id }) => {
      const repository = db.repositories.find((r) => r.id === id)
      if (!repository) return fail(404, 'repository_not_found', 'no such repository')
      repository.webhook =
        repository.webhook.token === 'none'
          ? { ...repository.webhook, state: 'failed', error: `No provider API token for ${repository.host}` }
          : { ...repository.webhook, state: 'active', hook_id: '77', error: null }
      return HttpResponse.json({ webhook: repository.webhook })
    }),
  ),
  http.put(
    `${API}/repositories/:id/api-token`,
    admin('repositories.write', async (request, { id }) => {
      const repository = db.repositories.find((r) => r.id === id)
      if (!repository) return fail(404, 'repository_not_found', 'no such repository')
      const { token = '' } = await body<{ token?: string }>(request)
      if (!token.trim()) return fieldFail('invalid_api_token', 'The token is required', 'token', 'required')
      repository.webhook.token = 'repository'
      return noContent()
    }),
  ),
  http.delete(
    `${API}/repositories/:id/api-token`,
    admin('repositories.write', (_request, { id }) => {
      const repository = db.repositories.find((r) => r.id === id)
      if (!repository) return fail(404, 'repository_not_found', 'no such repository')
      repository.webhook.token = db.apiTokens.some((t) => t.host === repository.host) ? 'host' : 'none'
      return noContent()
    }),
  ),
  http.put(
    `${API}/repositories/:id/project`,
    admin('repositories.write', async (request, { id }) => {
      const repository = db.repositories.find((r) => r.id === id)
      if (!repository) return fail(404, 'repository_not_found', 'no such repository')
      const project = await body<{ id: string; name: string }>(request)
      Object.assign(repository, { project, status: 'active' })
      db.grants = db.grants.filter((g) => g.id !== `indexing-${id.toLowerCase()}`)
      db.grants.push({
        id: `indexing-${id.toLowerCase()}`, name: `Indexing ${project.name}`, access: 'subject', principal: 'local|graphit-indexer',
        capabilities: ['embeddings', 'hub', 'rerank', 's3'], projects: [project.id], s3_operations: ['publish', 'read', 'write'],
        managed_by: `repository:${id}`,
      })
      db.jobs[id] = [{ ...repository.probe!, id: `${id}-scan`, kind: 'scan', state: 'queued', result: null }, ...(db.jobs[id] ?? [])]
      return HttpResponse.json({ repository })
    }),
  ),
  http.post(
    `${API}/repositories/:id/webhook-secret`,
    admin('repositories.write', (_request, { id }) => {
      const repository = db.repositories.find((r) => r.id === id)
      if (!repository) return fail(404, 'repository_not_found', 'no such repository')
      repository.webhook.previous_secret_expires_at = new Date(Date.now() + 86_400_000).toISOString()
      return HttpResponse.json(secretOf(repository, 'whsec-rotated'))
    }),
  ),
  ...['probe', 'scan'].map((kind) =>
    http.post(
      `${API}/repositories/:id/${kind}`,
      admin('repositories.write', (_request, { id }) => HttpResponse.json({ job: queueJob(id, kind) }, { status: 202 })),
    ),
  ),
  ...['reindex', 'prune'].map((action) =>
    http.post(
      `${API}/repositories/:id/branches/:hash/${action}`,
      admin('repositories.write', (_request, { id, hash }) => {
        const branch = (db.branches[id] ?? []).find((b) => b.hash === hash)
        if (!branch) return fail(404, 'branch_not_found', 'no such branch')
        const job = queueJob(id, action === 'prune' ? 'prune' : 'index', { branch: branch.name, commit: action === 'prune' ? null : branch.head_sha })
        return HttpResponse.json({ job }, { status: 202 })
      }),
    ),
  ),
  http.post(
    `${API}/indexing/jobs/:id/retry`,
    admin('repositories.write', (_request, { id }) => {
      const found = Object.values(db.jobs).flat().find((j) => j.id === id)
      if (!found) return fail(404, 'job_not_found', 'no such job')
      const queued = { ...found, id: `${id}-retry`, state: 'queued', trigger: 'retry' }
      db.jobs[found.repository_id] = [queued, ...(db.jobs[found.repository_id] ?? [])]
      return HttpResponse.json({ job: queued }, { status: 202 })
    }),
  ),
  http.get(
    `${API}/mesh`,
    admin('projects.read', (request) => {
      const params = new URL(request.url).searchParams
      const version = params.get('version') ?? 'default'
      if (version !== 'default' && version !== 'all') return fail(400, 'invalid_query', 'invalid query')
      if (isEmpty()) return HttpResponse.json({ format: 'graphit.mesh.graph/v2', scope: 'broker', systems: [], edges: [] })
      return HttpResponse.json(meshFor(meshReadable(), version, params.get('at')))
    }),
  ),
  http.get(
    `${API}/mesh/projects/:id`,
    admin('projects.read', (request, { id }) => {
      const readable = meshReadable()
      if (!readable(id)) return fail(403, 'admin_forbidden', 'Administrative access denied')
      const params = new URL(request.url).searchParams
      const detail = meshSystem(id, params.get('version'), readable, params.get('at'))
      return detail ? HttpResponse.json(detail) : fail(404, 'mesh_system_not_found', 'no such system in the mesh')
    }),
  ),
  http.get(
    `${API}/mesh/projects/:id/history`,
    admin('projects.read', (request, { id }) => {
      if (!meshReadable()(id)) return fail(403, 'admin_forbidden', 'Administrative access denied')
      const params = new URL(request.url).searchParams
      const history = meshHistoryOf(id, params.get('version'), params.has('before') ? Number(params.get('before')) : null)
      return history ? HttpResponse.json(history) : fail(404, 'mesh_system_not_found', 'no such system in the mesh')
    }),
  ),
  http.get(
    `${API}/mesh/projects/:id/compare`,
    admin('projects.read', (request, { id }) => {
      if (!meshReadable()(id)) return fail(403, 'admin_forbidden', 'Administrative access denied')
      const params = new URL(request.url).searchParams
      const comparison = meshCompareOf(id, params.get('version'), params.has('from') ? Number(params.get('from')) : null)
      return comparison ? HttpResponse.json(comparison) : fail(404, 'mesh_revision_not_found', 'no such revision of this system')
    }),
  ),
  http.get(
    `${API}/mesh/search`,
    admin('projects.read', (request) => HttpResponse.json(meshSearchOf(new URL(request.url).searchParams.get('q') ?? '', meshReadable()))),
  ),
  http.get(
    `${API}/indexing/workers`,
    admin('repositories.read', () => HttpResponse.json(isEmpty() ? { workers: [], queue: { ...f.workers.queue, queued: 0, leased: 0, failed_24h: 0 } } : f.workers)),
  ),
  http.get(
    `${API}/indexing/api-tokens`,
    admin('repositories.read', () => HttpResponse.json({ tokens: isEmpty() ? [] : db.apiTokens, allowed_hosts: f.apiTokens.allowed_hosts })),
  ),
  http.put(
    `${API}/indexing/api-tokens/:host`,
    admin('repositories.write', async (request, { host }) => {
      const { token = '', api_url } = await body<{ token?: string; api_url?: string }>(request)
      if (!f.apiTokens.allowed_hosts.includes(host)) return fieldFail('invalid_api_token', 'This host is not in indexing.allowed_hosts', 'host', 'host_not_allowed')
      if (!token.trim()) return fieldFail('invalid_api_token', 'The token is required', 'token', 'required')
      const now = new Date().toISOString()
      const current = db.apiTokens.find((t) => t.host === host)
      if (current) Object.assign(current, { api_url: api_url ?? null, updated_at: now })
      else db.apiTokens.push({ host, api_url: api_url ?? null, created_by: `local|${signedIn()?.subject ?? ''}`, created_at: now, updated_at: now })
      for (const r of db.repositories) if (r.host === host && r.webhook.token === 'none') r.webhook.token = 'host'
      return noContent()
    }),
  ),
  http.delete(
    `${API}/indexing/api-tokens/:host`,
    admin('repositories.write', (_request, { host }) => {
      db.apiTokens = db.apiTokens.filter((t) => t.host !== host)
      for (const r of db.repositories) if (r.host === host && r.webhook.token === 'host') r.webhook.token = 'none'
      return noContent()
    }),
  ),
]
