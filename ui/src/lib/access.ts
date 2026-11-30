import type { GrantRule, LocalUser } from '@/api/schemas'

/*
 * Access model for the admin UI: presets that bundle what Graphit needs, and a client-side
 * evaluation of "what can X do on project Y" that follows the Broker's rules
 * (crates/broker-control/src/resource_policy.rs, control.rs, docs/authorization.md):
 *   - grants only add access; there are no deny rules;
 *   - project-module and presence capabilities match the principal with globs;
 *     hub, s3*, embeddings and rerank match it exactly;
 *   - a rule covers a project when `projects` is empty, contains "*", or contains the id;
 *   - embeddings and rerank ignore the project;
 *   - anonymous callers never get modules, presence or storage.
 * PROPOSED: the Broker has no admin endpoint for this evaluation yet.
 */

export const MODULES = ['task', 'memory', 'knowledge', 'ast'] as const
export const S3_OPS = ['read', 'write', 'publish', 'delete'] as const
export type S3Op = (typeof S3_OPS)[number]

export const MODULE_READ = MODULES.map((m) => `${m}:read`)
export const MODULE_WRITE = MODULES.map((m) => `${m}:write`)
export const AI_CAPS = ['embeddings', 'rerank']

/** Every capability string the Broker checks, for the Advanced editor. */
export const CAPABILITY_GROUPS: Array<{ id: string; caps: string[] }> = [
  { id: 'hub', caps: ['hub'] },
  { id: 'storage', caps: ['s3', 's3:read', 's3:write', 's3:publish', 's3:delete'] },
  { id: 'modules', caps: [...MODULE_READ, ...MODULE_WRITE] },
  { id: 'presence', caps: ['presence:read', 'presence:publish'] },
  { id: 'ai', caps: AI_CAPS },
]

export type PresetId = 'read' | 'contribute' | 'maintain'
export const PRESETS: Record<PresetId, { capabilities: string[]; s3_operations: S3Op[] }> = {
  read: {
    capabilities: ['hub', 's3', ...MODULE_READ, 'presence:read'],
    s3_operations: ['read'],
  },
  contribute: {
    capabilities: ['hub', 's3', ...MODULE_READ, ...MODULE_WRITE, 'presence:read', 'presence:publish'],
    s3_operations: ['read', 'write'],
  },
  maintain: {
    capabilities: ['hub', 's3', ...MODULE_READ, ...MODULE_WRITE, 'presence:read', 'presence:publish'],
    s3_operations: ['read', 'write', 'publish', 'delete'],
  },
}

export function presetGrant(preset: PresetId, ai: boolean): { capabilities: string[]; s3_operations: S3Op[] } {
  const base = PRESETS[preset]
  return { capabilities: sorted([...base.capabilities, ...(ai ? AI_CAPS : [])]), s3_operations: [...base.s3_operations] }
}

const sorted = (values: string[]) => [...new Set(values)].sort()
const same = (a: string[], b: string[]) => sorted(a).join('|') === sorted(b).join('|')

/** Which preset a stored rule corresponds to, or "custom"; plus whether it carries AI. */
export function detectPreset(rule: Pick<GrantRule, 'capabilities' | 's3_operations' | 's3_prefixes' | 's3_route'>): {
  preset: PresetId | 'custom' | 'ai-only'
  ai: boolean
} {
  const caps = rule.capabilities
  const ai = AI_CAPS.every((c) => caps.includes(c))
  const rest = caps.filter((c) => !AI_CAPS.includes(c))
  if (ai && rest.length === 0) return { preset: 'ai-only', ai }
  if (rule.s3_prefixes?.length || rule.s3_route) return { preset: 'custom', ai }
  for (const id of ['read', 'contribute', 'maintain'] as PresetId[]) {
    const p = PRESETS[id]
    if (same(rest, p.capabilities) && same(rule.s3_operations ?? [], p.s3_operations)) return { preset: id, ai }
  }
  return { preset: 'custom', ai }
}

// ── Matching ────────────────────────────────────────────────────────────────

/** Glob: `*` and `?` stay within one `:`/`/`/`.` segment, `**` crosses segments. */
export function globMatch(pattern: string, value: string): boolean {
  let re = ''
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i]!
    if (c === '*' && pattern[i + 1] === '*') {
      re += '.*'
      i++
    } else if (c === '*') re += '[^:/.]*'
    else if (c === '?') re += '[^:/.]'
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&')
  }
  return new RegExp(`^${re}$`).test(value)
}

export type Caller = {
  anonymous: boolean
  username?: string
  subject?: string
  issuer?: string
  organization?: string
  teams: string[]
}

export function callerFromUser(user: LocalUser): Caller {
  return { anonymous: false, username: user.username, subject: user.subject, issuer: 'local', organization: user.organization, teams: user.teams ?? [] }
}

/** A member of a team we know nothing else about. */
export function callerFromTeam(team: string): Caller {
  return { anonymous: false, teams: [team] }
}

function principalMatches(rule: GrantRule, caller: Caller, glob: boolean): boolean {
  const eq = (pattern: string | undefined, value: string | undefined) =>
    !!pattern && !!value && (glob ? globMatch(pattern, value) : pattern === value)
  switch (rule.access) {
    case 'global':
      return true
    case 'anonymous':
      return caller.anonymous
    case 'authenticated':
      return !caller.anonymous
    case 'user':
      return eq(rule.principal, caller.username)
    case 'team':
      return caller.teams.some((team) => eq(rule.principal, team))
    case 'organization':
      return eq(rule.principal, caller.organization)
    case 'subject':
      return eq(rule.principal, caller.subject) || (!!caller.issuer && eq(rule.principal, `${caller.issuer}|${caller.subject}`))
  }
}

export function coversProject(rule: Pick<GrantRule, 'projects'>, project: string): boolean {
  const list = rule.projects ?? []
  return list.length === 0 || list.includes('*') || list.includes(project)
}

export function allProjects(rule: Pick<GrantRule, 'projects'>): boolean {
  const list = rule.projects ?? []
  return list.length === 0 || list.includes('*')
}

const hasCap = (rule: GrantRule, cap: string) => rule.capabilities.some((pattern) => globMatch(pattern, cap))

/** `user:<username>`, `team:<name>` or `authenticated`. */
export type Who = string

export function callerFor(who: Who, users: LocalUser[]): Caller | null {
  if (who === 'authenticated') return { anonymous: false, teams: [] }
  if (who === 'anonymous') return { anonymous: true, teams: [] }
  const [kind, ...rest] = who.split(':')
  const value = rest.join(':')
  if (kind === 'team') return callerFromTeam(value)
  const user = users.find((u) => u.username === value)
  return user ? callerFromUser(user) : null
}

// ── Rights ──────────────────────────────────────────────────────────────────

/** The atomic rights a person can hold on a project, in the order the UI lists them. */
export const RIGHTS = [
  'hub',
  'storage:read',
  'storage:write',
  'storage:publish',
  'storage:delete',
  'modules:read',
  'modules:write',
  'presence:read',
  'presence:publish',
  'ai',
] as const
export type Right = (typeof RIGHTS)[number]

function grantsRight(rule: GrantRule, caller: Caller, project: string, right: Right): boolean {
  const exact = principalMatches(rule, caller, false)
  const glob = principalMatches(rule, caller, true)
  switch (right) {
    case 'hub':
      return exact && coversProject(rule, project) && hasCap(rule, 'hub')
    case 'modules:read':
    case 'modules:write': {
      const action = right.split(':')[1]
      return !caller.anonymous && glob && coversProject(rule, project) && MODULES.every((m) => hasCap(rule, `${m}:${action}`))
    }
    case 'presence:read':
    case 'presence:publish':
      return !caller.anonymous && glob && coversProject(rule, project) && hasCap(rule, right)
    case 'ai':
      return exact && AI_CAPS.some((c) => hasCap(rule, c))
    default: {
      const op = right.split(':')[1] as S3Op
      if (caller.anonymous || !exact || !coversProject(rule, project)) return false
      const ops = rule.s3_operations ?? []
      const opAllowed = ops.length === 0 || ops.some((pattern) => globMatch(pattern, op))
      return (hasCap(rule, 's3') && opAllowed) || hasCap(rule, `s3:${op}`)
    }
  }
}

export type Evaluation = Array<{ right: Right; grants: GrantRule[] }>

/** "What can X do on project Y": every right, with the grants that give it (empty = denied). */
export function evaluate(rules: GrantRule[], caller: Caller, project: string): Evaluation {
  return RIGHTS.map((right) => ({ right, grants: rules.filter((rule) => grantsRight(rule, caller, project, right)) }))
}

/** Rights a project-scoped capability list implies (GET projects returns raw strings). */
export function rightsFromCapabilities(capabilities: string[]): Right[] {
  const has = (cap: string) => capabilities.some((pattern) => globMatch(pattern, cap))
  const rights: Right[] = []
  if (has('hub')) rights.push('hub')
  if (has('s3') || has('s3:read')) rights.push('storage:read')
  if (MODULES.every((m) => has(`${m}:read`))) rights.push('modules:read')
  if (MODULES.every((m) => has(`${m}:write`))) rights.push('modules:write')
  if (has('presence:read')) rights.push('presence:read')
  if (has('presence:publish')) rights.push('presence:publish')
  if (AI_CAPS.some(has)) rights.push('ai')
  return rights
}

// ── Removal impact ──────────────────────────────────────────────────────────

export type RemovalImpact = {
  /** People and services the grant reaches (empty for team/org rules with no known members). */
  people: LocalUser[]
  /** Per project ("*" = every project): rights lost that no other grant still gives. */
  lost: Array<{ project: string; rights: Right[] }>
}

/** The caller that best represents a rule's audience, for re-evaluating without the rule. */
export function audienceCaller(rule: GrantRule, users: LocalUser[]): Caller {
  const user = users.find((u) => u.username === rule.principal)
  if (rule.access === 'user' && user) return callerFromUser(user)
  if (rule.access === 'user') return { anonymous: false, username: rule.principal, teams: [] }
  if (rule.access === 'team') return callerFromTeam(rule.principal ?? '')
  if (rule.access === 'organization') return { anonymous: false, organization: rule.principal, teams: [] }
  if (rule.access === 'subject') return { anonymous: false, subject: rule.principal, teams: [] }
  return { anonymous: rule.access === 'anonymous', teams: [] }
}

export function removalImpact(rule: GrantRule, rules: GrantRule[], users: LocalUser[], projectIds: string[]): RemovalImpact {
  const people = users.filter((u) => principalMatches(rule, callerFromUser(u), true) || principalMatches(rule, callerFromUser(u), false))
  const caller = audienceCaller(rule, users)
  const others = rules.filter((r) => r.id !== rule.id)
  const targets = allProjects(rule) ? projectIds : (rule.projects ?? [])
  const lost = targets
    .map((project) => {
      const before = evaluate([rule], caller, project).filter((e) => e.grants.length > 0).map((e) => e.right)
      const after = new Set(evaluate(others, caller, project).filter((e) => e.grants.length > 0).map((e) => e.right))
      return { project, rights: before.filter((right) => !after.has(right)) }
    })
    .filter((entry) => entry.rights.length > 0)
  return { people, lost }
}

// ── Ids ─────────────────────────────────────────────────────────────────────

/** A grant id the Broker accepts: 1–128 of [A-Za-z0-9._-], starting alphanumeric. */
export function grantId(name: string, taken: string[] = []): string {
  const base =
    name
      .normalize('NFD')
      .replace(/[̀-ͯ]/g, '')
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, '-')
      .replace(/^[^a-z0-9]+/, '')
      .replace(/-+$/, '')
      .slice(0, 120) || 'grant'
  let id = base
  for (let n = 2; taken.includes(id); n++) id = `${base}-${n}`
  return id
}

export const GRANT_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/
