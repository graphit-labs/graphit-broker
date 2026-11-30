import type { GrantRule, LocalUser } from '@/api/schemas'
import { CAPABILITIES } from '@/api/schemas'

/*
 * A small stand-in for the Broker's authorization code, so the mock server can answer
 * `GET access` and `GET grants/{id}/impact`. Dev and tests only; the real answers come from
 * crates/broker-control (globs for modules and presence, exact matches for Hub, S3 and AI).
 */

export type Caller = { anonymous: boolean; username?: string; subject?: string; organization?: string; teams: string[] }

function glob(pattern: string, value: string): boolean {
  const re = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]')
  return new RegExp(`^${re}$`).test(value)
}

function selects(rule: GrantRule, c: Caller, exact: boolean): boolean {
  const eq = (p: string | undefined, v: string | undefined) => !!p && v !== undefined && (exact ? p === v : glob(p, v))
  switch (rule.access) {
    case 'global':
      return true
    case 'anonymous':
      return c.anonymous
    case 'authenticated':
      return !c.anonymous
    case 'user':
      return eq(rule.principal, c.username)
    case 'team':
      return c.teams.some((t) => eq(rule.principal, t))
    case 'organization':
      return eq(rule.principal, c.organization)
    case 'subject':
      return eq(rule.principal, c.subject) || eq(rule.principal, `local|${c.subject}`)
  }
}

const covers = (rule: GrantRule, project: string | null) => {
  const list = rule.projects ?? []
  return list.length === 0 || list.includes('*') || (!!project && list.includes(project))
}
const has = (rule: GrantRule, cap: string) => rule.capabilities.some((p) => glob(p, cap))

export function gives(rule: GrantRule, c: Caller, project: string | null, cap: string): boolean {
  if (cap === 'embeddings' || cap === 'rerank') return selects(rule, c, true) && has(rule, cap)
  if (cap === 'hub') return selects(rule, c, true) && covers(rule, project) && has(rule, 'hub')
  if (cap.startsWith('s3:')) {
    const op = cap.slice(3)
    if (c.anonymous || !selects(rule, c, true) || !covers(rule, project)) return false
    const ops = rule.s3_operations ?? []
    return (has(rule, 's3') && (ops.length === 0 || ops.includes(op))) || has(rule, cap)
  }
  return !c.anonymous && selects(rule, c, false) && covers(rule, project) && has(rule, cap)
}

export function evaluate(rules: GrantRule[], c: Caller, project: string | null) {
  return CAPABILITIES.map((capability) => {
    const grants = rules.filter((r) => gives(r, c, project, capability)).map((r) => r.id)
    return { capability: capability as string, allowed: grants.length > 0, grants }
  })
}

export const callerOf = (u: LocalUser): Caller => ({ anonymous: false, username: u.username, subject: u.subject, organization: u.organization, teams: u.teams ?? [] })

export function callerFor(principal: string, users: LocalUser[]): { caller: Caller; user?: LocalUser } {
  const [kind, ...rest] = principal.split(':')
  const value = rest.join(':')
  switch (kind) {
    case 'anonymous':
      return { caller: { anonymous: true, teams: [] } }
    case 'user': {
      const user = users.find((u) => u.username === value)
      return { caller: user ? callerOf(user) : { anonymous: false, username: value, teams: [] }, user }
    }
    case 'team':
      return { caller: { anonymous: false, teams: [value] } }
    case 'organization':
      return { caller: { anonymous: false, organization: value, teams: [] } }
    case 'subject':
      return { caller: { anonymous: false, subject: value, teams: [] } }
    default:
      return { caller: { anonymous: false, teams: [] } }
  }
}
