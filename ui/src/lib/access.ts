import type { AccessResult, GrantRule } from '@/api/schemas'

/*
 * Access vocabulary for the admin UI: presets that bundle what Graphit needs, and the
 * grouping of raw capabilities into plain-language rights. Whether a grant applies to someone
 * is never decided here: the Broker answers that (`GET access`, `GET grants/{id}/impact`).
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

export const PRESET_IDS = ['read', 'contribute', 'maintain'] as const
export type PresetId = (typeof PRESET_IDS)[number]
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

type RuleShape = Pick<GrantRule, 'capabilities' | 's3_operations' | 's3_prefixes' | 's3_route'>

/** Which preset a stored rule corresponds to, or "custom"; plus whether it carries AI. */
export function detectPreset(rule: RuleShape): { preset: PresetId | 'custom' | 'ai-only'; ai: boolean } {
  const caps = rule.capabilities
  const ai = AI_CAPS.every((c) => caps.includes(c))
  const rest = caps.filter((c) => !AI_CAPS.includes(c))
  if (ai && rest.length === 0) return { preset: 'ai-only', ai }
  if (rule.s3_prefixes?.length || rule.s3_route) return { preset: 'custom', ai }
  for (const id of PRESET_IDS) {
    const p = PRESETS[id]
    if (same(rest, p.capabilities) && same(rule.s3_operations ?? [], p.s3_operations)) return { preset: id, ai }
  }
  return { preset: 'custom', ai }
}

/** Hand-made grants without storage paths or a route can move to a preset in one click. */
export function canUpgrade(rule: RuleShape): boolean {
  return detectPreset(rule).preset === 'custom' && !rule.s3_prefixes?.length && !rule.s3_route
}

export type PresetUpgrade = {
  preset: PresetId
  ai: boolean
  capabilities: string[]
  s3_operations: S3Op[]
  added: string[]
  removed: string[]
  addedOps: string[]
  removedOps: string[]
}

/**
 * The preset closest to a hand-made (or old-preset) rule: the one that keeps most of what the
 * rule gives and adds least. AI stays as it was. Storage paths and route are left untouched.
 */
export function nearestPreset(rule: RuleShape): PresetUpgrade {
  const ai = AI_CAPS.some((c) => rule.capabilities.includes(c))
  const ops = rule.s3_operations?.length ? rule.s3_operations : rule.capabilities.some((c) => c === 's3' || c.startsWith('s3:')) ? [...S3_OPS] : []
  const have = new Set([...rule.capabilities.filter((c) => !AI_CAPS.includes(c)), ...ops.map((o) => `op:${o}`)])
  let best: { id: PresetId; score: number } | null = null
  for (const id of PRESET_IDS) {
    const want = new Set([...PRESETS[id].capabilities, ...PRESETS[id].s3_operations.map((o) => `op:${o}`)])
    const kept = [...have].filter((x) => want.has(x)).length
    const lost = have.size - kept
    const added = want.size - kept
    // Losing a right the grant gave is worse than adding one.
    const score = kept * 3 - lost * 4 - added
    if (!best || score > best.score) best = { id, score }
  }
  const next = presetGrant(best!.id, ai)
  return {
    preset: best!.id,
    ai,
    ...next,
    added: next.capabilities.filter((c) => !rule.capabilities.includes(c)),
    removed: rule.capabilities.filter((c) => !next.capabilities.includes(c)),
    addedOps: next.s3_operations.filter((o) => !(rule.s3_operations ?? []).includes(o)),
    removedOps: (rule.s3_operations ?? []).filter((o) => !(next.s3_operations as string[]).includes(o)),
  }
}

// ── Rights ──────────────────────────────────────────────────────────────────

/** The plain-language rights a person can hold on a project, in the order the UI lists them. */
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

/** The capabilities behind each right; a right holds when all of them are held (AI: any). */
const RIGHT_CAPS: Record<Right, { caps: string[]; any?: boolean }> = {
  hub: { caps: ['hub'] },
  'storage:read': { caps: ['s3:read'] },
  'storage:write': { caps: ['s3:write'] },
  'storage:publish': { caps: ['s3:publish'] },
  'storage:delete': { caps: ['s3:delete'] },
  'modules:read': { caps: MODULE_READ },
  'modules:write': { caps: MODULE_WRITE },
  'presence:read': { caps: ['presence:read'] },
  'presence:publish': { caps: ['presence:publish'] },
  ai: { caps: AI_CAPS, any: true },
}

export type RightState = { right: Right; state: 'yes' | 'partial' | 'no'; grants: string[]; capabilities: string[] }

/** Groups the Broker's capability-by-capability answer into rights, with the grants behind each. */
export function rightsFromAccess(result: AccessResult): RightState[] {
  const byCap = new Map(result.capabilities.map((c) => [c.capability, c]))
  return RIGHTS.map((right) => {
    const { caps, any } = RIGHT_CAPS[right]
    const held = caps.filter((c) => byCap.get(c)?.allowed)
    const state = held.length === 0 ? 'no' : any || held.length === caps.length ? 'yes' : 'partial'
    return { right, state, grants: [...new Set(held.flatMap((c) => byCap.get(c)!.grants))], capabilities: held }
  })
}

/** Rights a list of lost capabilities amounts to (for removal impact). */
export function rightsFromCapabilityNames(capabilities: string[]): Right[] {
  return RIGHTS.filter((right) => {
    const { caps } = RIGHT_CAPS[right]
    return caps.some((c) => capabilities.includes(c))
  })
}

/**
 * Rights a stored capability list implies (GET projects returns the raw strings of the grants
 * that reach you, which may be patterns such as `presence:*`). Display only.
 */
export function rightsFromCapabilities(capabilities: string[]): Right[] {
  const has = (cap: string) => capabilities.some((pattern) => patternCovers(pattern, cap))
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

/** Whether a capability pattern names `cap`: exact, or `*`/`?` wildcards within the name. */
function patternCovers(pattern: string, cap: string): boolean {
  if (!/[*?[{]/.test(pattern)) return pattern === cap
  const re = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*+/g, '.*').replace(/\?/g, '.')
  return new RegExp(`^${re}$`).test(cap)
}

export function allProjects(rule: Pick<GrantRule, 'projects'>): boolean {
  const list = rule.projects ?? []
  return list.length === 0 || list.includes('*')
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

/** `principal` query value for a grant's audience, as `GET access` takes it. */
export function principalOf(rule: Pick<GrantRule, 'access' | 'principal'>): string {
  return rule.principal ? `${rule.access}:${rule.principal}` : rule.access
}
