import { describe, expect, it } from 'vitest'
import type { GrantRule } from '@/api/schemas'
import { grants, PROJECT, users } from '@/mocks/fixtures'
import { callerFromTeam, callerFromUser, detectPreset, evaluate, grantId, presetGrant, removalImpact, rightsFromCapabilities } from './access'

const user = (name: string) => callerFromUser(users.find((u) => u.username === name)!)
const allowed = (rules: GrantRule[], caller: ReturnType<typeof user>, project: string) =>
  evaluate(rules, caller, project)
    .filter((e) => e.grants.length > 0)
    .map((e) => e.right)

describe('presets', () => {
  it('Read bundles Hub, downloads, module reads and presence reads', () => {
    expect(presetGrant('read', false)).toEqual({
      capabilities: ['ast:read', 'hub', 'knowledge:read', 'memory:read', 'presence:read', 's3', 'task:read'],
      s3_operations: ['read'],
    })
  })

  it('Contribute adds module writes, uploads and presence publishing; AI adds embeddings and rerank', () => {
    const grant = presetGrant('contribute', true)
    expect(grant.capabilities).toEqual(
      expect.arrayContaining(['task:write', 'memory:write', 'knowledge:write', 'ast:write', 'presence:publish', 'embeddings', 'rerank']),
    )
    expect(grant.s3_operations).toEqual(['read', 'write'])
    expect(presetGrant('maintain', false).s3_operations).toEqual(['read', 'write', 'publish', 'delete'])
  })

  it('recognises stored rules', () => {
    expect(detectPreset(grants.find((g) => g.id === 'platform-contribute')!)).toEqual({ preset: 'contribute', ai: true })
    expect(detectPreset(grants.find((g) => g.id === 'everyone-ai')!)).toEqual({ preset: 'ai-only', ai: true })
    // The old "read" preset (hub + s3 only) lacks module and presence rights.
    expect(detectPreset(grants.find((g) => g.id === 'docs-public')!).preset).toBe('custom')
  })
})

describe('what can X do on project Y', () => {
  it('adds up team and personal grants', () => {
    const rights = allowed(grants, user('bruno.lima'), PROJECT.field)
    expect(rights).toEqual(expect.arrayContaining(['hub', 'storage:read', 'storage:write', 'modules:read', 'modules:write', 'presence:publish', 'ai']))
    expect(rights).not.toContain('storage:publish')
    expect(allowed(grants, user('bruno.lima'), PROJECT.code)).toEqual(['ai'])
  })

  it('matches project modules with globs but Hub and storage exactly', () => {
    const rule: GrantRule = { id: 'g', name: 'g', access: 'team', principal: 'plat*', capabilities: presetGrant('read', false).capabilities, s3_operations: ['read'] }
    const rights = allowed([rule], callerFromTeam('platform'), PROJECT.code)
    expect(rights).toEqual(['modules:read', 'presence:read'])
  })

  it('never gives modules or storage to anonymous callers', () => {
    const anonymous = { anonymous: true, teams: [] }
    expect(allowed(grants, anonymous, PROJECT.docs)).toEqual(['hub'])
  })

  it('reads plain-language rights from the projects endpoint capabilities', () => {
    expect(rightsFromCapabilities(['hub', 's3', 'presence:*', 'task:read', 'memory:read', 'knowledge:read', 'ast:read'])).toEqual([
      'hub',
      'storage:read',
      'modules:read',
      'presence:read',
      'presence:publish',
    ])
  })
})

describe('removing a grant', () => {
  it('lists only rights nobody else still gives', () => {
    const rule = grants.find((g) => g.id === 'mobile-read')!
    const impact = removalImpact(rule, grants, users, Object.values(PROJECT))
    expect(impact.people.map((u) => u.username)).toEqual(['bruno.lima', 'diego.rocha'])
    // The team loses everything on the field app; Bruno keeps his own grant, but the team view is what is removed.
    expect(impact.lost).toEqual([{ project: PROJECT.field, rights: ['hub', 'storage:read', 'modules:read', 'presence:read'] }])
  })

  it('reports nothing lost when another grant covers the same rights', () => {
    const copy: GrantRule = { ...grants.find((g) => g.id === 'everyone-ai')!, id: 'copy' }
    expect(removalImpact(copy, [...grants, copy], users, Object.values(PROJECT)).lost).toEqual([])
  })
})

it('makes grant ids the Broker accepts', () => {
  expect(grantId('Team platform · Contribute + AI')).toBe('team-platform-contribute-ai')
  expect(grantId('Équipe São Paulo')).toBe('equipe-sao-paulo')
  expect(grantId('x', ['x', 'x-2'])).toBe('x-3')
  expect(grantId('···')).toBe('grant')
})
