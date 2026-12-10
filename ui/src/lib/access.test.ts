import { describe, expect, it } from 'vitest'
import type { AccessResult } from '@/api/schemas'
import { CAPABILITIES } from '@/api/schemas'
import { grants } from '@/mocks/fixtures'
import { canUpgrade, detectPreset, grantId, nearestPreset, presetGrant, rightsFromAccess } from './access'

describe('presets', () => {
  it('Read bundles Hub, downloads, module reads and presence reads', () => {
    expect(presetGrant('read', false)).toEqual({
      capabilities: ['answer:read', 'ast:read', 'hub', 'knowledge:read', 'memory:read', 'mesh:read', 'presence:read', 's3', 'task:read'],
      s3_operations: ['read'],
    })
  })

  it('Contribute adds module writes, uploads and presence publishing; AI adds embeddings and rerank', () => {
    const grant = presetGrant('contribute', true)
    expect(grant.capabilities).toEqual(
      expect.arrayContaining(['task:write', 'memory:write', 'knowledge:write', 'ast:write', 'answer:write', 'presence:publish', 'embeddings', 'rerank']),
    )
    expect(grant.s3_operations).toEqual(['read', 'write'])
    expect(presetGrant('maintain', false).s3_operations).toEqual(['read', 'write', 'publish', 'delete'])
  })

  it('recognises stored rules, and old presets are custom', () => {
    expect(detectPreset(grants.find((g) => g.id === 'platform-contribute')!)).toEqual({ preset: 'contribute', ai: true })
    expect(detectPreset(grants.find((g) => g.id === 'everyone-ai')!)).toEqual({ preset: 'ai-only', ai: true })
    // The old "read" preset (hub + s3 only) lacks module and presence rights.
    expect(detectPreset(grants.find((g) => g.id === 'docs-public')!).preset).toBe('custom')
  })
})

describe('upgrading an old grant', () => {
  it('moves the old read preset to Read and lists what it adds', () => {
    const old = grants.find((g) => g.id === 'docs-public')!
    expect(canUpgrade(old)).toBe(true)
    const up = nearestPreset(old)
    expect(up.preset).toBe('read')
    expect(up.added).toEqual(['answer:read', 'ast:read', 'knowledge:read', 'memory:read', 'mesh:read', 'presence:read', 'task:read'])
    expect(up.removed).toEqual([])
    expect(up.addedOps).toEqual([])
  })

  it('moves a Read grant without the Mesh module to Read by adding only mesh:read', () => {
    const before = { capabilities: ['answer:read', 'ast:read', 'hub', 'knowledge:read', 'memory:read', 'presence:read', 's3', 'task:read'], s3_operations: ['read' as const] }
    expect(detectPreset(before).preset).toBe('custom')
    const up = nearestPreset(before)
    expect(up.preset).toBe('read')
    expect(up.added).toEqual(['mesh:read'])
    expect(up.removed).toEqual([])
  })

  it('keeps AI and picks Maintain when the grant could already publish', () => {
    const up = nearestPreset({ capabilities: ['hub', 's3', 'embeddings', 'rerank'], s3_operations: ['read', 'write', 'publish', 'delete'] })
    expect(up.preset).toBe('maintain')
    expect(up.capabilities).toEqual(expect.arrayContaining(['embeddings', 'rerank']))
  })

  it('leaves grants with storage paths or a route to the editor', () => {
    expect(canUpgrade(grants.find((g) => g.id === 'ci-publish')!)).toBe(false)
  })
})

describe('rights', () => {
  const answer = (allowed: Record<string, string[]>): AccessResult => ({
    principal: 'user:x',
    project: null,
    known: true,
    enabled: true,
    capabilities: CAPABILITIES.map((capability) => ({ capability, allowed: !!allowed[capability], grants: allowed[capability] ?? [] })),
  })

  it('groups the Broker answer into rights with the grants behind each', () => {
    const rights = rightsFromAccess(
      answer({ hub: ['a'], 's3:read': ['a'], 'task:read': ['a'], 'memory:read': ['b'], 'knowledge:read': ['a'], 'ast:read': ['a'], 'answer:read': ['a'], 'mesh:read': ['a'], rerank: ['ai'] }),
    )
    const by = Object.fromEntries(rights.map((r) => [r.right, r]))
    expect(by.hub!.state).toBe('yes')
    expect(by['modules:read']).toMatchObject({ state: 'yes', grants: ['a', 'b'] })
    expect(by['modules:write']!.state).toBe('no')
    expect(by.ai).toMatchObject({ state: 'yes', grants: ['ai'] })
  })

  it('marks module rights held on only some modules as partial', () => {
    const rights = rightsFromAccess(answer({ 'task:write': ['a'] }))
    expect(rights.find((r) => r.right === 'modules:write')!.state).toBe('partial')
  })
})

it('makes grant ids the Broker accepts', () => {
  expect(grantId('Team platform · Contribute + AI')).toBe('team-platform-contribute-ai')
  expect(grantId('Équipe São Paulo')).toBe('equipe-sao-paulo')
  expect(grantId('x', ['x', 'x-2'])).toBe('x-3')
  expect(grantId('···')).toBe('grant')
})
