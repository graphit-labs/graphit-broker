import type { ApiTokens, Assignments, Branch, GrantRule, IndexingJob, Instructions, LocalUser, Repository, RequiredArtifacts, Status, UsageSettings, UsageSummary, Workers } from '@/api/schemas'
import { PRESETS } from '@/lib/access'

/*
 * Mock Broker data. Shapes follow the admin API (crates/broker-control/src/admin_read.rs,
 * crates/broker-presence/src/admin.rs).
 *
 * Local sign-in test accounts (password for all: TEST_PASSWORD, MFA code: TEST_MFA_CODE):
 *   ana.souza   admin, password + MFA code
 *   bruno.lima  plain user (projects only), password only
 *   carla.dias  first sign-in: password change, then MFA enrolment, then recovery codes
 *   captcha     any password: the server demands a CAPTCHA first
 */
export const TEST_PASSWORD = 'correct horse battery staple'
export const TEST_MFA_CODE = '123456'

export const PROJECT = {
  code: '01JC0Z8K3V9Q6T2M4N5P7R8S9A',
  broker: '01JC0Z9A1B2C3D4E5F6G7H8J9K',
  field: '01JC1B7N8P9Q0R1S2T3V4W5X6Y',
  docs: '01JC1A2B3C4D5E6F7G8H9JAKBM',
  design: '01JC1C3D4E5F6G7H8J9K0M1N2P',
  /** Named by a grant, but without Hub metadata. */
  orphan: '01JC2D4E5F6G7H8J9K0M1N2P3Q',
}

export const catalog = [
  { id: PROJECT.code, name: 'graphit-code' },
  { id: PROJECT.broker, name: 'graphit-broker' },
  { id: PROJECT.field, name: 'field-app' },
  { id: PROJECT.docs, name: 'docs-site' },
  { id: PROJECT.design, name: 'design-system' },
]

const ts = (days: number) => new Date(Date.now() - days * 86_400_000).toISOString().replace(/\.\d+Z$/, 'Z')
const CACHE_SPACE = '3f9c1d0b6a2e4f8875c1d2e3a4b5c6d7e8f9011223344556677889900aabbccd'

export const users: LocalUser[] = [
  {
    username: 'ana.souza', subject: 'identity-6f1c2a', kind: 'human', name: 'Ana Souza', email: 'ana@acme.dev',
    organization: 'acme', teams: ['platform'], roles: ['admin', 'user'], enabled: true,
    password_change_required: false, mfa_enabled: true, created_at: ts(200), updated_at: ts(12),
  },
  {
    username: 'bruno.lima', subject: 'identity-9a3e71', kind: 'human', name: 'Bruno Lima', email: 'bruno@acme.dev',
    organization: 'acme', teams: ['mobile'], roles: ['user'], enabled: true,
    password_change_required: false, mfa_enabled: false, created_at: ts(90), updated_at: ts(30),
  },
  {
    username: 'carla.dias', subject: 'identity-c4d802', kind: 'human', name: 'Carla Dias', email: 'carla@acme.dev',
    organization: 'acme', teams: ['platform', 'docs'], roles: ['auditor', 'user'], enabled: true,
    password_change_required: true, mfa_enabled: false, created_at: ts(2), updated_at: ts(2),
  },
  {
    username: 'diego.rocha', subject: 'identity-d17b55', kind: 'human', name: 'Diego Rocha', email: 'diego@acme.dev',
    organization: 'acme', teams: ['mobile'], roles: ['user'], enabled: false,
    password_change_required: false, mfa_enabled: true, created_at: ts(400), updated_at: ts(60),
  },
  {
    username: 'ci-bot', subject: 'identity-5e0f90', kind: 'service', name: 'CI publisher',
    teams: [], roles: ['user'], enabled: true, password_change_required: false, mfa_enabled: false,
    created_at: ts(150), updated_at: ts(150),
  },
]

const contribute = PRESETS.contribute
const read = PRESETS.read

export const grants: GrantRule[] = [
  {
    id: 'platform-contribute', name: 'Platform team works on Graphit', access: 'team', principal: 'platform',
    capabilities: [...contribute.capabilities, 'embeddings', 'rerank'].sort(), projects: [PROJECT.code, PROJECT.broker],
    s3_operations: [...contribute.s3_operations],
  },
  {
    id: 'mobile-read', name: 'Mobile team reads the field app', access: 'team', principal: 'mobile',
    capabilities: [...read.capabilities].sort(), projects: [PROJECT.field], s3_operations: [...read.s3_operations],
  },
  {
    id: 'mobile-contribute-field', name: 'Bruno contributes to the field app', access: 'user', principal: 'bruno.lima',
    capabilities: [...contribute.capabilities].sort(), projects: [PROJECT.field], s3_operations: [...contribute.s3_operations],
  },
  { id: 'everyone-ai', name: 'AI search for everyone signed in', access: 'authenticated', capabilities: ['embeddings', 'rerank'] },
  {
    id: 'docs-public', name: 'Public docs downloads', access: 'global', capabilities: ['hub', 's3'],
    projects: [PROJECT.docs], s3_operations: ['read'],
  },
  {
    id: 'ci-publish', name: 'CI publishes every project', access: 'user', principal: 'ci-bot',
    capabilities: ['hub', 's3'], projects: ['*'], s3_operations: ['publish', 'read', 'write'],
    s3_prefixes: ['v1/projects/{project}/hub'], s3_route: 'primary',
  },
  {
    id: 'legacy-archive', name: 'Old archive project', access: 'team', principal: 'docs',
    capabilities: ['hub', 's3'], projects: [PROJECT.orphan], s3_operations: ['read'],
  },
]

export const credentials = [
  { id: 'Yq3k1Zr8Wm2LpA0d', client_id: 'ci-bot', scopes: ['storage'], created_at: ts(40), expires_at: ts(-50) },
  { id: 'Hb7xN2qQ9rT5sV1c', client_id: 'ci-bot', scopes: [], created_at: ts(200), expires_at: ts(110), revoked_at: ts(120) },
]

export const roles = [
  { name: 'admin', permissions: ['configuration.read', 'grants.read', 'grants.write', 'projects.read', 'roles.read', 'roles.write', 'session.read', 'users.read', 'users.write'] },
  { name: 'auditor', permissions: ['configuration.read', 'grants.read', 'projects.read', 'roles.read', 'session.read', 'users.read'] },
  { name: 'user', permissions: ['projects.read', 'session.read'] },
]

export const assignments: Assignments['assignments'] = [
  { subject: 'local|identity-6f1c2a', role: 'admin', created_at: ts(200) },
  { subject: 'https://login.acme.dev|00u1f2g3h4', role: 'admin', created_at: ts(30) },
  { subject: 'local|identity-c4d802', role: 'auditor', created_at: ts(2) },
]

export const instructions: Instructions = {
  templates: {
    'policy/mandates/task-coordinator.md': { enabled: true, markdown: '# Task coordination\n\nAlways link work to a task session.\n' },
    'roles/scout.md': { enabled: false, markdown: '# Scout\n\nPrefer Memory before reading files.\n' },
  },
}

export const requiredArtifacts: RequiredArtifacts = {
  artifacts: [
    { producer: PROJECT.code, artifact_type: 'skill', id: 'code-review', version: 'latest', exact: false, enabled: true },
    { producer: PROJECT.code, artifact_type: 'hook', id: 'secrets.pre-commit.md', version: '1', exact: false, enabled: true },
    { producer: PROJECT.docs, artifact_type: 'rule', id: 'style/writing', version: '2.3.1', exact: true, enabled: false },
  ],
}

export function status(): Status {
  return {
    version: '2.0.0',
    started_at: ts(3.2),
    uptime_seconds: Math.round(3.2 * 86400),
    database: { status: 'ok', engine: 'postgres', latency_ms: 3 },
    storage: { status: 'ok', routes: ['archive', 'primary'], default_route: 'primary' },
    models: {
      embeddings: {
        status: 'ok', model: 'embeddinggemma-300m', protocol: 'graphit', local: true, backend: 'vulkan',
        cache: {
          enabled: true, status: 'ok', current_space: CACHE_SPACE, entries: 182_406, bytes: 560_351_232,
          spaces: [{
            cache_space: CACHE_SPACE, entries: 182_406, bytes: 560_351_232,
            totals: { requests: 9_214, inputs: 1_204_388, hits: 1_001_920, shared: 1_240, duplicates: 18_822, misses: 182_406, saved_bytes: 1_906_221_004, saved_tokens: 452_118_930, upstream_bytes: 339_870_115, upstream_tokens: 80_610_412 },
            instance: { requests: 1_102, inputs: 140_210, hits: 121_004, shared: 88, duplicates: 2_310, misses: 16_808, saved_bytes: 229_660_200, saved_tokens: 54_472_118, upstream_bytes: 31_310_008, upstream_tokens: 7_424_552 },
          }],
        },
      },
      rerank: { status: 'disabled' },
    },
    realtime: { status: 'ok' },
    sign_in: { local: true, providers: ['Corp SSO', 'Partner SSO'], captcha: 'turnstile' },
    counts: { projects: catalog.length, people: 4, services: 1, admins: 2, grants: grants.length, artifacts: 1284, instances: 7 },
    activity: [
      { kind: 'grant', subject: 'mobile-contribute-field', label: 'Bruno contributes to the field app', at: ts(0.1) },
      { kind: 'person', subject: 'carla.dias', label: 'Carla Dias', at: ts(2) },
      { kind: 'admin', subject: 'https://login.acme.dev|00u1f2g3h4', label: 'admin', at: ts(30) },
      { kind: 'service', subject: 'ci-bot', label: 'CI publisher', at: ts(150) },
    ],
  }
}

export const CONFIG_YAML = `server:\n  address: 0.0.0.0:8080\ndatabase:\n  url: postgres://broker@db/broker  # password redacted\nstorage:\n  default_route: primary\n`

export const PROVIDER_COMMAND =
  "graphit --non-interactive provider add 'organization-broker' --type broker --broker-endpoint 'https://broker.acme.dev'\n\ngraphit login --provider 'organization-broker' --profile 'organization-broker'"

export const ALL_PERMISSIONS = ['configuration.read', 'grants.read', 'grants.write', 'projects.read', 'repositories.read', 'repositories.write', 'roles.read', 'roles.write', 'session.read', 'users.read', 'users.write']
export const USER_PERMISSIONS = ['projects.read', 'session.read']

export const RECOVERY_CODES = ['7KQ2-M9XD', 'P4TR-6WZA', 'H8NC-2VEY', 'B3FL-Q7UJ', 'X5GM-1KSR', 'D9WE-4TNP', 'R2YH-8CLB', 'J6VA-3MQF']

// A tiny QR-looking placeholder; the real Broker sends a PNG data URL.
export const QR_DATA_URL =
  'data:image/svg+xml;utf8,' +
  encodeURIComponent(
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 21 21" shape-rendering="crispEdges"><rect width="21" height="21" fill="#fff"/>${Array.from(
      { length: 21 * 21 },
      (_, i) => {
        const x = i % 21
        const y = Math.floor(i / 21)
        const finder = (fx: number, fy: number) => x >= fx && x < fx + 7 && y >= fy && y < fy + 7 && (x === fx || x === fx + 6 || y === fy || y === fy + 6 || (x >= fx + 2 && x <= fx + 4 && y >= fy + 2 && y <= fy + 4))
        const inFinder = (fx: number, fy: number) => x >= fx && x < fx + 7 && y >= fy && y < fy + 7
        const on = finder(0, 0) || finder(14, 0) || finder(0, 14) || (!inFinder(0, 0) && !inFinder(14, 0) && !inFinder(0, 14) && (x * 7 + y * 13 + x * y) % 3 === 0)
        return on ? `<rect x="${x}" y="${y}" width="1" height="1"/>` : ''
      },
    ).join('')}</svg>`,
  )

// ── Repository indexing ─────────────────────────────────────────────────────

const job = (over: Partial<IndexingJob> & Pick<IndexingJob, 'id' | 'kind' | 'state'>): IndexingJob => ({
  repository_id: '01JREPO0000000000000000001',
  branch: null,
  commit: null,
  force: false,
  attempts: 1,
  max_attempts: 5,
  trigger: 'webhook',
  run_after: '2026-11-30T10:00:00Z',
  worker: null,
  progress: null,
  error_code: null,
  error_message: null,
  result: null,
  created_at: '2026-11-30T10:00:00Z',
  started_at: null,
  finished_at: null,
  ...over,
})

export const repositories: Repository[] = [
  {
    id: '01JREPO0000000000000000001',
    name: 'Field app',
    url: 'git@github.com:graphit-labs/field-app.git',
    host: 'github.com',
    provider: 'github',
    status: 'active',
    project: { id: PROJECT.field, name: 'field-app' },
    default_branch: 'main',
    branches: { include: [], exclude: ['dependabot/**'], max: 100 },
    options: { submodules: false, partial_clone: false },
    deleting_since: null,
    webhook_url: 'https://broker.example.com/v1/indexing/webhooks/01JREPO0000000000000000001',
    webhook: {
      state: 'active',
      hook_id: '512344871',
      error: null,
      token: 'host',
      api_url: 'https://api.github.com',
      api_url_override: null,
      signature_header: 'X-Hub-Signature-256',
      previous_secret_expires_at: null,
    },
    probe: null,
    created_at: '2026-11-01T09:00:00Z',
    updated_at: '2026-11-30T10:00:00Z',
  },
  {
    id: '01JREPO0000000000000000002',
    name: 'Docs site',
    url: 'git@gitlab.acme.dev:docs/site.git',
    host: 'gitlab.acme.dev',
    provider: 'gitlab',
    status: 'active',
    project: { id: PROJECT.docs, name: 'docs-site' },
    default_branch: 'main',
    branches: { include: ['main', 'release/*'], exclude: [], max: 20 },
    options: { submodules: true, partial_clone: true },
    deleting_since: null,
    webhook_url: 'https://broker.example.com/v1/indexing/webhooks/01JREPO0000000000000000002',
    webhook: {
      state: 'failed',
      hook_id: null,
      error: 'GitLab answered 403: the token needs the Maintainer role on the project',
      token: 'repository',
      api_url: 'https://gitlab.acme.dev/api/v4',
      api_url_override: 'https://gitlab.acme.dev/api/v4',
      signature_header: 'X-Gitlab-Token',
      previous_secret_expires_at: null,
    },
    probe: null,
    created_at: '2026-11-20T09:00:00Z',
    updated_at: '2026-11-30T09:00:00Z',
  },
]
export const repositoryBranches: Record<string, Branch[]> = {
  '01JREPO0000000000000000001': [
    {
      name: 'main',
      hash: 'b1',
      artifact_id: 'branch/main',
      head_sha: '4f2a9c1e7b3d5a6f8e9c0b1a2d3e4f5a6b7c8d9e',
      indexed_sha: '4f2a9c1e7b3d5a6f8e9c0b1a2d3e4f5a6b7c8d9e',
      status: 'indexed',
      ast_version: '4f2a9c1e7b3d',
      knowledge_version: '4f2a9c1e7b3d',
      updated_at: '2026-11-30T10:02:00Z',
    },
    {
      name: 'feature/offline-sync',
      hash: 'b2',
      artifact_id: 'branch/feature/offline-sync',
      head_sha: '9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c',
      indexed_sha: null,
      status: 'pending',
      ast_version: null,
      knowledge_version: null,
      updated_at: '2026-11-30T10:01:00Z',
    },
  ],
}
export const repositoryJobs: Record<string, IndexingJob[]> = {
  '01JREPO0000000000000000001': [
    job({ id: 'J3', kind: 'index', state: 'leased', branch: 'feature/offline-sync', commit: '9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c', worker: 'worker-1' }),
    job({ id: 'J2', kind: 'index', state: 'succeeded', branch: 'main', commit: '4f2a9c1e7b3d5a6f8e9c0b1a2d3e4f5a6b7c8d9e' }),
    job({ id: 'J1', kind: 'scan', state: 'succeeded' }),
  ],
}
export const workers: Workers = {
  workers: [
    {
      worker_id: 'worker-1',
      owner: 'local|graphit-indexer',
      hostname: 'graphit-worker',
      code_version: '0.1.0',
      capacity: 2,
      active_jobs: 1,
      ssh_public_keys: [{ type: 'ED25519', fingerprint: 'SHA256:q8Yf6m0yXj1JdQyQ5WZ9bY3h0r7kT2oW4uV6nP8sL1c', comment: 'graphit-worker' }],
      last_error_code: null,
      hosts: [],
      jobs: [
        {
          id: 'J3',
          kind: 'index',
          repository_id: '01JREPO0000000000000000001',
          repository: 'Field app',
          branch: 'feature/offline-sync',
          progress: 'Indexing 412 of 1,280 files',
          started_at: '2026-11-30T10:01:00Z',
          lease_expires_at: '2026-11-30T10:11:00Z',
        },
      ],
      online: true,
      started_at: '2026-11-28T08:00:00Z',
      heartbeat_at: '2026-11-30T10:02:00Z',
      last_lease_at: '2026-11-30T10:01:00Z',
    },
    {
      worker_id: 'worker-2',
      owner: 'local|graphit-indexer',
      hostname: 'gitlab-runner-7',
      code_version: '0.1.0',
      capacity: 1,
      active_jobs: 0,
      ssh_public_keys: [{ type: 'ED25519', fingerprint: 'SHA256:Zx4kP0b9Qe2nH7sV1mR5tY8wU3oL6aF0cD2gJ4iK7lM', comment: 'gitlab-runner-7' }],
      last_error_code: 'host_unreachable',
      hosts: ['gitlab.acme.dev'],
      jobs: [],
      online: false,
      started_at: '2026-11-25T08:00:00Z',
      heartbeat_at: '2026-11-29T17:40:00Z',
      last_lease_at: '2026-11-29T17:30:00Z',
    },
  ],
  queue: { queued: 3, leased: 1, failed_24h: 2, max_queued_jobs: 1000 },
}
export const apiTokens: ApiTokens = {
  tokens: [{ host: 'github.com', api_url: null, created_by: 'local|identity-6f1c2a', created_at: '2026-11-01T09:00:00Z', updated_at: '2026-11-01T09:00:00Z' }],
  allowed_hosts: ['github.com', 'gitlab.acme.dev', 'bitbucket.org'],
}
export const PROBED_MARKER = { id: '01JNEWPROJ0000000000000001', name: 'payments', ephemeral: false }

export const usageSettings: UsageSettings = { categories: ['installation', 'project', 'mcp', 'web'], people: true, retention_days: 365 }

const DAY = 86_400_000
const iso = (ms: number) => new Date(ms).toISOString()
/** A month of usage from two installations: a laptop and the shared server. */
export function usage(days: number): UsageSummary {
  const now = Date.now()
  const daily = Array.from({ length: Math.min(days, 30) }, (_, i) => {
    const at = now - (Math.min(days, 30) - 1 - i) * DAY
    const weekend = [0, 6].includes(new Date(at).getUTCDay())
    const k = weekend ? 0.2 : 1
    return { day: iso(at).slice(0, 10), categories: { installation: 2, project: Math.round(6 * k) + 1, mcp: Math.round((140 + (i % 5) * 23) * k), web: Math.round((18 + (i % 3) * 7) * k) } }
  })
  const sum = (c: 'installation' | 'project' | 'mcp' | 'web') => daily.reduce((a, d) => a + d.categories[c], 0)
  return {
    days,
    since: iso(now - days * DAY),
    totals: { installations: 2, active_installations: 2, projects: 2, people: 2, events: sum('installation') + sum('project') + sum('mcp') + sum('web') },
    daily,
    installations: [
      { id: 'srv-graphit-web', kind: 'server', graphit_version: '0.9.0', os: 'linux', arch: 'x86_64', person: null, started_at: iso(now - 3 * DAY), first_seen: iso(now - 40 * DAY), last_seen: iso(now - 120_000), projects: 2, events: sum('mcp') + sum('web') },
      { id: 'ana-laptop', kind: 'local', graphit_version: '0.9.0', os: 'macos', arch: 'aarch64', person: 'Ana Souza', started_at: iso(now - DAY), first_seen: iso(now - 20 * DAY), last_seen: iso(now - 300_000), projects: 1, events: sum('installation') + sum('project') },
    ],
    projects: [
      { id: '01D39ZY06FGSCTVN4T2V9PKHFZ', name: 'orders', versions: ['main', 'release/2.4'], installations: 2, last_seen: iso(now - 120_000), events: { mcp: sum('mcp'), web: sum('web'), project: sum('project') }, index_runs: sum('project'), index_failures: 2 },
      { id: '01D39ZY06FGSCTVN4T2V9PKHG0', name: 'shop', versions: ['main'], installations: 1, last_seen: iso(now - 600_000), events: { mcp: 210 }, index_runs: 12, index_failures: 0 },
    ],
    people: [
      { person: 'a1', name: 'Ana Souza', subject: 'ana', last_seen: iso(now - 300_000), events: { mcp: 1840, web: 220 } },
      { person: 'b2', name: 'Bruno Lima', subject: 'bruno', last_seen: iso(now - 2 * DAY), events: { mcp: 960, web: 75 } },
    ],
    events: [
      { category: 'mcp', event: 'tool_call', detail: 'graphit_search', outcome: 'ok', count: 1320 },
      { category: 'mcp', event: 'tool_call', detail: 'graphit_ast_search', outcome: 'ok', count: 980 },
      { category: 'web', event: 'live_turn', detail: 'claude', outcome: 'ok', count: 240 },
      { category: 'mcp', event: 'tool_call', detail: 'graphit_mesh', outcome: 'error', count: 12 },
      { category: 'project', event: 'index', detail: 'incremental', outcome: 'ok', count: 96 },
    ],
  }
}
