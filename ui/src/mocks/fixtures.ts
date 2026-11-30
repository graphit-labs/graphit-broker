import type { Assignments, GrantRule, Instructions, LocalUser, Status } from '@/api/schemas'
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

export function status(): Status {
  return {
    version: '2.0.0',
    started_at: ts(3.2),
    uptime_seconds: Math.round(3.2 * 86400),
    database: { status: 'ok', engine: 'postgres', latency_ms: 3 },
    storage: { status: 'ok', routes: ['archive', 'primary'], default_route: 'primary' },
    models: {
      embeddings: { status: 'ok', model: 'embeddinggemma-300m', protocol: 'graphit', local: true },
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

export const ALL_PERMISSIONS = ['configuration.read', 'grants.read', 'grants.write', 'projects.read', 'roles.read', 'roles.write', 'session.read', 'users.read', 'users.write']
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
