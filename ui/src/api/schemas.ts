import { z } from 'zod'

/*
 * Shapes of the Broker admin API, validated at the boundary. Paths and fields follow
 * crates/broker-presence/src/admin*.rs and crates/broker-control/src/admin_*.rs.
 * Objects are loose: extra fields are tolerated, missing required ones fail.
 */

export const API = '/admin/api/v1'

export const PERMISSIONS = [
  'session.read',
  'configuration.read',
  'grants.read',
  'grants.write',
  'roles.read',
  'roles.write',
  'users.read',
  'users.write',
  'projects.read',
  'repositories.read',
  'repositories.write',
] as const
export type Permission = (typeof PERMISSIONS)[number]

const captcha = z.object({ provider: z.enum(['turnstile', 'recaptcha']), site_key: z.string(), action: z.string().optional() })
export type Captcha = z.infer<typeof captcha>

export const loginOptions = z.object({
  oidc_providers: z.array(z.object({ id: z.string(), name: z.string() })),
  local: z.boolean(),
  captcha: captcha.optional(),
})
export type LoginOptions = z.infer<typeof loginOptions>

/** The body of a `captcha_required` refusal. */
export const captchaRequired = z.object({ captcha })

/** A pending local sign-in step, or the completion body (`undefined` for 204). */
export const loginStep = z.union([
  z.object({ status: z.literal('password-change'), challenge_token: z.string() }),
  z.object({ status: z.literal('mfa'), challenge_token: z.string() }),
  z.object({
    status: z.literal('mfa-enrollment'),
    challenge_token: z.string(),
    secret: z.string(),
    otpauth_uri: z.string(),
    qr_code_data_url: z.string(),
  }),
  z.object({ status: z.literal('complete'), recovery_codes: z.array(z.string()) }),
  z.undefined(),
])
export type LoginStep = z.infer<typeof loginStep>

export const session = z.object({
  subject: z.string(),
  name: z.string().nullish(),
  email: z.string().nullish(),
  username: z.string().nullish(),
  organization: z.string().nullish(),
  teams: z.array(z.string()).default([]),
  roles: z.array(z.string()),
  role_source: z.enum(['database', 'claims']),
  permissions: z.array(z.string()),
  csrf_token: z.string(),
})
export type Session = z.infer<typeof session>

export const projects = z.object({
  // `allowed`: the capabilities the Broker grants the caller there, evaluated by its own rules.
  projects: z.array(z.object({ id: z.string(), name: z.string().nullish(), capabilities: z.array(z.string()), allowed: z.array(z.string()) })),
  all_projects: z.boolean(),
  provider_command: z.string(),
})
export type MyProjects = z.infer<typeof projects>

/** A project as the admin API names it; `name` is missing when the Hub has no metadata for it. */
export const projectRef = z.object({ id: z.string(), name: z.string().nullish() })
export type ProjectRef = z.infer<typeof projectRef>

export const ACCESS = ['global', 'anonymous', 'authenticated', 'user', 'team', 'organization', 'subject'] as const
export type Access = (typeof ACCESS)[number]

export const grantRule = z.object({
  id: z.string(),
  name: z.string(),
  access: z.enum(ACCESS),
  principal: z.string().optional(),
  capabilities: z.array(z.string()),
  projects: z.array(z.string()).optional(),
  s3_operations: z.array(z.string()).optional(),
  s3_prefixes: z.array(z.string()).optional(),
  s3_route: z.string().optional(),
  /** Set on grants the Broker maintains itself (repository indexing); they are read-only. */
  managed_by: z.string().optional(),
})
export type GrantRule = z.infer<typeof grantRule>

export const grants = z.object({
  rules: z.array(grantRule),
  /** Every Hub project the Broker can list, plus every project a rule names. */
  projects: z.array(projectRef).default([]),
})
export type Grants = z.infer<typeof grants>

/** The capabilities `GET access` evaluates, in the order it returns them. */
export const CAPABILITIES = [
  'hub',
  's3:read',
  's3:write',
  's3:publish',
  's3:delete',
  'task:read',
  'memory:read',
  'knowledge:read',
  'ast:read',
  'answer:read',
  'mesh:read',
  'task:write',
  'memory:write',
  'knowledge:write',
  'ast:write',
  'answer:write',
  'presence:read',
  'presence:publish',
  'embeddings',
  'rerank',
] as const

export const access = z.object({
  principal: z.string(),
  project: projectRef.nullable(),
  known: z.boolean(),
  enabled: z.boolean(),
  capabilities: z.array(z.object({ capability: z.string(), allowed: z.boolean(), grants: z.array(z.string()) })),
})
export type AccessResult = z.infer<typeof access>

export const impact = z.object({
  grant: z.string(),
  affected: z.array(
    z.object({
      principal: z.string(),
      label: z.string(),
      lost: z.array(z.object({ project: projectRef.nullable(), capabilities: z.array(z.string()) })),
    }),
  ),
  unaffected: z.number(),
})
export type Impact = z.infer<typeof impact>

export const localUser = z.object({
  username: z.string(),
  subject: z.string(),
  kind: z.enum(['human', 'service']),
  name: z.string().optional(),
  email: z.string().optional(),
  organization: z.string().optional(),
  teams: z.array(z.string()).optional(),
  roles: z.array(z.string()),
  enabled: z.boolean(),
  password_change_required: z.boolean(),
  mfa_enabled: z.boolean(),
  created_at: z.string(),
  updated_at: z.string(),
})
export type LocalUser = z.infer<typeof localUser>
export const localUsers = z.object({ users: z.array(localUser) })

/** Body of POST local-users and PUT local-users/{username}. */
export type UserInput = {
  username: string
  subject: string
  kind: 'human' | 'service'
  password?: string
  name?: string
  email?: string
  organization?: string
  teams?: string[]
  roles?: string[]
  enabled?: boolean
  password_change_required?: boolean
}

export const credential = z.object({
  id: z.string(),
  client_id: z.string(),
  scopes: z.array(z.string()),
  created_at: z.string(),
  expires_at: z.string(),
  revoked_at: z.string().optional(),
})
export type Credential = z.infer<typeof credential>
export const credentials = z.object({ credentials: z.array(credential) })
export const issuedCredential = z.object({ id: z.string(), token: z.string(), token_type: z.string(), expires_at: z.string(), scopes: z.array(z.string()) })
export type IssuedCredential = z.infer<typeof issuedCredential>

export const roles = z.object({ roles: z.array(z.object({ name: z.string(), permissions: z.array(z.string()) })), actions: z.array(z.string()) })
export type Roles = z.infer<typeof roles>
export const assignments = z.object({
  bootstrap_only: z.boolean(),
  assignments: z.array(z.object({ subject: z.string(), role: z.string(), created_at: z.string() })),
})
export type Assignments = z.infer<typeof assignments>

export const config = z.object({ source: z.string(), restart_required: z.boolean(), yaml: z.string() })

const health = z.enum(['ok', 'error', 'disabled', 'stopped'])
/** Inputs answered by each source, and the bytes and tokens sent to or saved from the provider. */
const counters = z.object({
  requests: z.number(),
  inputs: z.number(),
  hits: z.number(),
  shared: z.number(),
  duplicates: z.number(),
  misses: z.number(),
  saved_bytes: z.number(),
  saved_tokens: z.number(),
  upstream_bytes: z.number(),
  upstream_tokens: z.number(),
})
/** The persistent embedding cache: limits, stored size and the counters of each vector space. */
const embeddingCache = z.object({
  enabled: z.boolean(),
  status: z.enum(['ok', 'error']),
  current_space: z.string(),
  entries: z.number().nullish(),
  bytes: z.number().nullish(),
  spaces: z.array(z.object({ cache_space: z.string(), entries: z.number(), bytes: z.number(), totals: counters, instance: counters })).nullish(),
})
export type EmbeddingCache = z.infer<typeof embeddingCache>
const model = z.object({
  status: health,
  model: z.string().nullish(),
  protocol: z.string().nullish(),
  local: z.boolean().nullish(),
  /** The llama.cpp backend of a loaded local model: cpu, vulkan or metal. */
  backend: z.string().nullish(),
  cache: embeddingCache.nullish(),
})
export const status = z.object({
  version: z.string(),
  started_at: z.string(),
  uptime_seconds: z.number(),
  database: z.object({ status: health, engine: z.string(), latency_ms: z.number().nullish() }),
  storage: z.object({
    status: health,
    routes: z.array(z.string()),
    default_route: z.string().nullish(),
    /** Why the catalog read failed: forbidden, credentials, timeout, network, configuration, invalid_metadata or unavailable. */
    error: z.string().nullish(),
    /** Where: obtaining the role's session (assume_role) or reading the bucket with it (read). */
    stage: z.string().nullish(),
  }),
  models: z.object({ embeddings: model, rerank: model }),
  realtime: z.object({ status: health }),
  sign_in: z.object({ local: z.boolean(), providers: z.array(z.string()), captcha: z.string().nullish() }),
  counts: z.object({
    projects: z.number().nullable(),
    people: z.number(),
    services: z.number(),
    admins: z.number(),
    grants: z.number(),
    artifacts: z.number().nullable(),
    instances: z.number(),
  }),
  activity: z.array(z.object({ kind: z.enum(['grant', 'person', 'service', 'admin']), subject: z.string(), label: z.string().default(''), at: z.string() })),
})
export type Status = z.infer<typeof status>

export const instructions = z.object({ templates: z.record(z.string(), z.object({ markdown: z.string(), enabled: z.boolean() })) })
export type Instructions = z.infer<typeof instructions>

// crates/broker-presence/src/usage.rs and crates/broker-control/src/usage.rs
export const USAGE_CATEGORIES = ['installation', 'project', 'mcp', 'web'] as const
export type UsageCategory = (typeof USAGE_CATEGORIES)[number]
export const usageSettings = z.object({ categories: z.array(z.enum(USAGE_CATEGORIES)), people: z.boolean(), retention_days: z.number() })
export type UsageSettings = z.infer<typeof usageSettings>
const counts = z.record(z.string(), z.number())
export const usageSummary = z.object({
  days: z.number(),
  since: z.string(),
  totals: z.object({ installations: z.number(), active_installations: z.number(), projects: z.number(), people: z.number(), events: z.number() }),
  daily: z.array(z.object({ day: z.string(), categories: counts })),
  installations: z.array(
    z.object({
      id: z.string(),
      kind: z.string(),
      graphit_version: z.string(),
      os: z.string(),
      arch: z.string(),
      person: z.string().nullable(),
      started_at: z.string().nullable(),
      first_seen: z.string(),
      last_seen: z.string(),
      projects: z.number(),
      events: z.number(),
    }),
  ),
  projects: z.array(
    z.object({
      id: z.string(),
      name: z.string(),
      versions: z.array(z.string()),
      installations: z.number(),
      last_seen: z.string(),
      events: counts,
      index_runs: z.number(),
      index_failures: z.number(),
    }),
  ),
  people: z.array(z.object({ person: z.string(), name: z.string(), subject: z.string(), last_seen: z.string(), events: counts })),
  events: z.array(z.object({ category: z.string(), event: z.string(), detail: z.string(), outcome: z.string(), count: z.number() })),
})
export type UsageSummary = z.infer<typeof usageSummary>

/** Mirror of the client's `ArtifactType` (graphit-code crates/graphit-hub/src/source.rs). */
export const ARTIFACT_TYPES = ['skill', 'command', 'workflow', 'agent', 'rule', 'mcp', 'ast', 'knowledge', 'language', 'power', 'hook'] as const
export type ArtifactType = (typeof ARTIFACT_TYPES)[number]

// crates/broker-presence/src/required_artifacts.rs
export const requiredArtifact = z.object({
  producer: z.string(),
  artifact_type: z.enum(ARTIFACT_TYPES),
  id: z.string(),
  version: z.string(),
  exact: z.boolean(),
  enabled: z.boolean(),
})
export type RequiredArtifact = z.infer<typeof requiredArtifact>
export const requiredArtifacts = z.object({ artifacts: z.array(requiredArtifact) })
export type RequiredArtifacts = z.infer<typeof requiredArtifacts>

export const empty = z.unknown()

// ── Repository indexing (crates/broker-presence/src/admin/indexing.rs) ─────────

export const indexingJob = z.object({
  id: z.string(),
  repository_id: z.string(),
  kind: z.string(),
  branch: z.string().nullish(),
  commit: z.string().nullish(),
  force: z.boolean(),
  state: z.string(),
  attempts: z.number(),
  max_attempts: z.number(),
  trigger: z.string(),
  run_after: z.string(),
  worker: z.string().nullish(),
  progress: z.string().nullish(),
  error_code: z.string().nullish(),
  error_message: z.string().nullish(),
  log_tail: z.string().nullish(),
  result: z.unknown().nullish(),
  created_at: z.string(),
  started_at: z.string().nullish(),
  finished_at: z.string().nullish(),
})
export type IndexingJob = z.infer<typeof indexingJob>

/** Git hosting providers the Broker knows; `gitea` covers Gitea and Forgejo. */
export const PROVIDERS = ['github', 'gitlab', 'bitbucket_cloud', 'bitbucket_dc', 'gitea', 'generic'] as const

export const branchFilters = z.object({ include: z.array(z.string()), exclude: z.array(z.string()), max: z.number() })
export type BranchFilters = z.infer<typeof branchFilters>

/** The repository's webhook: created through the provider API (`active`), failed, or set up by hand. */
export const webhook = z.object({
  state: z.enum(['active', 'failed', 'manual']),
  hook_id: z.string().nullish(),
  error: z.string().nullish(),
  /** Where the provider API token comes from. */
  token: z.enum(['repository', 'host', 'none']),
  api_url: z.string().nullish(),
  api_url_override: z.string().nullish(),
  signature_header: z.string(),
  previous_secret_expires_at: z.string().nullish(),
})
export type Webhook = z.infer<typeof webhook>

/** What workers do beyond a plain checkout: submodules, partial clone. */
export const repositoryOptions = z.object({ submodules: z.boolean(), partial_clone: z.boolean() })
export type RepositoryOptions = z.infer<typeof repositoryOptions>

export const repository = z.object({
  id: z.string(),
  name: z.string(),
  url: z.string(),
  host: z.string(),
  provider: z.string(),
  /** `deleting`: its branches are being retired; it goes once their payloads are purged. */
  status: z.enum(['awaiting_probe', 'awaiting_confirmation', 'active', 'disabled', 'deleting']),
  options: repositoryOptions,
  deleting_since: z.string().nullish(),
  project: z.object({ id: z.string(), name: z.string() }).nullish(),
  default_branch: z.string().nullish(),
  branches: branchFilters,
  webhook_url: z.string(),
  webhook,
  probe: indexingJob.nullish(),
  created_at: z.string(),
  updated_at: z.string(),
})
export type Repository = z.infer<typeof repository>

export const branch = z.object({
  name: z.string(),
  hash: z.string(),
  artifact_id: z.string(),
  head_sha: z.string().nullish(),
  indexed_sha: z.string().nullish(),
  status: z.string(),
  ast_version: z.string().nullish(),
  knowledge_version: z.string().nullish(),
  updated_at: z.string(),
})
export type Branch = z.infer<typeof branch>

export const repositories = z.object({ repositories: z.array(repository) })
export const repositoryDetail = z.object({ repository, branches: z.array(branch), jobs: z.array(indexingJob) })
export type RepositoryDetail = z.infer<typeof repositoryDetail>
/** A webhook secret, shown once; `signing_token` only for GitLab signed webhooks. */
export const webhookSecret = z.object({ url: z.string(), secret: z.string(), signature_header: z.string(), signing_token: z.string().optional() })
export type WebhookSecret = z.infer<typeof webhookSecret>
export const registeredRepository = z.object({ repository, webhook: webhookSecret })
export const repositoryEnvelope = z.object({ repository })
export const jobEnvelope = z.object({ job: indexingJob })
export const webhookEnvelope = z.object({ webhook })
/** A deletion: `deleted` at once, or `retiring` (branches are retired first); and the hook on the Git host. */
export const deletedRepository = z.object({
  state: z.enum(['deleted', 'retiring']),
  webhook: z.object({ state: z.enum(['deleted', 'manual', 'delete_failed']), error: z.string().nullish() }),
})

/** Body of POST repositories. */
export type RepositoryInput = { name: string; url: string; provider?: string; api_url?: string; api_token?: string; options?: RepositoryOptions }
/** Body of PUT repositories/{id}: absent members stay; an empty `api_url` clears it. Changing `submodules` rebuilds every indexed branch. */
export type RepositoryUpdate = { name?: string; branches?: BranchFilters; enabled?: boolean; api_url?: string; options?: RepositoryOptions }

export const worker = z.object({
  worker_id: z.string(),
  owner: z.string(),
  hostname: z.string(),
  code_version: z.string(),
  capacity: z.number(),
  active_jobs: z.number(),
  ssh_public_keys: z.array(z.object({ type: z.string(), fingerprint: z.string(), comment: z.string().default('') })),
  last_error_code: z.string().nullish(),
  /** The Git hosts the worker reaches; empty means every allowed host. */
  hosts: z.array(z.string()),
  jobs: z.array(
    z.object({
      id: z.string(),
      kind: z.string(),
      repository_id: z.string(),
      repository: z.string(),
      branch: z.string().nullish(),
      progress: z.string().nullish(),
      started_at: z.string().nullish(),
      lease_expires_at: z.string().nullish(),
    }),
  ),
  online: z.boolean(),
  started_at: z.string(),
  heartbeat_at: z.string(),
  last_lease_at: z.string().nullish(),
})
export type Worker = z.infer<typeof worker>
export const workers = z.object({
  workers: z.array(worker),
  queue: z.object({ queued: z.number(), leased: z.number(), failed_24h: z.number(), max_queued_jobs: z.number() }),
})
export type Workers = z.infer<typeof workers>

/** Host-wide provider API tokens; the tokens themselves are write-only. */
export const apiTokens = z.object({
  tokens: z.array(z.object({ host: z.string(), api_url: z.string().nullish(), created_by: z.string(), created_at: z.string(), updated_at: z.string() })),
  allowed_hosts: z.array(z.string()),
})
export type ApiTokens = z.infer<typeof apiTokens>

/* Service mesh, v2 (crates/broker-control/src/mesh/wire.rs, docs/mesh.md). */

export const MESH_KINDS = ['http', 'grpc', 'graphql', 'topic', 'package', 'database', 'resource'] as const
export type MeshKind = (typeof MESH_KINDS)[number]
export const EDGE_STATUSES = ['resolved', 'drift', 'external', 'unresolved'] as const
export type EdgeStatus = (typeof EDGE_STATUSES)[number]
/** Who recorded an entry of a repository's `.graphit/mesh.yaml`. */
export const MESH_ORIGINS = ['agent', 'person'] as const
export type MeshOrigin = (typeof MESH_ORIGINS)[number]

const evidence = z.object({ path: z.string(), start_line: z.number(), end_line: z.number() })
export type Evidence = z.infer<typeof evidence>
const endpoint = z.object({ system: z.string(), version: z.string() })
export type MeshEndpoint = z.infer<typeof endpoint>

const meshEdge = z.object({
  id: z.string(),
  kind: z.enum(MESH_KINDS),
  identity: z.string(),
  from: endpoint,
  to: endpoint.nullable(),
  status: z.enum(EDGE_STATUSES),
  origins: z.array(z.enum(MESH_ORIGINS)),
  version: z.string().optional(),
  evidence: z.array(evidence).default([]),
  note: z.string().optional(),
})
export type MeshEdge = z.infer<typeof meshEdge>

/** What a graph node stands for: a project, a resource systems connect to, or a system outside Graphit. */
export const NODE_TYPES = ['project', 'resource', 'external'] as const
export type NodeType = (typeof NODE_TYPES)[number]

const systemNode = z.object({
  id: z.string(),
  node: z.enum(NODE_TYPES).default('project'),
  name: z.string().nullable(),
  description: z.string().optional(),
  anonymous: z.boolean(),
  version: z.string().nullable(),
  versions: z.array(z.string()).default([]),
  aliases: z.array(z.string()).default([]),
  labels: z.record(z.string(), z.array(z.string())).default({}),
  interfaces: z.number(),
  dependencies: z.number(),
  updated_at: z.string().optional(),
  /** For a project: whether its mesh is on the Broker. An unmapped one is drawn from the systems that point at it. */
  mapped: z.boolean().default(true),
})
export type SystemNode = z.infer<typeof systemNode>

export const meshGraph = z.object({
  format: z.literal('graphit.mesh.graph/v2'),
  /** The moment in the past this answers for; absent for the latest mesh. */
  as_of: z.string().nullish(),
  scope: z.enum(['local', 'broker']),
  systems: z.array(systemNode),
  edges: z.array(meshEdge),
})
export type MeshGraph = z.infer<typeof meshGraph>

/** The system a dependency points at: a project (with its name when recorded) or an outside system. */
const meshTarget = z.object({
  project: z.string().optional(),
  name: z.string().optional(),
  external: z.string().optional(),
  version: z.string().optional(),
})
export type MeshTarget = z.infer<typeof meshTarget>

const meshItem = z.object({
  kind: z.enum(MESH_KINDS),
  identity: z.string(),
  role: z.string(),
  version: z.string().optional(),
  target: meshTarget.optional(),
  origin: z.enum(MESH_ORIGINS).default('agent'),
  evidence: z.array(evidence).default([]),
  note: z.string().optional(),
})
export type MeshItem = z.infer<typeof meshItem>

const meshExternal = z.object({ id: z.string(), name: z.string(), aliases: z.array(z.string()).default([]), note: z.string().optional() })
export type MeshExternal = z.infer<typeof meshExternal>

/** A revision's number in its system version, and when it was recorded. */
const meshRevisionRef = z.object({ revision: z.number(), recorded_at: z.string() })

export const meshSystem = z.object({
  format: z.literal('graphit.mesh.system/v2'),
  /** The moment in the past this answers for; absent for the latest mesh. */
  as_of: z.string().nullish(),
  system: systemNode,
  revision: meshRevisionRef.nullish(),
  document: z.object({
    format: z.literal('graphit.mesh/v2'),
    project: z.object({ id: z.string(), name: z.string() }),
    version: z.string(),
    commit: z.string().optional(),
    generated_at: z.string(),
    description: z.string().optional(),
    aliases: z.array(z.string()).default([]),
    externals: z.array(meshExternal).default([]),
    interfaces: z.array(meshItem).default([]),
    dependencies: z.array(meshItem).default([]),
  }),
  inbound: z.array(meshEdge),
  outbound: z.array(meshEdge),
})
export type MeshSystem = z.infer<typeof meshSystem>

/* The mesh's history (crates/broker-control/src/mesh/history.rs): every change is a revision that is kept. */

/** One difference between two revisions; `fields` names what differs in a changed entry. */
const meshChange = z.object({
  change: z.enum(['added', 'changed', 'removed']),
  part: z.enum(['description', 'alias', 'external', 'interface', 'dependency']),
  kind: z.enum(MESH_KINDS).optional(),
  identity: z.string().default(''),
  role: z.string().optional(),
  target: z.string().optional(),
  name: z.string().optional(),
  text: z.string().optional(),
  fields: z.array(z.string()).default([]),
})
export type MeshChange = z.infer<typeof meshChange>

const meshRevision = meshRevisionRef.extend({
  commit: z.string().optional(),
  latest: z.boolean(),
  /** The version left the mesh here: its branch is no longer indexed. */
  retired: z.boolean().default(false),
  added: z.number(),
  changed: z.number(),
  removed: z.number(),
  /** The first changes from the revision before; the counts cover all of them. */
  changes: z.array(meshChange),
})
export type MeshRevision = z.infer<typeof meshRevision>

const meshProject = z.object({ id: z.string(), name: z.string() })

/** A page of one system version's revisions, newest first. */
export const meshHistory = z.object({
  format: z.literal('graphit.mesh.history/v1'),
  system: meshProject,
  version: z.string(),
  versions: z.array(z.string()),
  revisions: z.array(meshRevision),
  next: z.number().nullable(),
})
export type MeshHistory = z.infer<typeof meshHistory>

export const meshComparison = z.object({
  format: z.literal('graphit.mesh.compare/v1'),
  system: meshProject,
  version: z.string(),
  from: meshRevisionRef,
  to: meshRevisionRef,
  changes: z.array(meshChange),
})
export type MeshComparison = z.infer<typeof meshComparison>

/** An entry of any revision a search found: `current` when the latest one still has it. */
const meshHit = z.object({
  system: meshProject,
  version: z.string(),
  part: meshChange.shape.part,
  kind: z.enum(MESH_KINDS).optional(),
  identity: z.string().default(''),
  target: z.string().optional(),
  name: z.string().optional(),
  text: z.string().optional(),
  current: z.boolean(),
  first: meshRevisionRef,
  last: meshRevisionRef,
  removed: meshRevisionRef.optional(),
})
export type MeshHit = z.infer<typeof meshHit>

export const meshSearch = z.object({ format: z.literal('graphit.mesh.search/v1'), query: z.string(), total: z.number(), hits: z.array(meshHit) })
export type MeshSearch = z.infer<typeof meshSearch>
