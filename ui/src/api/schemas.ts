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
] as const
export type Permission = (typeof PERMISSIONS)[number]

export const loginOptions = z.object({
  oidc_providers: z.array(z.object({ id: z.string(), name: z.string() })),
  local: z.boolean(),
  captcha: z.object({ provider: z.enum(['turnstile', 'recaptcha']), site_key: z.string(), action: z.string().optional() }).optional(),
})
export type LoginOptions = z.infer<typeof loginOptions>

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
  projects: z.array(z.object({ id: z.string(), capabilities: z.array(z.string()) })),
  all_projects: z.boolean(),
  authorization_revision: z.number(),
  provider_command: z.string(),
})
export type MyProjects = z.infer<typeof projects>

/** GET /v1/hub/catalog/projects: the only place project names live (Hub metadata). */
export const catalog = z.object({
  projects: z.array(z.object({ id: z.string(), name: z.string() })),
  next_cursor: z.string().optional(),
})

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
})
export type GrantRule = z.infer<typeof grantRule>

export const grants = z.object({
  v: z.number(),
  revision: z.number(),
  updated_at: z.string(),
  rules: z.array(grantRule),
})
export type Grants = z.infer<typeof grants>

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
  revision: z.number(),
  created_at: z.string(),
  updated_at: z.string(),
})
export type LocalUser = z.infer<typeof localUser>
export const localUsers = z.object({ users: z.array(localUser) })

export const empty = z.unknown()
