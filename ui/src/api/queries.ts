import { keepPreviousData, queryOptions, useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { get, send } from './client'
import * as s from './schemas'

/* React Query hooks over the Broker admin API. */

const enc = encodeURIComponent

export const loginOptionsQuery = queryOptions({
  queryKey: ['login-options'],
  queryFn: ({ signal }) => get(`${s.API}/login-options`, s.loginOptions, signal),
  staleTime: Infinity,
})

export const sessionQuery = queryOptions({
  queryKey: ['session'],
  queryFn: ({ signal }) => get(`${s.API}/session`, s.session, signal),
  staleTime: 5 * 60_000,
  retry: false,
})

export function useMyProjects(enabled = true) {
  return useQuery({ queryKey: ['projects'], queryFn: ({ signal }) => get(`${s.API}/projects`, s.projects, signal), enabled })
}

export function useGrants(enabled = true) {
  return useQuery({ queryKey: ['grants'], queryFn: ({ signal }) => get(`${s.API}/grants`, s.grants, signal), enabled })
}

export function useLocalUsers(enabled = true) {
  return useQuery({ queryKey: ['local-users'], queryFn: ({ signal }) => get(`${s.API}/local-users`, s.localUsers, signal), enabled })
}

/** "What can X do on project Y", evaluated by the Broker's own authorization code. */
export function useAccess(principal: string, project: string) {
  return useQuery({
    queryKey: ['access', principal, project],
    queryFn: ({ signal }) => {
      const params = new URLSearchParams({ principal })
      if (project) params.set('project', project)
      return get(`${s.API}/access?${params}`, s.access, signal)
    },
    enabled: !!principal,
    staleTime: 0,
  })
}

/** Who loses what if a grant is removed. */
export function useImpact(id: string | null) {
  return useQuery({
    queryKey: ['impact', id],
    queryFn: ({ signal }) => get(`${s.API}/grants/${enc(id!)}/impact`, s.impact, signal),
    enabled: !!id,
    staleTime: 0,
  })
}

export type GrantInput = Omit<s.GrantRule, 'id'> & { id: string }

function grantWritten(client: ReturnType<typeof useQueryClient>, doc: s.Grants) {
  client.setQueryData(['grants'], doc)
  void client.invalidateQueries({ queryKey: ['projects'] })
  void client.invalidateQueries({ queryKey: ['access'] })
}

/** Create (POST) or replace (PUT) one grant; every write answers with the whole document. */
export function useSaveGrant() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: ({ rule, create }: { rule: GrantInput; create: boolean }) =>
      create ? send('POST', `${s.API}/grants`, rule, s.grants) : send('PUT', `${s.API}/grants/${enc(rule.id)}`, rule, s.grants),
    onSuccess: (doc) => grantWritten(client, doc),
  })
}

export function useDeleteGrant() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => send('DELETE', `${s.API}/grants/${enc(id)}`, undefined, s.grants),
    onSuccess: (doc) => grantWritten(client, doc),
  })
}

// ── People & services ───────────────────────────────────────────────────────

function useUsersWrite<T>(fn: (input: T) => Promise<unknown>) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: fn,
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['local-users'] })
      void client.invalidateQueries({ queryKey: ['access'] })
      void client.invalidateQueries({ queryKey: ['role-assignments'] })
    },
  })
}

export const useCreateUser = () => useUsersWrite((input: s.UserInput) => send('POST', `${s.API}/local-users`, input, s.empty))
export const useUpdateUser = () =>
  useUsersWrite(({ username, input }: { username: string; input: s.UserInput }) => send('PUT', `${s.API}/local-users/${enc(username)}`, input, s.empty))
export const useDeleteUser = () => useUsersWrite((username: string) => send('DELETE', `${s.API}/local-users/${enc(username)}`, undefined, s.empty))
export const useResetMfa = () => useUsersWrite((username: string) => send('POST', `${s.API}/local-users/${enc(username)}/mfa/reset`, undefined, s.empty))

/** The update body that keeps everything about `user` except `patch`. Admin roles survive. */
export function userInput(user: s.LocalUser, patch: Partial<s.UserInput> = {}): s.UserInput {
  return {
    username: user.username,
    subject: user.subject,
    kind: user.kind,
    name: user.name ?? '',
    email: user.email ?? '',
    organization: user.organization ?? '',
    teams: user.teams ?? [],
    roles: user.roles.filter((r) => r !== 'user'),
    enabled: user.enabled,
    ...patch,
  }
}

export function useCredentials(username: string | null) {
  return useQuery({
    queryKey: ['credentials', username],
    queryFn: ({ signal }) => get(`${s.API}/local-users/${enc(username!)}/credentials`, s.credentials, signal),
    enabled: !!username,
  })
}

export function useIssueCredential(username: string) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (input: { scopes?: string[]; expires_in?: number; client_id?: string }) =>
      send('POST', `${s.API}/local-users/${enc(username)}/credentials`, input, s.issuedCredential),
    onSuccess: () => void client.invalidateQueries({ queryKey: ['credentials', username] }),
  })
}

export function useRevokeCredential(username: string) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => send('DELETE', `${s.API}/local-users/${enc(username)}/credentials/${enc(id)}`, undefined, s.empty),
    onSuccess: () => void client.invalidateQueries({ queryKey: ['credentials', username] }),
  })
}

// ── Admins ──────────────────────────────────────────────────────────────────

export function useRoles(enabled = true) {
  return useQuery({ queryKey: ['roles'], queryFn: ({ signal }) => get(`${s.API}/roles`, s.roles, signal), enabled })
}

export function useAssignments(enabled = true) {
  return useQuery({ queryKey: ['role-assignments'], queryFn: ({ signal }) => get(`${s.API}/role-assignments`, s.assignments, signal), enabled })
}

function useRbacWrite<T>(fn: (input: T) => Promise<unknown>) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: fn,
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['roles'] })
      void client.invalidateQueries({ queryKey: ['role-assignments'] })
      void client.invalidateQueries({ queryKey: ['local-users'] })
    },
  })
}

export const useAssign = () => useRbacWrite((a: { subject: string; role: string }) => send('POST', `${s.API}/role-assignments`, a, s.empty))
export const useUnassign = () => useRbacWrite((a: { subject: string; role: string }) => send('DELETE', `${s.API}/role-assignments`, a, s.empty))
export const useSaveRole = () =>
  useRbacWrite(({ name, permissions }: { name: string; permissions: string[] }) => send('PUT', `${s.API}/roles/${enc(name)}`, { permissions }, s.empty))
export const useDeleteRole = () => useRbacWrite((name: string) => send('DELETE', `${s.API}/roles/${enc(name)}`, undefined, s.empty))

// ── Platform, instructions & required artifacts ─────────────────────────────

export function useStatus() {
  return useQuery({ queryKey: ['status'], queryFn: ({ signal }) => get(`${s.API}/status`, s.status, signal), refetchInterval: 30_000 })
}

export function useConfig(enabled: boolean) {
  return useQuery({ queryKey: ['config'], queryFn: ({ signal }) => get(`${s.API}/config`, s.config, signal), enabled, staleTime: Infinity })
}

export function useInstructions() {
  return useQuery({ queryKey: ['instructions'], queryFn: ({ signal }) => get(`${s.API}/agent-instructions`, s.instructions, signal) })
}

export function useSaveInstructions() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (doc: s.Instructions) => send('PUT', `${s.API}/agent-instructions`, doc, s.instructions),
    onSuccess: (doc) => client.setQueryData(['instructions'], doc),
  })
}

export function useUsage(days: number) {
  return useQuery({
    queryKey: ['usage', days],
    queryFn: ({ signal }) => get(`${s.API}/usage?days=${days}`, s.usageSummary, signal),
    placeholderData: keepPreviousData,
    refetchInterval: 60_000,
  })
}

export function useUsageSettings() {
  return useQuery({ queryKey: ['usage-settings'], queryFn: ({ signal }) => get(`${s.API}/usage/settings`, s.usageSettings, signal) })
}

export function useSaveUsageSettings() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (doc: s.UsageSettings) => send('PUT', `${s.API}/usage/settings`, doc, s.usageSettings),
    onSuccess: (doc) => client.setQueryData(['usage-settings'], doc),
  })
}

export function useRequiredArtifacts() {
  return useQuery({ queryKey: ['required-artifacts'], queryFn: ({ signal }) => get(`${s.API}/required-artifacts`, s.requiredArtifacts, signal) })
}

export function useSaveRequiredArtifacts() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (doc: s.RequiredArtifacts) => send('PUT', `${s.API}/required-artifacts`, doc, s.requiredArtifacts),
    onSuccess: (doc) => client.setQueryData(['required-artifacts'], doc),
  })
}

export function useLogout() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: () => send('POST', '/admin/auth/logout', undefined, s.empty),
    onSettled: () => {
      client.removeQueries()
      void client.invalidateQueries({ queryKey: ['session'] })
    },
  })
}

// ── Repository indexing ─────────────────────────────────────────────────────

/** Jobs move on their own, so indexing views poll while they are open. */
const POLL = 5_000

export function useRepositories() {
  return useQuery({ queryKey: ['repositories'], queryFn: ({ signal }) => get(`${s.API}/repositories`, s.repositories, signal), refetchInterval: POLL })
}
export function useRepository(id: string | undefined) {
  return useQuery({
    queryKey: ['repositories', id],
    queryFn: ({ signal }) => get(`${s.API}/repositories/${enc(id!)}`, s.repositoryDetail, signal),
    enabled: !!id,
    refetchInterval: POLL,
  })
}
export function useWorkers() {
  return useQuery({ queryKey: ['indexing-workers'], queryFn: ({ signal }) => get(`${s.API}/indexing/workers`, s.workers, signal), refetchInterval: POLL })
}
export function useApiTokens() {
  return useQuery({ queryKey: ['indexing-api-tokens'], queryFn: ({ signal }) => get(`${s.API}/indexing/api-tokens`, s.apiTokens, signal) })
}
function useRepositoryWrite<T, R>(fn: (input: T) => Promise<R>) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: fn,
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['repositories'] })
      void client.invalidateQueries({ queryKey: ['grants'] })
    },
  })
}
export const useRegisterRepository = () => useRepositoryWrite((input: s.RepositoryInput) => send('POST', `${s.API}/repositories`, input, s.registeredRepository))
export const useUpdateRepository = () =>
  useRepositoryWrite(({ id, input }: { id: string; input: s.RepositoryUpdate }) => send('PUT', `${s.API}/repositories/${enc(id)}`, input, s.repositoryEnvelope))
/** `retire`: take every branch out of the Hub first; the repository goes once their payloads are purged. */
export const useDeleteRepository = () =>
  useRepositoryWrite(({ id, retire }: { id: string; retire: boolean }) =>
    send('DELETE', `${s.API}/repositories/${enc(id)}${retire ? '?retire=true' : ''}`, undefined, s.deletedRepository),
  )
export const useProbeRepository = () => useRepositoryWrite((id: string) => send('POST', `${s.API}/repositories/${enc(id)}/probe`, undefined, s.jobEnvelope))
export const useConfirmProject = () =>
  useRepositoryWrite(({ id, project }: { id: string; project: { id: string; name: string } }) =>
    send('PUT', `${s.API}/repositories/${enc(id)}/project`, project, s.repositoryEnvelope),
  )
export const useScanRepository = () => useRepositoryWrite((id: string) => send('POST', `${s.API}/repositories/${enc(id)}/scan`, undefined, s.jobEnvelope))
export const useReindexBranch = () =>
  useRepositoryWrite(({ id, hash, force }: { id: string; hash: string; force: boolean }) =>
    send('POST', `${s.API}/repositories/${enc(id)}/branches/${enc(hash)}/reindex`, { force }, s.jobEnvelope),
  )
export const usePruneBranch = () =>
  useRepositoryWrite(({ id, hash }: { id: string; hash: string }) => send('POST', `${s.API}/repositories/${enc(id)}/branches/${enc(hash)}/prune`, undefined, s.jobEnvelope))
export const useRotateWebhookSecret = () =>
  useRepositoryWrite((id: string) => send('POST', `${s.API}/repositories/${enc(id)}/webhook-secret`, undefined, s.webhookSecret))
/** Create the webhook through the provider API (again). */
export const useInstallWebhook = () => useRepositoryWrite((id: string) => send('POST', `${s.API}/repositories/${enc(id)}/webhook`, undefined, s.webhookEnvelope))
export const useSetRepositoryToken = () =>
  useRepositoryWrite(({ id, token }: { id: string; token: string }) => send('PUT', `${s.API}/repositories/${enc(id)}/api-token`, { token }, s.empty))
export const useClearRepositoryToken = () => useRepositoryWrite((id: string) => send('DELETE', `${s.API}/repositories/${enc(id)}/api-token`, undefined, s.empty))
export const useRetryJob = () => useRepositoryWrite((id: string) => send('POST', `${s.API}/indexing/jobs/${enc(id)}/retry`, undefined, s.jobEnvelope))

/** Host tokens change where every repository on that host takes its token from. */
function useApiTokenWrite<T>(fn: (input: T) => Promise<unknown>) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: fn,
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ['indexing-api-tokens'] })
      void client.invalidateQueries({ queryKey: ['repositories'] })
    },
  })
}
export const useSetApiToken = () =>
  useApiTokenWrite(({ host, token, api_url }: { host: string; token: string; api_url?: string }) =>
    send('PUT', `${s.API}/indexing/api-tokens/${enc(host)}`, { token, ...(api_url ? { api_url } : {}) }, s.empty),
  )
export const useDeleteApiToken = () => useApiTokenWrite((host: string) => send('DELETE', `${s.API}/indexing/api-tokens/${enc(host)}`, undefined, s.empty))

/* Service mesh: the graph is read whole; a system's detail on selection. */

/** A query string without the parameters that are not set. */
const query = (values: Record<string, string | number | null | undefined>) => {
  const set = Object.entries(values).flatMap(([key, value]) => (value === null || value === undefined ? [] : [[key, String(value)]]))
  return set.length > 0 ? `?${new URLSearchParams(set)}` : ''
}

/** The mesh now, or as it was `at` a past moment. */
export function useMesh(version: 'default' | 'all', at?: string) {
  return useQuery({
    queryKey: ['mesh', version, at ?? null],
    queryFn: ({ signal }) => get(`${s.API}/mesh${query({ version, at })}`, s.meshGraph, signal),
  })
}

export function useMeshSystem(id: string | null, version: string | null, at?: string) {
  return useQuery({
    queryKey: ['mesh-system', id, version, at ?? null],
    queryFn: ({ signal }) => get(`${s.API}/mesh/projects/${enc(id!)}${query({ version, at })}`, s.meshSystem, signal),
    enabled: !!id && !id.startsWith('anon:'),
  })
}

/** A system version's revisions, newest first, a page at a time. */
export function useMeshHistory(id: string, version: string) {
  return useInfiniteQuery({
    queryKey: ['mesh-history', id, version],
    queryFn: ({ signal, pageParam }) => get(`${s.API}/mesh/projects/${enc(id)}/history${query({ version, before: pageParam })}`, s.meshHistory, signal),
    initialPageParam: undefined as number | undefined,
    getNextPageParam: (page) => page.next ?? undefined,
  })
}

/** What changed in a system version from a revision to its latest one. */
export function useMeshCompare(id: string, version: string, from: number | null) {
  return useQuery({
    queryKey: ['mesh-compare', id, version, from],
    queryFn: ({ signal }) => get(`${s.API}/mesh/projects/${enc(id)}/compare${query({ version, from })}`, s.meshComparison, signal),
    enabled: from !== null,
  })
}

/** Entries of every revision, current or removed, that match a text. */
export function useMeshSearch(text: string) {
  return useQuery({
    queryKey: ['mesh-search', text],
    queryFn: ({ signal }) => get(`${s.API}/mesh/search${query({ q: text })}`, s.meshSearch, signal),
    enabled: text.length > 0,
    placeholderData: keepPreviousData,
  })
}
