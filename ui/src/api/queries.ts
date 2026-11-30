import { queryOptions, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { get, send } from './client'
import * as s from './schemas'

/* React Query hooks over the Broker admin API. */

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

export function useMyProjects() {
  return useQuery({ queryKey: ['projects'], queryFn: ({ signal }) => get(`${s.API}/projects`, s.projects, signal) })
}

/** Project names come from the Hub catalogue; the admin API only knows ids. */
export function useProjectNames() {
  return useQuery({
    queryKey: ['catalog'],
    queryFn: ({ signal }) => get('/v1/hub/catalog/projects?limit=100', s.catalog, signal),
    staleTime: 5 * 60_000,
    select: (data) => new Map(data.projects.map((p) => [p.id, p.name])),
  })
}

export function useCatalog() {
  return useQuery({
    queryKey: ['catalog'],
    queryFn: ({ signal }) => get('/v1/hub/catalog/projects?limit=100', s.catalog, signal),
    staleTime: 5 * 60_000,
  })
}

export function useGrants(enabled = true) {
  return useQuery({ queryKey: ['grants'], queryFn: ({ signal }) => get(`${s.API}/grants`, s.grants, signal), enabled })
}

export function useLocalUsers(enabled = true) {
  return useQuery({ queryKey: ['local-users'], queryFn: ({ signal }) => get(`${s.API}/local-users`, s.localUsers, signal), enabled })
}

export type GrantInput = Omit<s.GrantRule, 'id'> & { id: string }

/** Create (POST) or replace (PUT) one grant; every write answers with the whole document. */
export function useSaveGrant() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: ({ rule, create }: { rule: GrantInput; create: boolean }) =>
      create
        ? send('POST', `${s.API}/grants`, rule, s.grants)
        : send('PUT', `${s.API}/grants/${encodeURIComponent(rule.id)}`, rule, s.grants),
    onSuccess: (doc) => {
      client.setQueryData(['grants'], doc)
      void client.invalidateQueries({ queryKey: ['projects'] })
    },
  })
}

export function useDeleteGrant() {
  const client = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => send('DELETE', `${s.API}/grants/${encodeURIComponent(id)}`, undefined, s.grants),
    onSuccess: (doc) => {
      client.setQueryData(['grants'], doc)
      void client.invalidateQueries({ queryKey: ['projects'] })
    },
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
