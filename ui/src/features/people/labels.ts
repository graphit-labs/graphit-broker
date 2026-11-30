import type { LocalUser } from '@/api/schemas'

export const displayName = (u: Pick<LocalUser, 'name' | 'username'>) => u.name || u.username
export const isAdmin = (u: LocalUser) => u.roles.includes('admin')
/** Roles other than the built-in `user`, which everyone holds. */
export const extraRoles = (u: LocalUser) => u.roles.filter((r) => r !== 'user')

export type PeopleFilter = 'all' | 'disabled' | 'mfa' | 'password'
export type KindFilter = 'all' | 'human' | 'service'

export function matchesFilter(u: LocalUser, kind: KindFilter, filter: PeopleFilter, query: string): boolean {
  if (kind !== 'all' && u.kind !== kind) return false
  if (filter === 'disabled' && u.enabled) return false
  if (filter === 'mfa' && (u.kind !== 'human' || u.mfa_enabled)) return false
  if (filter === 'password' && !u.password_change_required) return false
  if (!query) return true
  return [u.username, u.name, u.email, u.organization, ...(u.teams ?? [])].some((v) => v?.toLowerCase().includes(query))
}

/** Teams known from local accounts, with their members, sorted by name. */
export function teamsOf(users: LocalUser[]): Array<{ name: string; members: LocalUser[] }> {
  const names = [...new Set(users.flatMap((u) => u.teams ?? []))].sort()
  return names.map((name) => ({ name, members: users.filter((u) => u.teams?.includes(name)) }))
}
