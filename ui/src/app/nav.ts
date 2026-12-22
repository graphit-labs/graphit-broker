import { BarChart3, FolderGit2, Gauge, GitBranch, KeyRound, Network, PackageCheck, ScrollText, ShieldCheck, Users, type LucideIcon } from 'lucide-react'
import type { Permission } from '@/api/schemas'

export type NavArea = {
  id: 'projects' | 'mesh' | 'access' | 'people' | 'admins' | 'repositories' | 'platform' | 'usage' | 'instructions' | 'artifacts'
  path: string
  icon: LucideIcon
  /** The session needs this permission to see the area at all. */
  permission: Permission
}

// Ordered by role: every user, access admins, user admins, role admins, platform admins.
export const NAV: NavArea[] = [
  { id: 'projects', path: '/projects', icon: FolderGit2, permission: 'projects.read' },
  { id: 'mesh', path: '/mesh', icon: Network, permission: 'projects.read' },
  { id: 'access', path: '/access', icon: KeyRound, permission: 'grants.read' },
  { id: 'people', path: '/people', icon: Users, permission: 'users.read' },
  { id: 'admins', path: '/admins', icon: ShieldCheck, permission: 'roles.read' },
  { id: 'repositories', path: '/repositories', icon: GitBranch, permission: 'repositories.read' },
  { id: 'platform', path: '/platform', icon: Gauge, permission: 'configuration.read' },
  { id: 'usage', path: '/usage', icon: BarChart3, permission: 'configuration.read' },
  { id: 'instructions', path: '/instructions', icon: ScrollText, permission: 'configuration.read' },
  { id: 'artifacts', path: '/required-artifacts', icon: PackageCheck, permission: 'configuration.read' },
]

/** Phone tab bar holds at most this many areas; the rest go to "More". */
export const PRIMARY_TABS = 3

export function visibleNav(can: (permission: Permission) => boolean): NavArea[] {
  return NAV.filter((area) => can(area.permission))
}
