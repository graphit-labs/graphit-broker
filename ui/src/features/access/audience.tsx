import { useTranslation } from 'react-i18next'
import { Bot, Building2, Fingerprint, Globe2, UserRound, Users, UsersRound } from 'lucide-react'
import type { GrantRule, LocalUser } from '@/api/schemas'

const ICON_CLASS = 'size-4 shrink-0 text-fg-muted'

export function AudienceIcon({ access, user }: { access: GrantRule['access']; user?: LocalUser }) {
  switch (access) {
    case 'user':
      return user?.kind === 'service' ? <Bot aria-hidden className={ICON_CLASS} /> : <UserRound aria-hidden className={ICON_CLASS} />
    case 'team':
      return <Users aria-hidden className={ICON_CLASS} />
    case 'organization':
      return <Building2 aria-hidden className={ICON_CLASS} />
    case 'subject':
      return <Fingerprint aria-hidden className={ICON_CLASS} />
    case 'authenticated':
      return <UsersRound aria-hidden className={ICON_CLASS} />
    default:
      return <Globe2 aria-hidden className={ICON_CLASS} />
  }
}

/** "Ana Souza", "Team platform", "Everyone signed in"… */
export function useAudienceLabel() {
  const { t } = useTranslation()
  return (rule: Pick<GrantRule, 'access' | 'principal'>, users: LocalUser[] = []) => {
    const user = users.find((u) => u.username === rule.principal)
    switch (rule.access) {
      case 'user':
        return user?.name ?? rule.principal ?? ''
      case 'team':
        return t('audience.team', { name: rule.principal })
      case 'organization':
        return t('audience.organization', { name: rule.principal })
      case 'subject':
        return t('audience.subject', { name: rule.principal })
      default:
        return t(`audience.${rule.access}`)
    }
  }
}

export function Audience({ rule, users }: { rule: Pick<GrantRule, 'access' | 'principal'>; users: LocalUser[] }) {
  const label = useAudienceLabel()
  const user = users.find((u) => u.username === rule.principal)
  return (
    <span className="inline-flex min-w-0 items-center gap-1.5">
      <AudienceIcon access={rule.access} user={user} />
      <span className="truncate font-medium">{label(rule, users)}</span>
      {rule.access === 'user' && user && user.name && <span className="hidden truncate font-mono text-xs text-fg-muted sm:inline">{user.username}</span>}
    </span>
  )
}

/** Teams known to the console: from local users and from team grants. */
export function knownTeams(users: LocalUser[], rules: GrantRule[]): string[] {
  return [...new Set([...users.flatMap((u) => u.teams ?? []), ...rules.filter((r) => r.access === 'team' && r.principal).map((r) => r.principal!)])].sort()
}
