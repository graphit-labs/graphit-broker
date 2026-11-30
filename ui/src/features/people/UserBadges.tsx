import { useTranslation } from 'react-i18next'
import type { LocalUser } from '@/api/schemas'
import { Badge } from '@/components/ui/badge'
import { isAdmin } from './labels'

/** State at a glance: admin, turned off, MFA pending, password change pending, service. */
export function UserBadges({ user }: { user: LocalUser }) {
  const { t } = useTranslation()
  return (
    <>
      {user.kind === 'service' && <Badge tone="outline">{t('people.badges.service')}</Badge>}
      {isAdmin(user) && <Badge tone="accent">{t('people.badges.admin')}</Badge>}
      {!user.enabled && <Badge tone="danger">{t('people.badges.disabled')}</Badge>}
      {user.kind === 'human' && !user.mfa_enabled && user.enabled && <Badge tone="warning">{t('people.badges.mfa')}</Badge>}
      {user.password_change_required && user.enabled && <Badge tone="info">{t('people.badges.password')}</Badge>}
    </>
  )
}
