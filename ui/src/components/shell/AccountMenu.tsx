import { useTranslation } from 'react-i18next'
import { LogOut, UserRound } from 'lucide-react'
import { useLogout } from '@/api/queries'
import { useSession } from '@/app/session'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Tooltip } from '@/components/ui/tooltip'
import { MockMenu } from '@/mocks/DevControls'

function initials(name: string) {
  return name
    .split(/[.\s_-]+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0]!.toUpperCase())
    .join('')
}

export function AccountMenu() {
  const { t } = useTranslation()
  const { session } = useSession()
  const logout = useLogout()
  const display = session.name ?? session.username ?? session.subject
  return (
    <DropdownMenu>
      <Tooltip content={t('account.label')}>
        <DropdownMenuTrigger asChild>
          <Button variant="ghost" size="icon" aria-label={t('account.label')} className="rounded-full">
            {display ? (
              <span className="inline-flex size-7 items-center justify-center rounded-full bg-accent-soft text-xs font-semibold text-accent-soft-fg">
                {initials(display)}
              </span>
            ) : (
              <UserRound />
            )}
          </Button>
        </DropdownMenuTrigger>
      </Tooltip>
      <DropdownMenuContent className="w-64">
        <AccountSummary />
        <DropdownMenuSeparator />
        <DropdownMenuItem onSelect={() => logout.mutate()}>
          <LogOut />
          {t('account.signOut')}
        </DropdownMenuItem>
        {import.meta.env.DEV && import.meta.env.MODE !== 'broker' && <MockMenu />}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

export function AccountSummary() {
  const { t } = useTranslation()
  const { session, isAdmin } = useSession()
  return (
    <div className="px-2 py-1.5">
      <p className="truncate font-medium">{session.name ?? session.username ?? session.subject}</p>
      {session.email && <p className="truncate text-sm text-fg-muted">{session.email}</p>}
      <p className="text-sm text-fg-muted">{isAdmin ? t('account.admin') : t('account.member')}</p>
    </div>
  )
}

export function SignOutButton() {
  const { t } = useTranslation()
  const logout = useLogout()
  return (
    <Button variant="ghost" className="mt-1 w-full justify-start" onClick={() => logout.mutate()} disabled={logout.isPending}>
      <LogOut />
      {t('account.signOut')}
    </Button>
  )
}
