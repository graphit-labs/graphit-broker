import { useTranslation } from 'react-i18next'
import { FlaskConical, LogOut, UserRound } from 'lucide-react'
import { useLogout } from '@/api/queries'
import { useSession } from '@/app/session'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Tooltip } from '@/components/ui/tooltip'
import { MOCK_SCENARIOS, mockScenario, mockUser, setMock } from '@/mocks/control'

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
        {import.meta.env.DEV && (
          <>
            <DropdownMenuSeparator />
            <MockMenu />
          </>
        )}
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

/** Dev-only: who the mock Broker thinks is signed in, and which data it serves. */
function MockMenu() {
  const { t } = useTranslation()
  return (
    <DropdownMenuSub>
      <DropdownMenuSubTrigger>
        <FlaskConical />
        {t('mock.title')}
      </DropdownMenuSubTrigger>
      <DropdownMenuSubContent className="w-56">
        <DropdownMenuLabel>{t('mock.user')}</DropdownMenuLabel>
        <DropdownMenuRadioGroup value={mockUser()} onValueChange={(v) => setMock('user', v)}>
          <DropdownMenuRadioItem value="ana.souza">{t('mock.admin')}</DropdownMenuRadioItem>
          <DropdownMenuRadioItem value="bruno.lima">{t('mock.plainUser')}</DropdownMenuRadioItem>
        </DropdownMenuRadioGroup>
        <DropdownMenuSeparator />
        <DropdownMenuLabel>{t('mock.data')}</DropdownMenuLabel>
        <DropdownMenuRadioGroup value={mockScenario()} onValueChange={(v) => setMock('scenario', v)}>
          {MOCK_SCENARIOS.map((scenario) => (
            <DropdownMenuRadioItem key={scenario} value={scenario}>
              {t(`mock.scenarios.${scenario}`)}
            </DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuSubContent>
    </DropdownMenuSub>
  )
}
