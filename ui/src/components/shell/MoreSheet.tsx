import { NavLink } from 'react-router'
import { useTranslation } from 'react-i18next'
import { ChevronRight } from 'lucide-react'
import { PRIMARY_TABS, visibleNav } from '@/app/nav'
import { useSession } from '@/app/session'
import { Sheet } from '@/components/ui/dialog'
import { Separator } from '@/components/ui/separator'
import { MockSwitches } from '@/mocks/DevControls'
import { cn } from '@/lib/utils'
import { AccountSummary, SignOutButton } from './AccountMenu'
import { InlinePreferences } from './Preferences'

/** Phone sheet with the secondary areas, preferences and account. */
export function MoreSheet({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const { t } = useTranslation()
  const { can } = useSession()
  const secondary = visibleNav(can).slice(PRIMARY_TABS)

  return (
    <Sheet open={open} onOpenChange={onOpenChange} title={t('nav.more')} mobile>
      <div className="grid gap-4 overflow-y-auto px-5 pb-6 pt-2">
        {secondary.length > 0 && (
          <ul className="grid">
          {secondary.map((area) => (
            <li key={area.id}>
              <NavLink
                to={area.path}
                onClick={() => onOpenChange(false)}
                className={({ isActive }) =>
                  cn('flex min-h-12 items-center gap-3 rounded-md px-2 font-medium hover:bg-surface-2', isActive && 'text-accent')
                }
              >
                <area.icon aria-hidden className="size-5 text-fg-muted" />
                <span className="flex-1">{t(`nav.${area.id}`)}</span>
                <ChevronRight aria-hidden className="size-4 text-fg-subtle" />
              </NavLink>
            </li>
          ))}
          </ul>
        )}
        {secondary.length > 0 && <Separator />}
        <InlinePreferences />
        <Separator />
        <div className="-mx-2">
          <AccountSummary />
          <SignOutButton />
        </div>
        {import.meta.env.DEV && import.meta.env.MODE !== 'broker' && <MockSwitches />}
      </div>
    </Sheet>
  )
}
