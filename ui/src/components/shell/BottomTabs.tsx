import { NavLink, useLocation } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Menu } from 'lucide-react'
import { PRIMARY_TABS, visibleNav } from '@/app/nav'
import { useSession } from '@/app/session'
import { cn } from '@/lib/utils'

const tab =
  'flex min-h-14 min-w-0 flex-1 flex-col items-center justify-center gap-0.5 whitespace-nowrap px-1 text-xs font-medium text-fg-muted transition-colors'

/** Phone navigation: the main areas as tabs, the rest behind "More". */
export function BottomTabs({ onMore, moreOpen }: { onMore: () => void; moreOpen: boolean }) {
  const { t } = useTranslation()
  const { can } = useSession()
  const { pathname } = useLocation()
  const areas = visibleNav(can)
  const primary = areas.slice(0, PRIMARY_TABS)
  const secondaryActive = areas.slice(PRIMARY_TABS).some((area) => pathname.startsWith(area.path))

  return (
    <nav aria-label={t('nav.label')} className="shrink-0 border-t bg-surface safe-bottom md:hidden">
      <ul className="flex">
        {primary.map((area) => (
          <li key={area.id} className="flex flex-1">
            <NavLink to={area.path} className={({ isActive }) => cn(tab, isActive && 'text-accent')}>
              <area.icon aria-hidden className="size-5" />
              {/* Short labels fit one line at 360 px; the full name stays for screen readers. */}
              <span aria-hidden>{t(`nav.short.${area.id}`)}</span>
              <span className="sr-only">{t(`nav.${area.id}`)}</span>
            </NavLink>
          </li>
        ))}
        <li className="flex flex-1">
          <button
            type="button"
            onClick={onMore}
            aria-haspopup="dialog"
            aria-expanded={moreOpen}
            className={cn(tab, (secondaryActive || moreOpen) && 'text-accent')}
          >
            <Menu aria-hidden className="size-5" />
            {t('nav.more')}
          </button>
        </li>
      </ul>
    </nav>
  )
}
