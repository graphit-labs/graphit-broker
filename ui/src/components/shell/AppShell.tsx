import { useState } from 'react'
import { Outlet, useLocation } from 'react-router'
import { useTranslation } from 'react-i18next'
import { PaletteProvider } from '@/app/palette'
import { useMediaQuery } from '@/lib/use-media'
import { storage, store } from '@/lib/utils'
import { BottomTabs } from './BottomTabs'
import { CommandPalette } from './CommandPalette'
import { MoreSheet } from './MoreSheet'
import { NavRail } from './NavRail'
import { TopBar } from './TopBar'

export function AppShell() {
  const { t } = useTranslation()
  const desktop = useMediaQuery('(min-width: 64rem)')
  const [railCollapsed, setRailCollapsed] = useState(() => storage('broker.rail') === 'collapsed')
  const [moreOpen, setMoreOpen] = useState(false)
  const { pathname } = useLocation()

  // Tablets always get the icon rail; desktops follow the saved choice.
  const collapsed = !desktop || railCollapsed
  const toggleRail = () => {
    store('broker.rail', railCollapsed ? 'expanded' : 'collapsed')
    setRailCollapsed(!railCollapsed)
  }

  return (
    <PaletteProvider>
      <a
        href="#main"
        className="sr-only z-[70] rounded-md bg-accent px-3 py-2 text-accent-fg focus:not-sr-only focus:fixed focus:left-2 focus:top-2"
      >
        {t('nav.skip')}
      </a>
      <div className="flex h-dvh overflow-hidden bg-bg">
        <NavRail collapsed={collapsed} canToggle={desktop} onToggle={toggleRail} />
        <div className="flex min-w-0 flex-1 flex-col">
          <TopBar />
          <main id="main" tabIndex={-1} key={pathname.split('/')[1]} className="relative min-h-0 flex-1 overflow-y-auto outline-none scrollbar-thin">
            <Outlet />
          </main>
          <BottomTabs onMore={() => setMoreOpen(true)} moreOpen={moreOpen} />
        </div>
      </div>
      <MoreSheet open={moreOpen} onOpenChange={setMoreOpen} />
      <CommandPalette />
    </PaletteProvider>
  )
}
