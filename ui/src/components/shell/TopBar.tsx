import { useTranslation } from 'react-i18next'
import { Search } from 'lucide-react'
import { usePalette } from '@/app/palette'
import { Button } from '@/components/ui/button'
import { Kbd, modKey } from '@/components/ui/kbd'
import { AccountMenu } from './AccountMenu'
import { Logo } from './Logo'
import { LanguageMenu, ThemeMenu } from './Preferences'

export function TopBar() {
  const { t } = useTranslation()
  const { setOpen } = usePalette()
  return (
    <header className="flex h-12 shrink-0 items-center gap-2 border-b bg-surface px-2 sm:px-3">
      <Logo className="size-6 md:hidden" />
      <span className="truncate font-semibold md:hidden">{t('nav.admin')}</span>
      <div className="flex flex-1 justify-end md:justify-center">
        <button
          type="button"
          onClick={() => setOpen(true)}
          className="hidden h-8 w-full max-w-md items-center gap-2 rounded-md border border-border-strong bg-bg px-2.5 text-base text-fg-subtle shadow-sm hover:border-fg-subtle md:flex"
        >
          <Search aria-hidden className="size-4" />
          <span className="flex-1 truncate text-left">{t('palette.trigger')}</span>
          <span className="flex items-center gap-0.5" aria-hidden>
            <Kbd>{modKey}</Kbd>
            <Kbd>K</Kbd>
          </span>
          <span className="sr-only">({modKey}+K)</span>
        </button>
        <Button variant="ghost" size="icon" className="md:hidden" aria-label={t('palette.title')} onClick={() => setOpen(true)}>
          <Search />
        </Button>
      </div>
      <div className="hidden items-center gap-0.5 md:flex">
        <ThemeMenu />
        <LanguageMenu />
        <AccountMenu />
      </div>
    </header>
  )
}
