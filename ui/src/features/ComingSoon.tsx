import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { NAV, type NavArea } from '@/app/nav'
import { Button } from '@/components/ui/button'
import { Page } from '@/components/page'

/** Placeholder for areas that come in the build phase; says what will live there. */
export function ComingSoon({ area }: { area: NavArea['id'] }) {
  const { t } = useTranslation()
  const Icon = NAV.find((item) => item.id === area)!.icon
  return (
    <Page>
      <div className="mx-auto flex max-w-lg flex-col items-center gap-3 py-16 text-center">
        <div className="flex size-12 items-center justify-center rounded-xl bg-accent-soft text-accent-soft-fg">
          <Icon aria-hidden className="size-6" />
        </div>
        <h1 className="text-xl font-semibold">{t(`nav.${area}`)}</h1>
        <p className="text-fg-muted">{t(`soon.${area}`)}</p>
        <p className="text-sm text-fg-subtle">{t('soon.note')}</p>
        <Button asChild variant="secondary" className="mt-2">
          <Link to="/">{t('soon.back')}</Link>
        </Button>
      </div>
    </Page>
  )
}
