import { isRouteErrorResponse, Link, useRouteError } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Compass } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { EmptyState, ErrorState } from '@/components/ui/states'
import { Page } from '@/components/page'

export function NotFound() {
  const { t } = useTranslation()
  return (
    <Page>
      <EmptyState
        icon={<Compass />}
        title={t('notFound.title')}
        action={
          <Button asChild variant="secondary">
            <Link to="/">{t('notFound.back')}</Link>
          </Button>
        }
      >
        {t('notFound.body')}
      </EmptyState>
    </Page>
  )
}

export function RouteError() {
  const { t } = useTranslation()
  const error = useRouteError()
  if (isRouteErrorResponse(error) && error.status === 404) return <NotFound />
  return (
    <Page>
      <ErrorState
        title={t('common.error.unexpected')}
        message={error instanceof Error ? error.message : undefined}
        onRetry={() => window.location.reload()}
      />
    </Page>
  )
}
