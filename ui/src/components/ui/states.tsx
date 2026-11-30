import type { ReactNode } from 'react'
import { AlertTriangle, RotateCw } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { cn } from '@/lib/utils'
import { Button } from './button'

/** Explains what fills a view and how to get it there. */
export function EmptyState({
  icon,
  title,
  children,
  action,
  className,
  compact = false,
}: {
  icon?: ReactNode
  title: ReactNode
  children?: ReactNode
  action?: ReactNode
  className?: string
  compact?: boolean
}) {
  return (
    <div className={cn('flex flex-col items-center text-center', compact ? 'gap-1.5 px-4 py-6' : 'gap-2 px-6 py-12', className)}>
      {icon && (
        <div className={cn('mb-1 flex items-center justify-center rounded-lg bg-surface-2 text-fg-muted [&_svg]:size-5', compact ? 'size-9' : 'size-11')}>
          {icon}
        </div>
      )}
      <p className="font-semibold text-fg">{title}</p>
      {children && <div className="max-w-md text-sm text-fg-muted">{children}</div>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  )
}

/** Error shown in place of the content it belongs to, with a retry next to it. */
export function ErrorState({
  title,
  message,
  onRetry,
  retrying = false,
  className,
  compact = false,
}: {
  title?: ReactNode
  message?: ReactNode
  onRetry?: () => void
  retrying?: boolean
  className?: string
  compact?: boolean
}) {
  const { t } = useTranslation()
  return (
    <div
      role="alert"
      className={cn(
        'flex flex-wrap items-start gap-3 rounded-lg border border-danger/30 bg-danger-soft text-left',
        compact ? 'p-3' : 'p-4',
        className,
      )}
    >
      <AlertTriangle aria-hidden className="mt-0.5 size-4 shrink-0 text-danger" />
      <div className="min-w-[min(12rem,100%)] flex-1 basis-0">
        <p className="font-medium text-fg">{title ?? t('common.error.title')}</p>
        {message && <p className="mt-0.5 break-words text-sm text-fg-muted">{message}</p>}
      </div>
      {onRetry && (
        <Button size="sm" variant="secondary" onClick={onRetry} disabled={retrying} className="ml-auto">
          <RotateCw className={cn(retrying && 'motion-safe:animate-spin')} />
          {t('common.retry')}
        </Button>
      )}
    </div>
  )
}
