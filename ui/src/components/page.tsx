import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { ArrowLeft } from 'lucide-react'
import { cn } from '@/lib/utils'

export function Page({ children, className, wide = false }: { children: ReactNode; className?: string; wide?: boolean }) {
  return <div className={cn('mx-auto w-full px-4 pb-10 pt-5 sm:px-6', wide ? 'max-w-[96rem]' : 'max-w-6xl', className)}>{children}</div>
}

export function PageHeader({
  title,
  description,
  actions,
  meta,
  className,
}: {
  title: ReactNode
  description?: ReactNode
  actions?: ReactNode
  meta?: ReactNode
  className?: string
}) {
  return (
    <div className={cn('mb-5 flex flex-wrap items-start gap-x-4 gap-y-2', className)}>
      <div className="min-w-0 flex-1 basis-64">
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        {description && <p className="mt-1 text-base text-fg-muted">{description}</p>}
        {meta && <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-fg-muted">{meta}</div>}
      </div>
      {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
    </div>
  )
}

/** Back control for detail views that take the whole screen on narrow layouts. */
export function BackLink({ to, children, className }: { to: string; children: ReactNode; className?: string }) {
  return (
    <Link
      to={to}
      className={cn(
        'inline-flex min-h-8 items-center gap-1.5 rounded-md pr-2 text-sm font-medium text-fg-muted hover:text-fg pointer-coarse:min-h-11',
        className,
      )}
    >
      <ArrowLeft aria-hidden className="size-4" />
      {children}
    </Link>
  )
}

export function SectionTitle({ children, count, action, id }: { children: ReactNode; count?: number | null; action?: ReactNode; id?: string }) {
  return (
    <div className="mb-2 flex items-center gap-2">
      <h2 id={id} className="text-sm font-semibold uppercase tracking-wide text-fg-muted">
        {children}
      </h2>
      {count !== undefined && count !== null && <span className="tabular text-sm text-fg-subtle">{count}</span>}
      {action && <div className="ml-auto">{action}</div>}
    </div>
  )
}
