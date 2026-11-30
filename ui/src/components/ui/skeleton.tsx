import type { HTMLAttributes } from 'react'
import { cn } from '@/lib/utils'

export function Skeleton({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return <div aria-hidden className={cn('rounded-md bg-surface-3 motion-safe:animate-shimmer', className)} {...props} />
}

/** Placeholder rows shaped like a list; announced once as "Loading". */
export function SkeletonList({ rows = 4, label, className }: { rows?: number; label: string; className?: string }) {
  return (
    <div role="status" aria-label={label} className={cn('grid gap-3', className)}>
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="grid gap-1.5">
          <Skeleton className="h-4" style={{ width: `${70 - ((i * 13) % 30)}%` }} />
          <Skeleton className="h-3 w-1/3" />
        </div>
      ))}
    </div>
  )
}
