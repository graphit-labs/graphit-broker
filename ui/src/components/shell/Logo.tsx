import { cn } from '@/lib/utils'

/** The Graphit mark (same drawing as public/favicon.svg), tinted with the accent. */
export function Logo({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 48 48" aria-hidden className={cn('shrink-0', className)}>
      <rect width="48" height="48" rx="11" className="fill-accent" />
      <path
        d="M22 12 11 15v23l11-3M26 13l11-3v23l-11 3"
        fill="none"
        className="stroke-accent-fg"
        strokeWidth="2.8"
        strokeLinecap="square"
      />
    </svg>
  )
}
