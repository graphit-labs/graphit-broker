import type { ComponentProps } from 'react'
import { ToggleGroup } from 'radix-ui'
import { cn } from '@/lib/utils'

/** Single-choice segmented control (Radix ToggleGroup) for view switches and filters. */
type SegmentedProps = Omit<ComponentProps<'div'>, 'defaultValue' | 'dir'> & {
  disabled?: boolean
  value: string
  onValueChange: (value: string) => void
}

export function Segmented({ className, value, onValueChange, ...rest }: SegmentedProps) {
  return (
    <ToggleGroup.Root
      {...rest}
      type="single"
      value={value}
      // A single toggle group can be emptied by clicking the active item; keep one selected.
      onValueChange={(next: string) => next && onValueChange(next)}
      className={cn('inline-flex h-8 shrink-0 items-center rounded-md bg-surface-2 p-0.5 pointer-coarse:h-11', className)}
    />
  )
}

export function SegmentedItem({ className, ...props }: ComponentProps<typeof ToggleGroup.Item>) {
  return (
    <ToggleGroup.Item
      className={cn(
        'inline-flex h-full items-center gap-1.5 rounded-[5px] px-2.5 text-sm font-medium text-fg-muted hover:text-fg',
        'data-[state=on]:bg-surface data-[state=on]:text-fg data-[state=on]:shadow-sm focus-visible:outline-offset-0 [&_svg]:size-3.5',
        className,
      )}
      {...props}
    />
  )
}
