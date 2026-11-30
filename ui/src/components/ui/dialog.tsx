import type { ComponentProps, ReactNode } from 'react'
import { Dialog as DialogPrimitive } from 'radix-ui'
import { X } from 'lucide-react'
import { cva, type VariantProps } from 'class-variance-authority'
import { cn } from '@/lib/utils'
import { useTranslation } from 'react-i18next'

export const Dialog = DialogPrimitive.Root
export const DialogTrigger = DialogPrimitive.Trigger
export const DialogClose = DialogPrimitive.Close

export function DialogOverlay({ className, ...props }: ComponentProps<typeof DialogPrimitive.Overlay>) {
  return <DialogPrimitive.Overlay className={cn('fixed inset-0 z-50 bg-overlay motion-safe:animate-fade-in', className)} {...props} />
}

const content = cva('fixed z-50 flex flex-col bg-surface text-fg shadow-lg outline-none', {
  variants: {
    side: {
      center:
        'left-1/2 top-1/2 max-h-[calc(100dvh-2rem)] w-[calc(100vw-2rem)] max-w-lg -translate-x-1/2 -translate-y-1/2 rounded-xl border motion-safe:animate-pop-in',
      top: 'left-1/2 top-[12dvh] max-h-[76dvh] w-[calc(100vw-1rem)] max-w-xl -translate-x-1/2 rounded-xl border motion-safe:animate-pop-in',
      right: 'inset-y-0 right-0 h-dvh w-full max-w-xl border-l motion-safe:animate-slide-in-right',
      bottom: 'inset-x-0 bottom-0 max-h-[88dvh] rounded-t-xl border-t safe-bottom motion-safe:animate-slide-in-bottom',
    },
  },
  defaultVariants: { side: 'center' },
})

export function DialogContent({
  className,
  children,
  side,
  hideClose = false,
  ...props
}: ComponentProps<typeof DialogPrimitive.Content> & VariantProps<typeof content> & { hideClose?: boolean }) {
  const { t } = useTranslation()
  return (
    <DialogPrimitive.Portal>
      <DialogOverlay />
      <DialogPrimitive.Content className={cn(content({ side }), className)} {...props}>
        {children}
        {!hideClose && (
          <DialogPrimitive.Close
            className="absolute right-3 top-3 inline-flex size-8 items-center justify-center rounded-md text-fg-muted hover:bg-surface-2 hover:text-fg pointer-coarse:size-11"
            aria-label={t('common.close')}
          >
            <X className="size-4" />
          </DialogPrimitive.Close>
        )}
      </DialogPrimitive.Content>
    </DialogPrimitive.Portal>
  )
}

export function DialogHeader({ className, ...props }: ComponentProps<'div'>) {
  return <div className={cn('grid gap-1 px-5 pb-3 pr-12 pt-5', className)} {...props} />
}

export function DialogBody({ className, ...props }: ComponentProps<'div'>) {
  return <div className={cn('min-h-0 flex-1 overflow-y-auto px-5 py-2 scrollbar-thin', className)} {...props} />
}

export function DialogFooter({ className, ...props }: ComponentProps<'div'>) {
  return <div className={cn('flex flex-col-reverse gap-2 px-5 pb-5 pt-3 sm:flex-row sm:justify-end', className)} {...props} />
}

export function DialogTitle({ className, ...props }: ComponentProps<typeof DialogPrimitive.Title>) {
  return <DialogPrimitive.Title className={cn('text-md font-semibold', className)} {...props} />
}

export function DialogDescription({ className, ...props }: ComponentProps<typeof DialogPrimitive.Description>) {
  return <DialogPrimitive.Description className={cn('text-base text-fg-muted', className)} {...props} />
}

/** Dialog that slides from the right on wide screens and from the bottom on phones. */
export function Sheet({
  open,
  onOpenChange,
  title,
  description,
  children,
  mobile,
  className,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: ReactNode
  description?: ReactNode
  children: ReactNode
  mobile: boolean
  className?: string
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent side={mobile ? 'bottom' : 'right'} className={className}>
        <DialogHeader className="border-b pb-3">
          <DialogTitle>{title}</DialogTitle>
          {description ? <DialogDescription>{description}</DialogDescription> : <DialogPrimitive.Description className="sr-only">{title}</DialogPrimitive.Description>}
        </DialogHeader>
        {children}
      </DialogContent>
    </Dialog>
  )
}
