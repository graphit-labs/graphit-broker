import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react'
import { Toast as ToastPrimitive } from 'radix-ui'
import { CheckCircle2, Info, X, XCircle } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { cn } from '@/lib/utils'

type Tone = 'success' | 'danger' | 'info'
export type ToastInput = {
  title: ReactNode
  description?: ReactNode
  tone?: Tone
  action?: { label: string; onClick: () => void }
  duration?: number
}
type ToastItem = ToastInput & { id: number; open: boolean }

const ToastContext = createContext<((toast: ToastInput) => void) | null>(null)
let nextId = 1

const ICONS: Record<Tone, ReactNode> = {
  success: <CheckCircle2 className="size-4 text-success" />,
  danger: <XCircle className="size-4 text-danger" />,
  info: <Info className="size-4 text-info" />,
}

export function ToastProvider({ children }: { children: ReactNode }) {
  const { t } = useTranslation()
  const [items, setItems] = useState<ToastItem[]>([])
  const push = useCallback((toast: ToastInput) => {
    setItems((current) => [...current.slice(-2), { ...toast, id: nextId++, open: true }])
  }, [])
  const close = (id: number) =>
    setItems((current) => current.map((item) => (item.id === id ? { ...item, open: false } : item)))
  const remove = (id: number) => setItems((current) => current.filter((item) => item.id !== id))

  const value = useMemo(() => push, [push])
  return (
    <ToastContext.Provider value={value}>
      <ToastPrimitive.Provider swipeDirection="right" label={t('common.notifications')}>
        {children}
        {items.map((item) => (
          <ToastPrimitive.Root
            key={item.id}
            open={item.open}
            duration={item.duration ?? (item.action ? 8000 : 4000)}
            type={item.tone === 'danger' ? 'foreground' : 'background'}
            onOpenChange={(open) => (open ? undefined : close(item.id))}
            onAnimationEnd={() => !item.open && remove(item.id)}
            className={cn(
              'pointer-events-auto flex items-start gap-3 rounded-lg border bg-surface p-3 pr-2 shadow-lg motion-safe:animate-pop-in',
              'data-[state=closed]:hidden data-[swipe=move]:translate-x-[var(--radix-toast-swipe-move-x)]',
            )}
          >
            <span className="mt-0.5 shrink-0">{ICONS[item.tone ?? 'success']}</span>
            <div className="min-w-0 flex-1">
              <ToastPrimitive.Title className="font-medium">{item.title}</ToastPrimitive.Title>
              {item.description && (
                <ToastPrimitive.Description className="mt-0.5 text-sm text-fg-muted">{item.description}</ToastPrimitive.Description>
              )}
            </div>
            {item.action && (
              <ToastPrimitive.Action altText={item.action.label} asChild>
                <button
                  type="button"
                  onClick={item.action.onClick}
                  className="rounded-md px-2 py-1 text-sm font-medium text-accent hover:bg-accent-soft pointer-coarse:min-h-11"
                >
                  {item.action.label}
                </button>
              </ToastPrimitive.Action>
            )}
            <ToastPrimitive.Close
              aria-label={t('common.dismiss')}
              className="inline-flex size-6 shrink-0 items-center justify-center rounded-md text-fg-muted hover:bg-surface-2 pointer-coarse:size-11"
            >
              <X className="size-3.5" />
            </ToastPrimitive.Close>
          </ToastPrimitive.Root>
        ))}
        <ToastPrimitive.Viewport className="fixed bottom-0 right-0 z-[60] flex w-full max-w-sm flex-col gap-2 p-4 outline-none max-md:bottom-16" />
      </ToastPrimitive.Provider>
    </ToastContext.Provider>
  )
}

export function useToast() {
  const push = useContext(ToastContext)
  if (!push) throw new Error('useToast needs ToastProvider')
  return push
}
