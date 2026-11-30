import { useEffect, useState } from 'react'
import { Check, Copy } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { cn } from '@/lib/utils'
import { Button, type ButtonProps } from './button'

/** Copies text and confirms in place ("Copied") for two seconds. */
export function CopyButton({
  value,
  label,
  showLabel = false,
  className,
  size = 'icon-sm',
  variant = 'ghost',
}: {
  value: string
  label: string
  showLabel?: boolean
  className?: string
  size?: ButtonProps['size']
  variant?: ButtonProps['variant']
}) {
  const { t } = useTranslation()
  const [copied, setCopied] = useState(false)
  useEffect(() => {
    if (!copied) return
    const timer = setTimeout(() => setCopied(false), 2000)
    return () => clearTimeout(timer)
  }, [copied])

  async function copy() {
    try {
      await navigator.clipboard.writeText(value)
      setCopied(true)
    } catch {
      setCopied(false)
    }
  }

  const text = copied ? t('common.copied') : label
  return (
    <Button
      variant={variant}
      size={showLabel && size === 'icon-sm' ? 'sm' : size}
      onClick={copy}
      aria-label={showLabel ? undefined : text}
      title={showLabel ? undefined : label}
      className={cn(copied && 'text-success', className)}
    >
      {copied ? <Check /> : <Copy />}
      {showLabel && <span>{text}</span>}
      <span className="sr-only" aria-live="polite">
        {copied ? t('common.copied') : ''}
      </span>
    </Button>
  )
}
