import { useTranslation } from 'react-i18next'
import { formatDateTime, formatRelative, toDate } from '@/lib/utils'
import { Tooltip } from './tooltip'

/** "5 min ago", with the exact date in a tooltip and in the datetime attribute. */
export function RelativeTime({ value, className }: { value: number | string | null | undefined; className?: string }) {
  const { i18n } = useTranslation()
  const date = toDate(value)
  if (!date) return null
  return (
    <Tooltip content={formatDateTime(date, i18n.language)}>
      <time dateTime={date.toISOString()} className={className}>
        {formatRelative(date, i18n.language)}
      </time>
    </Tooltip>
  )
}
