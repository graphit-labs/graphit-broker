import { useTranslation } from 'react-i18next'
import type { EdgeStatus, Evidence, MeshKind } from '@/api/schemas'
import { Badge } from '@/components/ui/badge'
import { cn } from '@/lib/utils'
import { KIND_TOKEN, STATUS_TONE } from './elements'

export function KindBadge({ kind }: { kind: MeshKind }) {
  const { t } = useTranslation()
  return (
    <Badge tone="outline" className="gap-1.5">
      <span aria-hidden className="size-2 rounded-full" style={{ background: `var(${KIND_TOKEN[kind]})` }} />
      {t(`mesh.kind.${kind}`)}
    </Badge>
  )
}

export function StatusBadge({ status }: { status: EdgeStatus }) {
  const { t } = useTranslation()
  return (
    <Badge tone={STATUS_TONE[status] === 'neutral' ? 'neutral' : STATUS_TONE[status]} title={t(`mesh.statusHelp.${status}`)}>
      {t(`mesh.status.${status}`)}
    </Badge>
  )
}

export function EvidenceList({ evidence, className }: { evidence: Evidence[]; className?: string }) {
  if (evidence.length === 0) return null
  return (
    <ul className={cn('flex flex-wrap gap-x-3 gap-y-0.5 font-mono text-xs text-fg-muted', className)}>
      {evidence.map((e) => (
        <li key={`${e.path}:${e.start_line}`} className="[overflow-wrap:anywhere]">
          {e.path}:{e.start_line}
          {e.end_line !== e.start_line && `-${e.end_line}`}
        </li>
      ))}
    </ul>
  )
}
