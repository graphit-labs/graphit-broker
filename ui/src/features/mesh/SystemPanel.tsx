import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Database, EyeOff, Globe, X } from 'lucide-react'
import { useMeshSystem } from '@/api/queries'
import type { MeshEdge, MeshItem, SystemNode } from '@/api/schemas'
import { SectionTitle } from '@/components/page'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { RelativeTime } from '@/components/ui/relative-time'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { SkeletonList } from '@/components/ui/skeleton'
import { EmptyState, ErrorState } from '@/components/ui/states'
import { errorMessage } from '@/lib/errors'
import { EvidenceList, KindBadge, StatusBadge } from './parts'
import { engineOf, systemLabel } from './elements'

/**
 * What one system provides and consumes, and the edges into and out of it. A resource or an
 * outside host has no document: it shows what the graph says of it and the edges into it.
 */
export function SystemPanel({ system, names, edges, onClose, onSelect }: { system: SystemNode; names: Map<string, SystemNode>; edges: MeshEdge[]; onClose: () => void; onSelect: (id: string) => void }) {
  const { t } = useTranslation()
  const [version, setVersion] = useState<string | null>(null)
  const chosen = version ?? system.version
  const project = system.node === 'project'
  const detail = useMeshSystem(system.anonymous || !project ? null : system.id, chosen)
  const name = systemLabel(system, t)

  return (
    <Card className="flex flex-col" aria-labelledby="mesh-system">
      <div className="flex items-start gap-2 border-b p-4">
        <div className="min-w-0 flex-1">
          <h2 id="mesh-system" className="font-semibold [overflow-wrap:anywhere]">
            {name}
          </h2>
          {!project ? <p className="text-xs text-fg-muted">{t(`mesh.node.${system.node}`)}</p> : !system.anonymous && <p className="font-mono text-xs text-fg-muted">{system.id}</p>}
        </div>
        <Button size="icon" variant="ghost" onClick={onClose} aria-label={t('mesh.panel.close')}>
          <X />
        </Button>
      </div>
      {!project ? (
        <NodeDetails system={system} names={names} edges={edges} onSelect={onSelect} />
      ) : system.anonymous ? (
        <EmptyState compact icon={<EyeOff />} title={t('mesh.anonymous')}>
          {t('mesh.anonymousHelp')}
        </EmptyState>
      ) : (
        <div className="grid gap-5 p-4">
          <dl className="grid grid-cols-[auto_1fr] items-center gap-x-3 gap-y-2 text-sm">
            <dt className="text-fg-muted">{t('mesh.panel.version')}</dt>
            <dd>
              {system.versions.length > 1 ? (
                <Select value={chosen ?? undefined} onValueChange={setVersion}>
                  <SelectTrigger aria-label={t('mesh.panel.version')} className="h-8 w-full max-w-56">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {system.versions.map((v) => (
                      <SelectItem key={v} value={v}>
                        {v}
                        {v === system.version && ` · ${t('mesh.panel.default')}`}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              ) : (
                <span className="font-mono">{chosen}</span>
              )}
            </dd>
            {system.aliases.length > 0 && (
              <>
                <dt className="text-fg-muted">{t('mesh.panel.aliases')}</dt>
                <dd className="flex flex-wrap gap-1">
                  {system.aliases.map((a) => (
                    <Badge key={a} className="font-mono">
                      {a}
                    </Badge>
                  ))}
                </dd>
              </>
            )}
            {detail.data?.document.commit && (
              <>
                <dt className="text-fg-muted">{t('mesh.panel.commit')}</dt>
                <dd className="font-mono text-xs">{detail.data.document.commit.slice(0, 12)}</dd>
              </>
            )}
            {detail.data && (
              <>
                <dt className="text-fg-muted">{t('mesh.panel.updated')}</dt>
                <dd>
                  <RelativeTime value={detail.data.document.generated_at} />
                </dd>
              </>
            )}
          </dl>
          {detail.isPending ? (
            <SkeletonList rows={4} label={t('common.loading')} />
          ) : detail.isError ? (
            <ErrorState compact title={t('mesh.panel.error')} message={errorMessage(detail.error, t)} onRetry={() => void detail.refetch()} retrying={detail.isFetching} />
          ) : (
            <>
              <Items title={t('mesh.panel.interfaces')} items={detail.data.document.interfaces} />
              <Items title={t('mesh.panel.dependencies')} items={detail.data.document.dependencies} edges={detail.data.outbound} />
              <Edges title={t('mesh.panel.inbound')} edges={detail.data.inbound} side="from" names={names} onSelect={onSelect} />
              <Edges title={t('mesh.panel.outbound')} edges={detail.data.outbound} side="to" names={names} onSelect={onSelect} />
            </>
          )}
        </div>
      )}
    </Card>
  )
}

/** A resource or an outside host: its engine, owners and the systems that reach it. */
function NodeDetails({ system, names, edges, onSelect }: { system: SystemNode; names: Map<string, SystemNode>; edges: MeshEdge[]; onSelect: (id: string) => void }) {
  const { t } = useTranslation()
  const engine = engineOf(system)
  const owners = system.labels.owner ?? []
  const local = system.labels.local_to ?? []
  const inbound = edges.filter((e) => e.to?.system === system.id)
  const link = (id: string) => (
    <button key={id} type="button" className="font-medium text-accent hover:underline" onClick={() => onSelect(id)}>
      {names.has(id) ? systemLabel(names.get(id), t) : id}
    </button>
  )
  return (
    <div className="grid gap-5 p-4">
      <p className="flex items-start gap-2 text-sm text-fg-muted">
        {system.node === 'resource' ? <Database aria-hidden className="mt-0.5 size-4 shrink-0" /> : <Globe aria-hidden className="mt-0.5 size-4 shrink-0" />}
        {t(`mesh.nodeHelp.${system.node}`)}
      </p>
      {(engine || owners.length > 0 || local.length > 0) && (
        <dl className="grid grid-cols-[auto_1fr] items-center gap-x-3 gap-y-2 text-sm">
          {engine && (
            <>
              <dt className="text-fg-muted">{t('mesh.panel.engine')}</dt>
              <dd>
                <Badge className="font-mono">{engine}</Badge>
              </dd>
            </>
          )}
          {owners.length > 0 && (
            <>
              <dt className="text-fg-muted">{t('mesh.panel.owners')}</dt>
              <dd className="flex flex-wrap gap-x-3 gap-y-1">{owners.map(link)}</dd>
            </>
          )}
          {local.length > 0 && (
            <>
              <dt className="text-fg-muted">{t('mesh.panel.localTo')}</dt>
              <dd className="flex flex-wrap gap-x-3 gap-y-1">{local.map(link)}</dd>
            </>
          )}
        </dl>
      )}
      <Edges title={t('mesh.panel.inbound')} edges={inbound} side="from" names={names} onSelect={onSelect} />
    </div>
  )
}

function Items({ title, items, edges }: { title: string; items: MeshItem[]; edges?: MeshEdge[] }) {
  const { t } = useTranslation()
  const status = (item: MeshItem) => edges?.find((e) => e.kind === item.kind && e.identity === item.identity)?.status
  return (
    <section>
      <SectionTitle count={items.length}>{title}</SectionTitle>
      {items.length === 0 ? (
        <p className="text-sm text-fg-muted">{t('mesh.panel.none')}</p>
      ) : (
        <ul className="grid gap-2" aria-label={title}>
          {items.map((item) => {
            const s = status(item)
            return (
              <li key={`${item.kind}|${item.identity}|${item.role}`} className="grid gap-1 rounded-md border p-2">
                <div className="flex flex-wrap items-center gap-1.5">
                  <KindBadge kind={item.kind} />
                  <code className="min-w-0 flex-1 text-sm [overflow-wrap:anywhere]">{item.identity}</code>
                  {item.version && <Badge className="font-mono">{item.version}</Badge>}
                  {s && <StatusBadge status={s} />}
                </div>
                <p className="text-xs text-fg-muted">
                  {t(`mesh.role.${item.role}`, { defaultValue: item.role })} · {t(`mesh.origin.${item.origin}`)}
                  {item.note && ` · ${item.note}`}
                </p>
                <EvidenceList evidence={item.evidence} />
              </li>
            )
          })}
        </ul>
      )}
    </section>
  )
}

function Edges({ title, edges, side, names, onSelect }: { title: string; edges: MeshEdge[]; side: 'from' | 'to'; names: Map<string, SystemNode>; onSelect: (id: string) => void }) {
  const { t } = useTranslation()
  return (
    <section>
      <SectionTitle count={edges.length}>{title}</SectionTitle>
      {edges.length === 0 ? (
        <p className="text-sm text-fg-muted">{t('mesh.panel.none')}</p>
      ) : (
        <ul className="divide-y rounded-md border" aria-label={title}>
          {edges.map((edge) => {
            const other = side === 'from' ? edge.from.system : edge.to?.system
            return (
              <li key={edge.id} className="grid gap-1 p-2 text-sm">
                <div className="flex flex-wrap items-center gap-1.5">
                  {other ? (
                    <button type="button" className="font-medium text-accent hover:underline" onClick={() => onSelect(other)}>
                      {systemLabel(names.get(other), t)}
                    </button>
                  ) : (
                    <span className="font-medium">{edge.target ?? t('mesh.panel.noProvider')}</span>
                  )}
                  <StatusBadge status={edge.status} />
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <KindBadge kind={edge.kind} />
                  <code className="text-xs [overflow-wrap:anywhere]">{edge.identity}</code>
                </div>
                {edge.candidates.length > 1 && (
                  <p className="text-xs text-fg-muted">
                    {t('mesh.panel.candidates')}: {edge.candidates.map((c) => systemLabel(names.get(c.system), t)).join(', ')}
                  </p>
                )}
                <EvidenceList evidence={edge.evidence} />
              </li>
            )
          })}
        </ul>
      )}
    </section>
  )
}
