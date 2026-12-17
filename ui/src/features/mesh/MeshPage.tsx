import { useCallback, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router'
import { AlertTriangle, Network, Search } from 'lucide-react'
import { ApiError } from '@/api/client'
import { useMesh } from '@/api/queries'
import { EDGE_STATUSES, MESH_KINDS, type EdgeStatus, type MeshEdge, type MeshKind, type SystemNode } from '@/api/schemas'
import { Page, PageHeader, SectionTitle } from '@/components/page'
import { Card } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Segmented, SegmentedItem } from '@/components/ui/segmented'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState, ErrorState } from '@/components/ui/states'
import { errorMessage } from '@/lib/errors'
import { cn } from '@/lib/utils'
import { engineOf, filterMesh, issues, KIND_TOKEN, statusCounts, systemLabel, toElements } from './elements'
import { HistoryButton, PastBanner } from './History'
import { MeshGraph } from './MeshGraph'
import { KindBadge, StatusBadge } from './parts'
import { SystemPanel } from './SystemPanel'

type VersionMode = 'default' | 'all'

/** The service mesh: every Hub system and the dependencies between them, as the Broker resolved them. */
export function MeshPage() {
  const { t } = useTranslation()
  const [params, setParams] = useSearchParams()
  const mode: VersionMode = params.get('version') === 'all' ? 'all' : 'default'
  const selected = params.get('system')
  const [kinds, setKinds] = useState<ReadonlySet<MeshKind>>(() => new Set(MESH_KINDS))
  const [statuses, setStatuses] = useState<ReadonlySet<EdgeStatus>>(() => new Set(EDGE_STATUSES))
  const [query, setQuery] = useState('')
  // A past moment shows the whole mesh as it was then; without one, the latest.
  const moment = params.get('at')
  const at = moment && !Number.isNaN(Date.parse(moment)) ? moment : undefined
  const mesh = useMesh(mode, at)

  const set = useCallback(
    (values: Record<string, string | null>) =>
      setParams(
        (current) => {
          const next = new URLSearchParams(current)
          for (const [key, value] of Object.entries(values)) {
            if (value) next.set(key, value)
            else next.delete(key)
          }
          return next
        },
        { replace: true },
      ),
    [setParams],
  )
  const select = useCallback((id: string | null) => set({ system: id, branch: null }), [set])
  const setAt = useCallback((next: string | null) => set({ at: next }), [set])

  const names = useMemo(() => new Map((mesh.data?.systems ?? []).map((s) => [s.id, s])), [mesh.data])
  const shown = useMemo(() => (mesh.data ? filterMesh(mesh.data, { kinds, statuses, query }) : { systems: [], edges: [] }), [mesh.data, kinds, statuses, query])
  const elements = useMemo(() => toElements(shown, (s) => systemLabel(s, t)), [shown, t])
  const counts = useMemo(() => statusCounts(mesh.data?.edges.filter((e) => kinds.has(e.kind)) ?? []), [mesh.data, kinds])
  const attention = useMemo(() => issues(mesh.data ? filterMesh(mesh.data, { kinds, statuses: new Set(EDGE_STATUSES), query }).edges : []), [mesh.data, kinds, query])
  const current = selected ? names.get(selected) : undefined

  const disabled = mesh.error instanceof ApiError && mesh.error.code === 'capability_disabled'

  return (
    <Page wide>
      <PageHeader title={t('mesh.title')} description={t('mesh.description')} />
      {mesh.isError && !disabled ? (
        <ErrorState title={t('mesh.error')} message={errorMessage(mesh.error, t)} onRetry={() => void mesh.refetch()} retrying={mesh.isFetching} />
      ) : disabled ? (
        <Card>
          <EmptyState icon={<Network />} title={t('mesh.disabled.title')}>
            {t('mesh.disabled.body')}
          </EmptyState>
        </Card>
      ) : (
        <div className="grid gap-4">
          {at && <PastBanner at={at} onLatest={() => setAt(null)} />}
          <div className="flex flex-wrap items-center gap-2" role="toolbar" aria-label={t('mesh.filters')}>
            <div className="relative min-w-48 flex-1 basis-64">
              <Search aria-hidden className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-fg-subtle" />
              <Input type="search" value={query} onChange={(e) => setQuery(e.target.value)} placeholder={t('mesh.search')} aria-label={t('mesh.search')} className="pl-8" />
            </div>
            <Segmented value={mode} onValueChange={(v) => set({ version: v === 'all' ? 'all' : null })} aria-label={t('mesh.version.label')}>
              <SegmentedItem value="default">{t('mesh.version.default')}</SegmentedItem>
              <SegmentedItem value="all">{t('mesh.version.all')}</SegmentedItem>
            </Segmented>
            <HistoryButton
              at={at}
              onAt={setAt}
              // A removed entry opens its system as it was when it last had it.
              onOpenHit={(hit) => set({ at: hit.current ? null : hit.last.recorded_at, system: hit.system.id, branch: hit.version })}
            />
          </div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
            <Chips label={t('mesh.kinds')} values={MESH_KINDS} active={kinds} onChange={setKinds} render={(k) => (
              <>
                <span aria-hidden className="size-2 rounded-full" style={{ background: `var(${KIND_TOKEN[k]})` }} />
                {t(`mesh.kind.${k}`)}
              </>
            )} />
            <Chips label={t('mesh.statuses')} values={EDGE_STATUSES} active={statuses} onChange={setStatuses} render={(s) => (
              <>
                {t(`mesh.status.${s}`)}
                <span className="tabular text-fg-subtle">{counts[s]}</span>
              </>
            )} />
          </div>

          {!mesh.data ? (
            <Skeleton className="h-[28rem]" />
          ) : mesh.data.systems.length === 0 ? (
            <Card>
              <EmptyState icon={<Network />} title={t(at ? 'mesh.history.emptyTitle' : 'mesh.empty.title')}>
                {t(at ? 'mesh.history.emptyBody' : 'mesh.empty.body')}
              </EmptyState>
            </Card>
          ) : (
            <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,26rem)] xl:items-start">
              <div className="grid min-w-0 gap-4">
                <Card className="h-[30rem] overflow-hidden">
                  {shown.systems.length === 0 ? (
                    <EmptyState title={t('mesh.noMatch')} />
                  ) : (
                    <MeshGraph elements={elements} selected={selected} onSelect={select} label={t('mesh.graph', { systems: shown.systems.length, edges: shown.edges.length })} />
                  )}
                </Card>
                <Legend />
                <div className="grid gap-4 lg:grid-cols-2">
                  <Systems systems={shown.systems} selected={selected} onSelect={select} />
                  <Attention edges={attention} names={names} onSelect={select} />
                </div>
              </div>
              <div className="xl:sticky xl:top-4">
                {current ? (
                  <SystemPanel key={`${current.id}|${mode}`} system={current} version={params.get('branch')} onVersion={(branch) => set({ branch })} at={at} onAt={setAt} names={names} edges={mesh.data.edges} onClose={() => select(null)} onSelect={select} />
                ) : (
                  <Card className="p-4 text-sm text-fg-muted">{t('mesh.select')}</Card>
                )}
              </div>
            </div>
          )}
        </div>
      )}
    </Page>
  )
}

/** Toggle buttons for a set filter; at least one value stays on. */
function Chips<T extends string>({ label, values, active, onChange, render }: { label: string; values: readonly T[]; active: ReadonlySet<T>; onChange: (next: ReadonlySet<T>) => void; render: (value: T) => React.ReactNode }) {
  const toggle = (value: T) => {
    const next = new Set(active)
    if (next.has(value)) next.delete(value)
    else next.add(value)
    if (next.size > 0) onChange(next)
  }
  return (
    <div role="group" aria-label={label} className="flex flex-wrap items-center gap-1">
      <span className="mr-1 text-xs font-medium text-fg-muted">{label}</span>
      {values.map((value) => (
        <button
          key={value}
          type="button"
          aria-pressed={active.has(value)}
          onClick={() => toggle(value)}
          className={cn(
            'inline-flex h-7 items-center gap-1.5 rounded-full border px-2.5 text-xs font-medium pointer-coarse:h-11',
            active.has(value) ? 'border-border-strong bg-surface text-fg shadow-sm' : 'border-transparent bg-surface-2 text-fg-subtle line-through',
          )}
        >
          {render(value)}
        </button>
      ))}
    </div>
  )
}

function Legend() {
  const { t } = useTranslation()
  const line = (dash: string, color = 'var(--fg-muted)') => (
    <svg aria-hidden width="28" height="8" className="shrink-0">
      <line x1="0" y1="4" x2="28" y2="4" stroke={color} strokeWidth="2" strokeDasharray={dash} />
    </svg>
  )
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-fg-muted" aria-label={t('mesh.legend')}>
      <li className="flex items-center gap-1.5">{line('')}{t('mesh.status.resolved')}</li>
      <li className="flex items-center gap-1.5">{line('6 4', 'var(--warning)')}{t('mesh.status.drift')}</li>
      <li className="flex items-center gap-1.5">{line('6 4')}{t('mesh.status.external')}</li>
      <li className="flex items-center gap-1.5">{line('6 4', 'var(--danger)')}{t('mesh.status.unresolved')}</li>
      <li className="flex items-center gap-1.5">
        <span aria-hidden className="h-3 w-5 rounded-sm border border-dashed border-border-strong bg-surface-2" />
        {t('mesh.anonymous')}
      </li>
      <li className="flex items-center gap-1.5">
        <span aria-hidden className="h-3 w-5 rounded-sm border-2 border-dotted border-border-strong bg-bg opacity-80" />
        {t('mesh.unmapped')}
      </li>
      <li className="flex items-center gap-1.5">
        <svg aria-hidden width="20" height="14" className="shrink-0">
          <path d="M3 1.5h14l2 3v5l-2 3H3l-2-3v-5z" fill="var(--surface-2)" stroke={`var(${KIND_TOKEN.resource})`} strokeWidth="1.5" />
        </svg>
        {t('mesh.node.resource')}
      </li>
      <li className="flex items-center gap-1.5">
        <span aria-hidden className="h-3 w-5 rounded-sm border border-dashed border-border-strong bg-bg" />
        {t('mesh.node.external')}
      </li>
    </ul>
  )
}

function Systems({ systems, selected, onSelect }: { systems: SystemNode[]; selected: string | null; onSelect: (id: string) => void }) {
  const { t } = useTranslation()
  return (
    <section aria-labelledby="mesh-systems">
      <SectionTitle id="mesh-systems" count={systems.length}>
        {t('mesh.systems')}
      </SectionTitle>
      <Card>
        <ul className="max-h-80 divide-y overflow-y-auto" aria-label={t('mesh.systems')}>
          {systems.map((s) => (
            <li key={s.id}>
              <button
                type="button"
                aria-current={s.id === selected || undefined}
                onClick={() => onSelect(s.id)}
                className={cn('flex w-full flex-wrap items-center gap-x-3 gap-y-0.5 px-4 py-2 text-left text-sm hover:bg-surface-2 aria-[current]:bg-accent-soft', s.anonymous && 'text-fg-subtle', !s.mapped && 'text-fg-muted')}
              >
                <span className={cn('min-w-0 flex-1 font-medium [overflow-wrap:anywhere]', s.anonymous && 'italic')}>{systemLabel(s, t)}</span>
                {s.node !== 'project' ? (
                  <span className="text-xs text-fg-muted">{[t(`mesh.node.${s.node}`), engineOf(s)].filter(Boolean).join(' · ')}</span>
                ) : !s.mapped ? (
                  <span className="text-xs text-fg-muted">{t('mesh.unmapped')}</span>
                ) : (
                  !s.anonymous && <span className="text-xs text-fg-muted">{t('mesh.counts', { interfaces: s.interfaces, dependencies: s.dependencies })}</span>
                )}
              </button>
            </li>
          ))}
        </ul>
      </Card>
    </section>
  )
}

function Attention({ edges, names, onSelect }: { edges: MeshEdge[]; names: Map<string, SystemNode>; onSelect: (id: string) => void }) {
  const { t } = useTranslation()
  return (
    <section aria-labelledby="mesh-issues">
      <SectionTitle id="mesh-issues" count={edges.length}>
        {t('mesh.issues')}
      </SectionTitle>
      <Card>
        {edges.length === 0 ? (
          <p className="px-4 py-6 text-center text-sm text-fg-muted">{t('mesh.noIssues')}</p>
        ) : (
          <ul className="max-h-80 divide-y overflow-y-auto" aria-label={t('mesh.issues')}>
            {edges.map((e) => (
              <li key={e.id}>
                <button type="button" onClick={() => onSelect(e.from.system)} className="grid w-full gap-1 px-4 py-2 text-left text-sm hover:bg-surface-2">
                  <span className="flex flex-wrap items-center gap-1.5">
                    <AlertTriangle aria-hidden className={cn('size-3.5', e.status === 'unresolved' ? 'text-danger' : 'text-warning')} />
                    <span className="font-medium">{systemLabel(names.get(e.from.system), t)}</span>
                    <span aria-hidden className="text-fg-subtle">→</span>
                    <span>{e.to ? systemLabel(names.get(e.to.system), t) : t('mesh.panel.noTarget')}</span>
                    <StatusBadge status={e.status} />
                  </span>
                  <span className="flex flex-wrap items-center gap-1.5">
                    <KindBadge kind={e.kind} />
                    <code className="text-xs [overflow-wrap:anywhere]">{e.identity}</code>
                  </span>
                  {e.note && <span className="text-xs text-fg-muted">{e.note}</span>}
                </button>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </section>
  )
}

