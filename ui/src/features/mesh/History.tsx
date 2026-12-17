import { useDeferredValue, useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowRight, GitCompareArrows, History, RotateCcw, Search } from 'lucide-react'
import { useMeshCompare, useMeshHistory, useMeshSearch } from '@/api/queries'
import type { MeshChange, MeshHit, MeshRevision } from '@/api/schemas'
import { Badge, type BadgeProps } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { RelativeTime } from '@/components/ui/relative-time'
import { SkeletonList } from '@/components/ui/skeleton'
import { ErrorState } from '@/components/ui/states'
import { errorMessage } from '@/lib/errors'
import { formatDateTime } from '@/lib/utils'
import { KindBadge } from './parts'

/*
 * The mesh over time: every change to a system's mesh is a revision that is kept, so the page can
 * show the whole mesh as it was at a moment, list what each revision changed and search entries
 * that are no longer there.
 */

const TONE: Record<MeshChange['change'], NonNullable<BadgeProps['tone']>> = { added: 'success', changed: 'warning', removed: 'danger' }

/** Says the page shows the past, and leads back to the latest mesh. */
export function PastBanner({ at, onLatest }: { at: string; onLatest: () => void }) {
  const { t, i18n } = useTranslation()
  return (
    <div role="status" className="flex flex-wrap items-center gap-3 rounded-lg border border-warning bg-warning-soft px-4 py-2.5">
      <History aria-hidden className="size-4 shrink-0" />
      <p className="min-w-0 flex-1 basis-64 text-sm">
        <span className="font-medium">{t('mesh.history.past', { date: formatDateTime(new Date(at), i18n.language) })}</span> {t('mesh.history.pastHelp')}
      </p>
      <Button size="sm" onClick={onLatest}>
        <RotateCcw />
        {t('mesh.history.latest')}
      </Button>
    </div>
  )
}

/** Opens the history dialog: the mesh at a chosen moment, and a search over every revision. */
export function HistoryButton({ at, onAt, onOpenHit }: { at: string | undefined; onAt: (at: string) => void; onOpenHit: (hit: MeshHit) => void }) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const [text, setText] = useState('')
  const close = (act: () => void) => () => {
    act()
    setOpen(false)
  }
  return (
    <>
      <Button onClick={() => setOpen(true)}>
        <History />
        {t('mesh.history.button')}
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent side="top" className="max-w-2xl">
          <DialogHeader>
            <DialogTitle>{t('mesh.history.title')}</DialogTitle>
            <DialogDescription>{t('mesh.history.body')}</DialogDescription>
          </DialogHeader>
          <DialogBody className="grid content-start gap-5 pb-5">
            <MomentForm at={at} onAt={(next) => close(() => onAt(next))()} />
            <div className="grid gap-2">
              <Label htmlFor="mesh-history-search">{t('mesh.history.search')}</Label>
              <div className="relative">
                <Search aria-hidden className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-fg-subtle" />
                <Input id="mesh-history-search" type="search" className="pl-8" placeholder={t('mesh.history.searchPlaceholder')} value={text} onChange={(e) => setText(e.target.value)} />
              </div>
              <Hits text={text} onOpen={(hit) => close(() => onOpenHit(hit))()} />
            </div>
          </DialogBody>
        </DialogContent>
      </Dialog>
    </>
  )
}

/** A time as a `datetime-local` field writes it, in the reader's time zone. */
function localInput(date: Date): string {
  return new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16)
}

function MomentForm({ at, onAt }: { at: string | undefined; onAt: (at: string) => void }) {
  const { t } = useTranslation()
  const [value, setValue] = useState(() => (at ? localInput(new Date(at)) : ''))
  const submit = (event: FormEvent) => {
    event.preventDefault()
    const date = new Date(value)
    if (!Number.isNaN(date.getTime())) onAt(date.toISOString())
  }
  return (
    <form onSubmit={submit} className="grid gap-2">
      <Label htmlFor="mesh-history-at">{t('mesh.history.moment')}</Label>
      <div className="flex flex-wrap gap-2">
        <Input id="mesh-history-at" type="datetime-local" className="w-auto min-w-56 flex-1" value={value} onChange={(e) => setValue(e.target.value)} />
        <Button type="submit" variant="primary" disabled={!value}>
          {t('mesh.history.show')}
        </Button>
      </div>
    </form>
  )
}

function Hits({ text, onOpen }: { text: string; onOpen: (hit: MeshHit) => void }) {
  const { t } = useTranslation()
  const query = useDeferredValue(text.trim())
  const found = useMeshSearch(query)
  if (!query) return <p className="text-sm text-fg-muted">{t('mesh.history.searchHelp')}</p>
  if (found.isPending) return <SkeletonList rows={3} label={t('common.loading')} />
  if (found.isError) return <ErrorState compact message={errorMessage(found.error, t)} onRetry={() => void found.refetch()} retrying={found.isFetching} />
  if (found.data.hits.length === 0) return <p className="text-sm text-fg-muted">{t('mesh.history.noHits')}</p>
  return (
    <>
      <p aria-live="polite" className="text-xs text-fg-muted">
        {t('mesh.history.hits', { count: found.data.total, shown: found.data.hits.length })}
      </p>
      <ul aria-label={t('mesh.history.results')} className="divide-y rounded-md border">
        {found.data.hits.map((hit) => (
          <li key={`${hit.system.id}|${hit.version}|${hit.part}|${hit.kind ?? ''}|${hit.identity}|${hit.target ?? ''}`}>
            <button type="button" onClick={() => onOpen(hit)} className="grid w-full gap-1 px-3 py-2 text-left hover:bg-surface-2">
              <span className="flex flex-wrap items-center gap-1.5 text-sm">
                <span className="font-medium">{hit.system.name}</span>
                <span className="font-mono text-xs text-fg-subtle">{hit.version}</span>
                <Badge tone={hit.current ? 'success' : 'danger'}>{t(hit.current ? 'mesh.history.current' : 'mesh.history.gone')}</Badge>
              </span>
              <Entry part={hit.part} kind={hit.kind} identity={hit.identity} target={hit.name ?? hit.target} text={hit.text} />
              <span className="text-xs text-fg-muted">
                {t('mesh.history.since')} <RelativeTime value={hit.first.recorded_at} />
                {hit.removed && (
                  <>
                    {' · '}
                    {t('mesh.history.until')} <RelativeTime value={hit.removed.recorded_at} />
                  </>
                )}
              </span>
            </button>
          </li>
        ))}
      </ul>
    </>
  )
}

/** What a change or a search hit is about: the part, and its identity, target and text. */
function Entry({ part, kind, identity, target, text }: Pick<MeshChange, 'part' | 'kind' | 'identity' | 'target' | 'text'>) {
  const { t } = useTranslation()
  return (
    <span className="flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-0.5 text-sm">
      {kind && <KindBadge kind={kind} />}
      <span className="text-xs text-fg-muted">{t(`mesh.history.parts.${part}`)}</span>
      {identity && <span className="break-all font-mono text-sm">{identity}</span>}
      {target && target !== identity && (
        <span className="inline-flex items-center gap-1 text-xs text-fg-muted">
          <ArrowRight aria-hidden className="size-3" />
          <span className="break-all">{target}</span>
        </span>
      )}
      {text && <span className="text-xs text-fg-muted">{text}</span>}
    </span>
  )
}

function Changes({ changes, total, label }: { changes: MeshChange[]; total: number; label: string }) {
  const { t } = useTranslation()
  if (changes.length === 0) return <p className="text-sm text-fg-muted">{t('mesh.history.noChanges')}</p>
  return (
    <>
      <ul aria-label={label} className="grid gap-1.5">
        {changes.map((change, index) => (
          <li key={index} className="flex items-start gap-2">
            <Badge tone={TONE[change.change]} className="mt-px shrink-0">
              {t(`mesh.history.change.${change.change}`)}
            </Badge>
            <span className="min-w-0">
              <Entry part={change.part} kind={change.kind} identity={change.identity} target={change.name ?? change.target} text={change.text} />
              {change.fields.length > 0 && (
                <span className="block text-xs text-fg-subtle">
                  {t('mesh.history.fields', { fields: change.fields.map((field) => t(`mesh.history.field.${field}`, { defaultValue: field })).join(', ') })}
                </span>
              )}
            </span>
          </li>
        ))}
      </ul>
      {total > changes.length && <p className="mt-1.5 text-xs text-fg-muted">{t('mesh.history.more', { count: total - changes.length })}</p>}
    </>
  )
}

/**
 * The revisions of one system version, newest first: when, at which commit and what changed. Each
 * opens the whole mesh as it was then, or is compared with the latest one.
 */
export function SystemHistory({ project, version, shown, onAt }: { project: string; version: string; shown: number | undefined; onAt: (at: string | null) => void }) {
  const { t } = useTranslation()
  const history = useMeshHistory(project, version)
  if (history.isPending) return <SkeletonList rows={4} label={t('common.loading')} />
  if (history.isError) return <ErrorState compact message={errorMessage(history.error, t)} onRetry={() => void history.refetch()} retrying={history.isFetching} />
  const revisions = history.data.pages.flatMap((page) => page.revisions)
  return (
    <>
      <ol aria-label={t('mesh.history.revisions')} className="divide-y rounded-md border">
        {revisions.map((revision) => (
          <RevisionRow key={revision.revision} project={project} version={version} revision={revision} shown={revision.revision === shown} onAt={onAt} />
        ))}
      </ol>
      {history.hasNextPage && (
        <Button size="sm" className="mt-3" disabled={history.isFetchingNextPage} onClick={() => void history.fetchNextPage()}>
          {t('mesh.history.older')}
        </Button>
      )}
    </>
  )
}

function RevisionRow({ project, version, revision, shown, onAt }: { project: string; version: string; revision: MeshRevision; shown: boolean; onAt: (at: string | null) => void }) {
  const { t } = useTranslation()
  const [comparing, setComparing] = useState(false)
  const compare = useMeshCompare(project, version, comparing ? revision.revision : null)
  const number = t('mesh.history.revision', { number: revision.revision })
  return (
    <li aria-current={shown || undefined} aria-label={number} className="grid gap-2 px-3 py-2.5 aria-[current]:bg-accent-soft/40">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-sm">
        <span className="font-medium">{number}</span>
        <RelativeTime value={revision.recorded_at} className="text-fg-muted" />
        {revision.commit && <span className="font-mono text-xs text-fg-subtle">{revision.commit.slice(0, 8)}</span>}
        {revision.latest && <Badge tone="accent">{t('mesh.history.latestBadge')}</Badge>}
        {revision.retired && <Badge tone="danger">{t('mesh.history.retired')}</Badge>}
      </div>
      <Changes changes={revision.changes} total={revision.added + revision.changed + revision.removed} label={t('mesh.history.changesIn', { number: revision.revision })} />
      {!revision.latest && (
        <div className="flex flex-wrap gap-2">
          {!shown && !revision.retired && (
            <Button size="sm" onClick={() => onAt(revision.recorded_at)}>
              <History />
              {t('mesh.history.view')}
            </Button>
          )}
          <Button size="sm" variant="ghost" aria-expanded={comparing} onClick={() => setComparing(!comparing)}>
            <GitCompareArrows />
            {t('mesh.history.compare')}
          </Button>
        </div>
      )}
      {comparing && (
        <div className="rounded-md border bg-surface-2 p-3">
          {compare.isPending ? (
            <SkeletonList rows={2} label={t('common.loading')} />
          ) : compare.isError ? (
            <ErrorState compact message={errorMessage(compare.error, t)} onRetry={() => void compare.refetch()} retrying={compare.isFetching} />
          ) : (
            <Changes changes={compare.data.changes} total={compare.data.changes.length} label={t('mesh.history.sinceRevision', { number: revision.revision })} />
          )}
        </div>
      )}
    </li>
  )
}
