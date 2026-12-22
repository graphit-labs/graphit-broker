import { useId, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { BarChart3, FolderGit2, Laptop, Server, Users } from 'lucide-react'
import { useUsage, useUsageSettings, useSaveUsageSettings } from '@/api/queries'
import { USAGE_CATEGORIES, type UsageCategory, type UsageSettings, type UsageSummary } from '@/api/schemas'
import { useSession } from '@/app/session'
import { Page, PageHeader, SectionTitle } from '@/components/page'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Field } from '@/components/ui/label'
import { RelativeTime } from '@/components/ui/relative-time'
import { Segmented, SegmentedItem } from '@/components/ui/segmented'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState, ErrorState } from '@/components/ui/states'
import { Checkbox, Switch } from '@/components/ui/switch'
import { Tooltip } from '@/components/ui/tooltip'
import { useToast } from '@/components/ui/toast'
import { errorMessage } from '@/lib/errors'

const PERIODS = [7, 30, 90] as const
/** Fixed category order; each keeps its color whatever the period shows. */
const SERIES: Record<UsageCategory, string> = { installation: 'var(--series-1)', project: 'var(--series-2)', mcp: 'var(--series-3)', web: 'var(--series-4)' }

/**
 * Usage: what the Graphit installations signed in to this Broker report (crates/broker-presence/src/usage.rs).
 * The settings decide which categories are kept and whether counts name people; the dashboard reads the counts.
 */
export function UsagePage() {
  const { t } = useTranslation()
  const [days, setDays] = useState<number>(30)
  const usage = useUsage(days)
  return (
    <Page wide>
      <PageHeader
        title={t('usage.title')}
        description={t('usage.description')}
        actions={
          <Segmented value={String(days)} onValueChange={(v) => setDays(Number(v))} aria-label={t('usage.period')}>
            {PERIODS.map((p) => (
              <SegmentedItem key={p} value={String(p)}>
                {t('usage.days', { count: p })}
              </SegmentedItem>
            ))}
          </Segmented>
        }
      />
      <div className="grid grid-cols-[minmax(0,1fr)] gap-8">
        <Settings />
        {usage.isPending ? (
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4" role="status" aria-label={t('common.loading')}>
            {Array.from({ length: 4 }, (_, i) => (
              <Skeleton key={i} className="h-24" />
            ))}
          </div>
        ) : usage.isError ? (
          <ErrorState title={t('usage.error')} message={errorMessage(usage.error, t)} onRetry={() => void usage.refetch()} retrying={usage.isFetching} />
        ) : (
          <Dashboard summary={usage.data} />
        )}
      </div>
    </Page>
  )
}

function Settings() {
  const { t } = useTranslation()
  const { isAdmin, session } = useSession()
  const editable = isAdmin || session.permissions.includes('*')
  const settings = useUsageSettings()
  const save = useSaveUsageSettings()
  const toast = useToast()
  const uid = useId()
  /** Unsaved edits; none shows the stored settings. */
  const [edit, setDraft] = useState<UsageSettings | null>(null)

  if (settings.isPending) return <Skeleton className="h-40" />
  if (settings.isError) return <ErrorState title={t('usage.settings.error')} message={errorMessage(settings.error, t)} onRetry={() => void settings.refetch()} retrying={settings.isFetching} />
  const stored = settings.data
  const draft = edit ?? stored
  const dirty = JSON.stringify(draft) !== JSON.stringify(stored)
  const retentionValid = Number.isInteger(draft.retention_days) && draft.retention_days >= 1 && draft.retention_days <= 3650
  const toggle = (category: UsageCategory, on: boolean) =>
    setDraft({ ...draft, categories: USAGE_CATEGORIES.filter((c) => (c === category ? on : draft.categories.includes(c))) })

  return (
    <section aria-labelledby={`${uid}-settings`}>
      <SectionTitle id={`${uid}-settings`}>{t('usage.settings.title')}</SectionTitle>
      <Card>
        <CardContent className="grid gap-5">
          <p className="text-sm text-fg-muted">{t('usage.settings.how')}</p>
          <fieldset className="grid gap-3" disabled={!editable}>
            <legend className="mb-2 text-sm font-medium">{t('usage.settings.categories')}</legend>
            {USAGE_CATEGORIES.map((category) => (
              <label key={category} className="flex items-start gap-3 text-sm">
                <Checkbox className="mt-0.5" checked={draft.categories.includes(category)} onCheckedChange={(v) => toggle(category, v === true)} aria-label={t(`usage.categories.${category}`)} />
                <span>
                  <span className="font-medium">{t(`usage.categories.${category}`)}</span>
                  <span className="block text-fg-muted">{t(`usage.categoryHints.${category}`)}</span>
                </span>
              </label>
            ))}
          </fieldset>
          <label className="flex items-start gap-3 text-sm">
            <Switch className="mt-0.5" checked={draft.people} disabled={!editable} onCheckedChange={(people) => setDraft({ ...draft, people })} aria-label={t('usage.settings.people')} />
            <span>
              <span className="font-medium">{t('usage.settings.people')}</span>
              <span className="block text-fg-muted">{draft.people ? t('usage.settings.peopleOn') : t('usage.settings.peopleOff')}</span>
            </span>
          </label>
          <Field id={`${uid}-retention`} label={t('usage.settings.retention')} hint={t('usage.settings.retentionHint')} error={retentionValid ? null : t('usage.settings.retentionError')} className="max-w-xs">
            <Input
              id={`${uid}-retention`}
              type="number"
              min={1}
              max={3650}
              value={Number.isNaN(draft.retention_days) ? '' : draft.retention_days}
              readOnly={!editable}
              onChange={(e) => setDraft({ ...draft, retention_days: e.target.valueAsNumber })}
            />
          </Field>
          {editable ? (
            <div className="flex flex-wrap gap-2">
              <Button
                variant="primary"
                disabled={!dirty || !retentionValid || save.isPending}
                onClick={() =>
                  save.mutate(draft, {
                    onSuccess: () => {
                      setDraft(null)
                      toast({ title: t('usage.settings.saved') })
                    },
                    onError: (error) => toast({ tone: 'danger', title: t('usage.settings.failed'), description: errorMessage(error, t) }),
                  })
                }
              >
                {t('usage.settings.save')}
              </Button>
              {dirty && (
                <Button variant="secondary" onClick={() => setDraft(null)}>
                  {t('usage.settings.reset')}
                </Button>
              )}
            </div>
          ) : (
            <p className="text-sm font-medium">{t('usage.settings.readOnly')}</p>
          )}
        </CardContent>
      </Card>
    </section>
  )
}

function Dashboard({ summary }: { summary: UsageSummary }) {
  const { t, i18n } = useTranslation()
  const n = (value: number) => new Intl.NumberFormat(i18n.language).format(value)
  if (summary.totals.events === 0 && summary.installations.length === 0) {
    return (
      <EmptyState icon={<BarChart3 />} title={t('usage.empty.title')}>
        {t('usage.empty.body')}
      </EmptyState>
    )
  }
  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-8">
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <Stat icon={<Laptop />} label={t('usage.totals.installations')} value={n(summary.totals.installations)} note={t('usage.totals.active', { count: summary.totals.active_installations })} />
        <Stat icon={<FolderGit2 />} label={t('usage.totals.projects')} value={n(summary.totals.projects)} />
        <Stat icon={<Users />} label={t('usage.totals.people')} value={n(summary.totals.people)} />
        <Stat icon={<BarChart3 />} label={t('usage.totals.events', { count: summary.days })} value={n(summary.totals.events)} />
      </div>
      <Daily summary={summary} />
      <section aria-labelledby="usage-installations">
        <SectionTitle id="usage-installations" count={summary.installations.length}>
          {t('usage.installations.title')}
        </SectionTitle>
        <Table
          label={t('usage.installations.title')}
          head={[t('usage.installations.id'), t('usage.installations.kind'), t('usage.installations.version'), t('usage.installations.person'), t('usage.installations.projects'), t('usage.installations.events'), t('usage.installations.lastSeen')]}
          rows={summary.installations.map((i) => [
            <span key="id" className="font-mono text-xs" title={i.id}>
              {i.id}
            </span>,
            <Badge key="kind" tone={i.kind === 'server' ? 'accent' : 'neutral'}>
              {i.kind === 'server' ? <Server aria-hidden className="size-3" /> : <Laptop aria-hidden className="size-3" />}
              {t(`usage.kinds.${i.kind}`, { defaultValue: i.kind })}
            </Badge>,
            <span key="v">
              {i.graphit_version} <span className="text-fg-muted">· {i.os}/{i.arch}</span>
            </span>,
            i.person ?? <span className="text-fg-muted">{t('usage.anonymous')}</span>,
            n(i.projects),
            n(i.events),
            <RelativeTime key="seen" value={i.last_seen} />,
          ])}
        />
      </section>
      <section aria-labelledby="usage-projects">
        <SectionTitle id="usage-projects" count={summary.projects.length}>
          {t('usage.projects.title')}
        </SectionTitle>
        <Table
          label={t('usage.projects.title')}
          head={[t('usage.projects.name'), t('usage.projects.versions'), t('usage.projects.installations'), t('usage.projects.events'), t('usage.projects.index'), t('usage.projects.lastSeen')]}
          rows={summary.projects.map((p) => [
            <span key="name" className="font-medium" title={p.id}>
              {p.name || p.id}
            </span>,
            p.versions.join(', '),
            n(p.installations),
            n(Object.values(p.events).reduce((a, b) => a + b, 0)),
            p.index_failures ? t('usage.projects.indexFailed', { runs: n(p.index_runs), failed: n(p.index_failures) }) : n(p.index_runs),
            <RelativeTime key="seen" value={p.last_seen} />,
          ])}
        />
      </section>
      {summary.people.length > 0 && (
        <section aria-labelledby="usage-people">
          <SectionTitle id="usage-people" count={summary.people.length}>
            {t('usage.people.title')}
          </SectionTitle>
          <Table
            label={t('usage.people.title')}
            head={[t('usage.people.name'), ...USAGE_CATEGORIES.map((c) => t(`usage.categories.${c}`)), t('usage.people.lastSeen')]}
            rows={summary.people.map((p) => [
              <span key="name" title={p.subject}>
                {p.name || p.subject}
              </span>,
              ...USAGE_CATEGORIES.map((c) => n(p.events[c] ?? 0)),
              <RelativeTime key="seen" value={p.last_seen} />,
            ])}
          />
        </section>
      )}
      <section aria-labelledby="usage-events">
        <SectionTitle id="usage-events">{t('usage.events.title')}</SectionTitle>
        <Table
          label={t('usage.events.title')}
          head={[t('usage.events.category'), t('usage.events.event'), t('usage.events.detail'), t('usage.events.outcome'), t('usage.events.count')]}
          rows={summary.events.map((e) => [
            t(`usage.categories.${e.category}`, { defaultValue: e.category }),
            t(`usage.eventNames.${e.event}`, { defaultValue: e.event }),
            <span key="d" className="font-mono text-xs">
              {e.detail || '—'}
            </span>,
            <Badge key="o" tone={e.outcome === 'ok' ? 'success' : e.outcome === 'error' ? 'danger' : 'neutral'}>
              {t(`usage.outcomes.${e.outcome}`, { defaultValue: e.outcome })}
            </Badge>,
            n(e.count),
          ])}
        />
      </section>
    </div>
  )
}

function Stat({ icon, label, value, note }: { icon: ReactNode; label: string; value: string; note?: string }) {
  return (
    <Card>
      <CardContent className="grid gap-1">
        <span className="flex items-center gap-2 text-sm text-fg-muted [&_svg]:size-4">
          {icon}
          {label}
        </span>
        <span className="text-2xl font-semibold tabular-nums">{value}</span>
        {note && <span className="text-sm text-fg-muted">{note}</span>}
      </CardContent>
    </Card>
  )
}

/** Events per day, stacked by category, with a table of the same numbers. */
function Daily({ summary }: { summary: UsageSummary }) {
  const { t, i18n } = useTranslation()
  const [view, setView] = useState<'chart' | 'table'>('chart')
  const n = (value: number) => new Intl.NumberFormat(i18n.language).format(value)
  const total = (categories: Record<string, number>) => USAGE_CATEGORIES.reduce((sum, c) => sum + (categories[c] ?? 0), 0)
  const max = Math.max(1, ...summary.daily.map((d) => total(d.categories)))
  // The chart spans the whole period, a bar per UTC day; days without counts stay empty.
  const counted = new Map(summary.daily.map((d) => [d.day, d.categories]))
  const days: { day: string; categories: Record<string, number> }[] = []
  if (summary.daily.length > 0) {
    const last = [new Date().toISOString().slice(0, 10), summary.daily.at(-1)!.day].sort().at(-1)!
    for (let at = new Date(`${summary.since.slice(0, 10)}T00:00:00Z`); ; at = new Date(at.getTime() + 86_400_000)) {
      const iso = at.toISOString().slice(0, 10)
      days.push({ day: iso, categories: counted.get(iso) ?? {} })
      if (iso >= last || days.length > 400) break
    }
  }
  const day = (iso: string) => new Intl.DateTimeFormat(i18n.language, { month: 'short', day: 'numeric', timeZone: 'UTC' }).format(new Date(`${iso}T00:00:00Z`))
  return (
    <section aria-labelledby="usage-daily">
      <SectionTitle
        id="usage-daily"
        action={
          <Segmented value={view} onValueChange={(v) => setView(v as 'chart' | 'table')} aria-label={t('usage.daily.view')}>
            <SegmentedItem value="chart">{t('usage.daily.chart')}</SegmentedItem>
            <SegmentedItem value="table">{t('usage.daily.table')}</SegmentedItem>
          </Segmented>
        }
      >
        {t('usage.daily.title')}
      </SectionTitle>
      <Card>
        <CardContent>
          {summary.daily.length === 0 ? (
            <p className="text-sm text-fg-muted">{t('usage.daily.none')}</p>
          ) : view === 'table' ? (
            <Table
              label={t('usage.daily.title')}
              head={[t('usage.daily.day'), ...USAGE_CATEGORIES.map((c) => t(`usage.categories.${c}`)), t('usage.daily.total')]}
              rows={summary.daily.map((d) => [day(d.day), ...USAGE_CATEGORIES.map((c) => n(d.categories[c] ?? 0)), n(total(d.categories))])}
            />
          ) : (
            <div className="grid gap-3">
              <ul className="flex flex-wrap gap-4 text-sm" aria-label={t('usage.daily.legend')}>
                {USAGE_CATEGORIES.map((c) => (
                  <li key={c} className="flex items-center gap-1.5">
                    <span aria-hidden className="size-2.5 rounded-sm" style={{ background: SERIES[c] }} />
                    {t(`usage.categories.${c}`)}
                  </li>
                ))}
              </ul>
              <div className="flex items-end justify-between gap-0.5 border-b border-border" style={{ height: '10rem' }} role="img" aria-label={t('usage.daily.summary', { max: n(max) })}>
                {days.map((d) => (
                  <Tooltip
                    key={d.day}
                    content={
                      <span className="grid gap-0.5">
                        <span className="font-medium">
                          {day(d.day)} · {n(total(d.categories))}
                        </span>
                        {USAGE_CATEGORIES.filter((c) => d.categories[c]).map((c) => (
                          <span key={c}>
                            {t(`usage.categories.${c}`)}: {n(d.categories[c]!)}
                          </span>
                        ))}
                      </span>
                    }
                  >
                    <div className="flex h-full min-w-1 max-w-8 flex-1 flex-col-reverse gap-[2px] hover:opacity-80" tabIndex={0} aria-label={`${day(d.day)}: ${n(total(d.categories))}`}>
                      {USAGE_CATEGORIES.filter((c) => d.categories[c]).map((c, i, shown) => (
                        <div
                          key={c}
                          className={i === shown.length - 1 ? 'rounded-t-[4px]' : undefined}
                          style={{ background: SERIES[c], height: `${((d.categories[c] ?? 0) / max) * 100}%`, minHeight: 2 }}
                        />
                      ))}
                    </div>
                  </Tooltip>
                ))}
              </div>
              <div className="flex justify-between text-xs text-fg-muted">
                <span>{day(days[0]!.day)}</span>
                <span>{t('usage.daily.peak', { max: n(max) })}</span>
                <span>{day(days.at(-1)!.day)}</span>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </section>
  )
}

function Table({ label, head, rows }: { label: string; head: string[]; rows: ReactNode[][] }) {
  const { t } = useTranslation()
  if (rows.length === 0) return <p className="text-sm text-fg-muted">{t('usage.none')}</p>
  return (
    <Card className="min-w-0 overflow-x-auto">
      <table className="w-full text-sm" aria-label={label}>
        <thead className="text-left text-fg-muted">
          <tr>
            {head.map((h) => (
              <th key={h} scope="col" className="px-4 py-2 font-medium">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y">
          {rows.map((row, i) => (
            <tr key={i}>
              {row.map((cell, j) => (
                <td key={j} className="px-4 py-2 tabular-nums">
                  {cell}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </Card>
  )
}
