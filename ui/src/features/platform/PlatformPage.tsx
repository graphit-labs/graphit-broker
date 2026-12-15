import type { TFunction } from 'i18next'
import { useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Collapsible } from 'radix-ui'
import { Activity, Boxes, ChevronRight, Database, FileCode2, HardDrive, KeyRound, Radio, Sparkles } from 'lucide-react'
import { useConfig, useStatus } from '@/api/queries'
import type { EmbeddingCache, Status } from '@/api/schemas'
import { Page, PageHeader, SectionTitle } from '@/components/page'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { CopyButton } from '@/components/ui/copy-button'
import { RelativeTime } from '@/components/ui/relative-time'
import { Skeleton, SkeletonList } from '@/components/ui/skeleton'
import { ErrorState } from '@/components/ui/states'
import { errorMessage } from '@/lib/errors'

type Health = Status['database']['status']
const TONE: Record<Health, 'success' | 'danger' | 'neutral' | 'warning'> = { ok: 'success', error: 'danger', disabled: 'neutral', stopped: 'warning' }

/** Platform status: health, version and uptime, counts, sign-in, models, storage and recent changes. */
export function PlatformPage() {
  const { t, i18n } = useTranslation()
  const status = useStatus()
  const number = (value: number | null) => (value === null ? t('platform.unknown') : new Intl.NumberFormat(i18n.language).format(value))

  return (
    <Page wide>
      <PageHeader title={t('platform.title')} description={t('platform.description')} />
      {status.isPending ? (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-4" role="status" aria-label={t('common.loading')}>
          {Array.from({ length: 4 }, (_, i) => (
            <Skeleton key={i} className="h-28" />
          ))}
        </div>
      ) : status.isError ? (
        <ErrorState title={t('platform.error')} message={errorMessage(status.error, t)} onRetry={() => void status.refetch()} retrying={status.isFetching} />
      ) : (
        <div className="grid gap-8">
          <section aria-labelledby="health">
            <SectionTitle id="health">{t('platform.health')}</SectionTitle>
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
              <HealthCard icon={<Database />} title={t('platform.database')} health={status.data.database.status}>
                {t(`platform.engines.${status.data.database.engine}`, { defaultValue: status.data.database.engine })}
                {status.data.database.latency_ms != null && ` · ${t('platform.latency', { ms: status.data.database.latency_ms })}`}
              </HealthCard>
              <HealthCard icon={<HardDrive />} title={t('platform.storage')} health={status.data.storage.status}>
                {status.data.storage.routes.length ? (
                  <span className="flex flex-wrap gap-1">
                    {status.data.storage.routes.map((route) => (
                      <Badge key={route} tone={route === status.data.storage.default_route ? 'accent' : 'neutral'} title={route === status.data.storage.default_route ? t('platform.defaultRoute') : undefined}>
                        {route}
                        {route === status.data.storage.default_route && ` · ${t('platform.default')}`}
                      </Badge>
                    ))}
                  </span>
                ) : (
                  t('platform.noRoutes')
                )}
                {status.data.storage.status === 'error' && status.data.storage.error && (
                  <span className="text-danger">
                    {t(`platform.storageError.${status.data.storage.error}`, { defaultValue: status.data.storage.error })}
                    {status.data.storage.stage && ` · ${t(`platform.storageStage.${status.data.storage.stage}`, { defaultValue: status.data.storage.stage })}`}
                  </span>
                )}
              </HealthCard>
              <HealthCard icon={<Sparkles />} title={t('platform.models')} health={worst(status.data.models.embeddings.status, status.data.models.rerank.status)}>
                <ModelLine label={t('platform.embeddings')} model={status.data.models.embeddings} />
                {status.data.models.embeddings.status !== 'disabled' && status.data.models.embeddings.cache && <CacheLine cache={status.data.models.embeddings.cache} />}
                <ModelLine label={t('platform.rerank')} model={status.data.models.rerank} />
              </HealthCard>
              <HealthCard icon={<Radio />} title={t('platform.realtime')} health={status.data.realtime.status}>
                {t(`platform.realtimeText.${status.data.realtime.status}`)}
              </HealthCard>
            </div>
          </section>

          <div className="grid gap-8 lg:grid-cols-2">
            <section aria-labelledby="counts">
              <SectionTitle id="counts">{t('platform.counts')}</SectionTitle>
              <Card>
                <dl className="grid grid-cols-2 gap-px overflow-hidden rounded-lg bg-border sm:grid-cols-4">
                  {(['projects', 'people', 'services', 'admins', 'grants', 'artifacts', 'instances'] as const).map((key) => (
                    <div key={key} className="bg-surface p-3 last:col-span-2">
                      <dt className="text-xs font-medium text-fg-muted">{t(`platform.count.${key}`)}</dt>
                      <dd className="mt-0.5 text-lg font-semibold tabular">{number(status.data.counts[key])}</dd>
                    </div>
                  ))}
                </dl>
              </Card>
            </section>
            <section aria-labelledby="about">
              <SectionTitle id="about">{t('platform.about')}</SectionTitle>
              <Card>
                <CardContent>
                  <dl className="grid gap-3 text-sm sm:grid-cols-2">
                    <Item label={t('platform.version')}>
                      <span className="font-mono">{status.data.version}</span>
                    </Item>
                    <Item label={t('platform.uptime')}>
                      {formatUptime(status.data.uptime_seconds, t)}
                    </Item>
                    <Item label={t('platform.signIn')}>
                      <span className="flex flex-wrap gap-1">
                        {status.data.sign_in.local && <Badge>{t('platform.localAccounts')}</Badge>}
                        {status.data.sign_in.providers.map((p) => (
                          <Badge key={p}>{p}</Badge>
                        ))}
                        {!status.data.sign_in.local && status.data.sign_in.providers.length === 0 && t('platform.noSignIn')}
                      </span>
                    </Item>
                    <Item label={t('platform.captcha')}>{status.data.sign_in.captcha ? t(`platform.captchas.${status.data.sign_in.captcha}`, { defaultValue: status.data.sign_in.captcha }) : t('platform.off')}</Item>
                  </dl>
                </CardContent>
              </Card>
            </section>
          </div>

          <section aria-labelledby="activity">
            <SectionTitle id="activity">{t('platform.activity')}</SectionTitle>
            <Card>
              {status.data.activity.length === 0 ? (
                <p className="px-4 py-6 text-center text-sm text-fg-muted">{t('platform.noActivity')}</p>
              ) : (
                <ul className="divide-y" aria-label={t('platform.activity')}>
                  {status.data.activity.map((event) => (
                    <li key={`${event.kind}|${event.subject}|${event.at}`} className="flex flex-wrap items-center gap-x-3 gap-y-0.5 px-4 py-2.5 text-sm">
                      <Activity aria-hidden className="size-4 shrink-0 text-fg-muted" />
                      <span className="min-w-0 flex-1">
                        {t(`platform.events.${event.kind}`, { role: event.label })}{' '}
                        {event.kind !== 'admin' && event.label ? (
                          <span className="font-medium [overflow-wrap:anywhere]">{event.label}</span>
                        ) : (
                          <span className="font-mono text-xs [overflow-wrap:anywhere]">{event.subject}</span>
                        )}
                      </span>
                      <RelativeTime value={event.at} className="text-xs text-fg-muted" />
                    </li>
                  ))}
                </ul>
              )}
              <p className="border-t px-4 py-2 text-xs text-fg-muted">{t('platform.noAudit')}</p>
            </Card>
          </section>

          <RawConfig />
        </div>
      )}
    </Page>
  )
}

const ORDER: Health[] = ['error', 'stopped', 'ok', 'disabled']
const worst = (...values: Health[]) => ORDER.find((h) => values.includes(h)) ?? 'disabled'

function HealthCard({ icon, title, health, children }: { icon: ReactNode; title: string; health: Health; children: ReactNode }) {
  const { t } = useTranslation()
  return (
    <Card className="min-w-0">
      <CardHeader>
        <CardTitle>
          <span aria-hidden className="text-fg-muted [&_svg]:size-4">
            {icon}
          </span>
          {title}
        </CardTitle>
        <span className="inline-flex items-center gap-1.5 text-sm">
          <StatusDot tone={TONE[health]} />
          {t(`platform.status.${health}`)}
        </span>
      </CardHeader>
      <CardContent className="grid gap-1 text-sm text-fg-muted [overflow-wrap:anywhere]">{children}</CardContent>
    </Card>
  )
}

/** Product names of the llama.cpp backends a local model can run on. */
const BACKEND: Record<string, string> = { cpu: 'CPU', vulkan: 'Vulkan', metal: 'Metal' }

function ModelLine({ label, model }: { label: string; model: Status['models']['embeddings'] }) {
  const { t } = useTranslation()
  return (
    <p>
      <span className="font-medium text-fg">{label}:</span>{' '}
      {model.status === 'disabled' ? (
        t('platform.off')
      ) : (
        <>
          <span className="font-mono text-xs">{model.model}</span>
          {model.local != null && ` · ${model.local ? t('platform.localModel') : t('platform.remoteModel')}`}
          {model.backend && ` · ${BACKEND[model.backend] ?? model.backend}`}
          {model.status !== 'ok' && ` · ${t(`platform.status.${model.status}`)}`}
        </>
      )}
    </p>
  )
}

/** How much of the current vector space the embedding cache answers instead of the provider. */
function CacheLine({ cache }: { cache: EmbeddingCache }) {
  const { t, i18n } = useTranslation()
  const space = cache.spaces?.find((s) => s.cache_space === cache.current_space)
  const totals = space?.totals
  const reused = totals ? totals.hits + totals.shared + totals.duplicates : 0
  const percent = new Intl.NumberFormat(i18n.language, { style: 'percent', maximumFractionDigits: 1 })
  const count = new Intl.NumberFormat(i18n.language)
  const megabytes = new Intl.NumberFormat(i18n.language, { style: 'unit', unit: 'megabyte', maximumFractionDigits: 1 })
  return (
    <p>
      <span className="font-medium text-fg">{t('platform.cache')}:</span>{' '}
      {!cache.enabled
        ? t('platform.off')
        : cache.status === 'error'
          ? t('platform.status.error')
          : [
              totals?.inputs ? t('platform.cacheReused', { percent: percent.format(reused / totals.inputs) }) : t('platform.cacheEmpty'),
              t('platform.cacheVectors', { count: space?.entries ?? 0, formatted: count.format(space?.entries ?? 0) }),
              megabytes.format((space?.bytes ?? 0) / 1e6),
            ].join(' · ')}
    </p>
  )
}

function Item({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs font-medium text-fg-muted">{label}</dt>
      <dd className="mt-0.5">{children}</dd>
    </div>
  )
}

function formatUptime(seconds: number, t: TFunction): string {
  const days = Math.floor(seconds / 86400)
  const hours = Math.floor((seconds % 86400) / 3600)
  const minutes = Math.floor((seconds % 3600) / 60)
  if (days) return t('platform.upDays', { days, hours })
  if (hours) return t('platform.upHours', { hours, minutes })
  return t('platform.upMinutes', { minutes })
}

/** The deployment's redacted YAML, for details the cards above don't show. */
function RawConfig() {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const config = useConfig(open)
  return (
    <Collapsible.Root open={open} onOpenChange={setOpen}>
      <Collapsible.Trigger className="group flex min-h-11 items-center gap-1.5 text-sm font-semibold text-fg-muted hover:text-fg md:min-h-0">
        <ChevronRight aria-hidden className="size-4 transition-transform group-data-[state=open]:rotate-90" />
        <FileCode2 aria-hidden className="size-4" />
        {t('platform.raw')}
      </Collapsible.Trigger>
      <Collapsible.Content className="mt-3">
        <Card>
          <CardHeader>
            <CardTitle>
              <Boxes aria-hidden className="size-4 text-fg-muted" />
              {t('platform.rawTitle')}
            </CardTitle>
            {config.data && <CopyButton value={config.data.yaml} label={t('platform.copyYaml')} />}
          </CardHeader>
          <p className="flex items-center gap-1.5 border-b px-4 py-2 text-xs text-fg-muted">
            <KeyRound aria-hidden className="size-3.5" />
            {t('platform.rawNote')}
          </p>
          {config.isPending ? (
            <SkeletonList rows={4} label={t('common.loading')} className="p-4" />
          ) : config.isError ? (
            <ErrorState compact className="m-4" message={errorMessage(config.error, t)} onRetry={() => void config.refetch()} />
          ) : (
            <pre className="max-h-[32rem] overflow-auto p-4 text-xs leading-5 scrollbar-thin">{config.data.yaml}</pre>
          )}
        </Card>
      </Collapsible.Content>
    </Collapsible.Root>
  )
}
