import { useTranslation } from 'react-i18next'
import { Link } from 'react-router'
import { KeyRound, Server } from 'lucide-react'
import { useWorkers } from '@/api/queries'
import type { Worker, Workers } from '@/api/schemas'
import { SectionTitle } from '@/components/page'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Card } from '@/components/ui/card'
import { CopyButton } from '@/components/ui/copy-button'
import { RelativeTime } from '@/components/ui/relative-time'
import { SkeletonList } from '@/components/ui/skeleton'
import { EmptyState, ErrorState } from '@/components/ui/states'
import { errorMessage } from '@/lib/errors'
import { cn } from '@/lib/utils'

/** The workers that index: their health, the hosts they reach, their keys and current jobs, plus the queue. */
export function WorkersView() {
  const { t } = useTranslation()
  const workers = useWorkers()
  if (workers.isError) {
    return <ErrorState message={errorMessage(workers.error, t)} onRetry={() => void workers.refetch()} retrying={workers.isFetching} />
  }
  if (workers.isPending) {
    return (
      <Card className="p-4">
        <SkeletonList rows={3} label={t('common.loading')} />
      </Card>
    )
  }
  return (
    <div className="grid gap-8">
      <Queue queue={workers.data.queue} />
      <section aria-labelledby="workers">
        <SectionTitle id="workers" count={workers.data.workers.length}>
          {t('repositories.workers.title')}
        </SectionTitle>
        <p className="mb-3 text-sm text-fg-muted">{t('repositories.workers.body')}</p>
        {workers.data.workers.length === 0 ? (
          <Card>
            <EmptyState icon={<Server />} title={t('repositories.workers.noneTitle')}>
              {t('repositories.workers.none')}
            </EmptyState>
          </Card>
        ) : (
          <ul className="grid gap-3" aria-label={t('repositories.workers.title')}>
            {workers.data.workers.map((worker) => (
              <li key={worker.worker_id}>
                <WorkerCard worker={worker} />
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  )
}

function Queue({ queue }: { queue: Workers['queue'] }) {
  const { t } = useTranslation()
  const counters = [
    ['queued', queue.queued],
    ['leased', queue.leased],
    ['failed', queue.failed_24h],
    ['limit', queue.max_queued_jobs],
  ] as const
  return (
    <section aria-labelledby="queue">
      <SectionTitle id="queue">{t('repositories.queue.title')}</SectionTitle>
      <Card className="p-4">
        <dl className="grid grid-cols-2 gap-4 sm:grid-cols-4">
          {counters.map(([key, value]) => (
            <div key={key}>
              <dt className="text-sm text-fg-muted">{t(`repositories.queue.${key}`)}</dt>
              <dd className={cn('tabular text-xl font-semibold', key === 'failed' && value > 0 && 'text-danger')}>{value}</dd>
            </div>
          ))}
        </dl>
      </Card>
    </section>
  )
}

function WorkerCard({ worker }: { worker: Worker }) {
  const { t } = useTranslation()
  return (
    <Card className="grid gap-3 p-4">
      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
        <StatusDot tone={worker.online ? 'success' : 'neutral'} />
        <h3 className="font-semibold">{worker.hostname}</h3>
        <span className="font-mono text-xs text-fg-subtle">{worker.code_version}</span>
        <Badge tone={worker.online ? 'success' : 'neutral'}>{worker.online ? t('repositories.workers.online') : t('repositories.workers.offline')}</Badge>
        <span className="text-xs text-fg-muted">
          {t('repositories.workers.heartbeat')} <RelativeTime value={worker.heartbeat_at} />
        </span>
      </div>
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-sm">
        <dt className="text-fg-muted">{t('repositories.workers.owner')}</dt>
        <dd className="truncate font-mono text-xs leading-5">{worker.owner}</dd>
        <dt className="text-fg-muted">{t('repositories.workers.capacity')}</dt>
        <dd>{t('repositories.workers.load', { active: worker.active_jobs, capacity: worker.capacity })}</dd>
        <dt className="text-fg-muted">{t('repositories.workers.hosts')}</dt>
        <dd className="flex flex-wrap gap-1">
          {worker.hosts.length === 0
            ? t('repositories.workers.allHosts')
            : worker.hosts.map((host) => (
                <Badge key={host} tone="outline" className="font-mono">
                  {host}
                </Badge>
              ))}
        </dd>
        <dt className="text-fg-muted">{t('repositories.workers.sandbox')}</dt>
        <dd>{worker.scip_sandbox ? t(`repositories.workers.sandboxes.${worker.scip_sandbox}`, { defaultValue: worker.scip_sandbox }) : t('repositories.workers.noSandbox')}</dd>
        <dt className="text-fg-muted">{t('repositories.workers.started')}</dt>
        <dd>
          <RelativeTime value={worker.started_at} />
          {worker.last_lease_at && (
            <span className="text-fg-muted">
              {' · '}
              {t('repositories.workers.lastLease')} <RelativeTime value={worker.last_lease_at} />
            </span>
          )}
        </dd>
        <dt className="text-fg-muted">{t('repositories.workers.keys')}</dt>
        <dd className="grid gap-1">
          {worker.ssh_public_keys.map((key) => (
            <p key={key.fingerprint} className="flex min-w-0 items-center gap-1 text-xs">
              <KeyRound aria-hidden className="size-3.5 shrink-0 text-fg-subtle" />
              <span className="text-fg-muted">{key.type}</span>
              <code className="truncate">{key.fingerprint}</code>
              <CopyButton value={key.fingerprint} label={t('repositories.workers.copyKey')} />
            </p>
          ))}
        </dd>
        {worker.last_error_code && (
          <>
            <dt className="text-fg-muted">{t('repositories.workers.lastError')}</dt>
            <dd className="font-mono text-xs leading-5 text-danger">{worker.last_error_code}</dd>
          </>
        )}
      </dl>
      {worker.jobs.length > 0 && (
        <ul className="grid gap-2 border-t pt-3" aria-label={t('repositories.workers.jobs', { worker: worker.hostname })}>
          {worker.jobs.map((job) => (
            <li key={job.id} className="grid gap-0.5 text-sm">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{t(`repositories.jobKind.${job.kind}`, { defaultValue: job.kind })}</span>
                <Link to={`/repositories/${job.repository_id}`} className="hover:underline">
                  {job.repository}
                </Link>
                {job.branch && <span className="font-mono text-xs">{job.branch}</span>}
                {job.started_at && (
                  <span className="text-xs text-fg-subtle">
                    <RelativeTime value={job.started_at} />
                  </span>
                )}
              </div>
              {job.progress && <p className="text-xs text-fg-muted">{job.progress}</p>}
              {job.lease_expires_at && (
                <p className="text-xs text-fg-subtle">
                  {t('repositories.workers.leaseExpires')} <RelativeTime value={job.lease_expires_at} />
                </p>
              )}
            </li>
          ))}
        </ul>
      )}
    </Card>
  )
}
