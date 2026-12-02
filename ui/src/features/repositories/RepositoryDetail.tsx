import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router'
import { RefreshCw, Trash2 } from 'lucide-react'
import {
  useConfirmProject,
  useDeleteRepository,
  useProbeRepository,
  usePruneBranch,
  useReindexBranch,
  useRepository,
  useRetryJob,
  useScanRepository,
} from '@/api/queries'
import type { Branch, IndexingJob, Repository } from '@/api/schemas'
import { useSession } from '@/app/session'
import { BackLink, Page, PageHeader, SectionTitle } from '@/components/page'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { CopyButton } from '@/components/ui/copy-button'
import { RelativeTime } from '@/components/ui/relative-time'
import { SkeletonList } from '@/components/ui/skeleton'
import { Switch } from '@/components/ui/switch'
import { ErrorState } from '@/components/ui/states'
import { useToast } from '@/components/ui/toast'
import { errorMessage } from '@/lib/errors'
import { SettingsPanel } from './SettingsPanel'
import { STATUS_TONE } from './status'
import { WebhookPanel } from './WebhookPanel'

const BRANCH_TONE: Record<string, 'success' | 'warning' | 'danger' | 'neutral' | 'info'> = {
  indexed: 'success',
  pending: 'info',
  failed: 'danger',
  project_mismatch: 'warning',
}
const JOB_TONE: Record<string, 'success' | 'warning' | 'danger' | 'neutral' | 'info'> = {
  succeeded: 'success',
  leased: 'info',
  queued: 'neutral',
  failed: 'danger',
  cancelled: 'neutral',
  superseded: 'neutral',
}
const sha12 = (sha: string | null | undefined) => sha?.slice(0, 12)

export function RepositoryDetail({ id }: { id: string }) {
  const { t } = useTranslation()
  const { can } = useSession()
  const detail = useRepository(id)
  const writable = can('repositories.write')
  return (
    <Page>
      <BackLink to="/repositories">{t('repositories.title')}</BackLink>
      {detail.isError ? (
        <ErrorState title={t('repositories.error')} message={errorMessage(detail.error, t)} onRetry={() => void detail.refetch()} retrying={detail.isFetching} />
      ) : detail.isPending ? (
        <Card className="mt-4 p-4">
          <SkeletonList rows={4} label={t('common.loading')} />
        </Card>
      ) : (
        <>
          <PageHeader
            className="mt-3"
            title={detail.data.repository.name}
            description={<span className="font-mono text-sm">{detail.data.repository.url}</span>}
            meta={<Badge tone={STATUS_TONE[detail.data.repository.status]}>{t(`repositories.status.${detail.data.repository.status}`)}</Badge>}
            actions={writable && <Actions repository={detail.data.repository} />}
          />
          <div className="grid gap-8">
            {detail.data.repository.status === 'deleting' && (
              <Card role="status" className="flex gap-3 border-danger/40 p-4 text-sm">
                <Trash2 aria-hidden className="mt-0.5 size-4 shrink-0 text-danger" />
                <span>
                  {t('repositories.deleting')} <RelativeTime value={detail.data.repository.deleting_since} className="text-fg-muted" />
                </span>
              </Card>
            )}
            {(detail.data.repository.status === 'awaiting_probe' || detail.data.repository.status === 'awaiting_confirmation') && (
              <Confirmation repository={detail.data.repository} writable={writable} />
            )}
            <div className="grid gap-8 lg:grid-cols-2 lg:items-start">
              <WebhookPanel repository={detail.data.repository} writable={writable} />
              <SettingsPanel repository={detail.data.repository} writable={writable} />
            </div>
            <Branches repository={detail.data.repository} branches={detail.data.branches} writable={writable} />
            <Jobs jobs={detail.data.jobs} writable={writable} />
          </div>
        </>
      )}
    </Page>
  )
}

/** Probe result: the project the default branch's marker names, to confirm and pin. */
function Confirmation({ repository, writable }: { repository: Repository; writable: boolean }) {
  const { t } = useTranslation()
  const confirm = useConfirmProject()
  const probe = useProbeRepository()
  const job = repository.probe
  const marker = (job?.result as { marker?: { id: string; name?: string | null; ephemeral: boolean } | null } | undefined)?.marker
  return (
    <section aria-labelledby="confirmation">
      <SectionTitle id="confirmation">{t('repositories.confirm.title')}</SectionTitle>
      <Card className="grid gap-3 p-4">
        {!job || job.state === 'queued' || job.state === 'leased' ? (
          <p className="text-sm text-fg-muted">{t('repositories.confirm.waiting')}</p>
        ) : job.state === 'failed' ? (
          <p role="alert" className="text-sm text-danger">
            {t('repositories.confirm.failed', { code: job.error_code ?? job.state })} {job.error_message}
          </p>
        ) : marker && !marker.ephemeral ? (
          <>
            <p className="text-sm">{t('repositories.confirm.found', { branch: repository.default_branch ?? '' })}</p>
            <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-sm">
              <dt className="text-fg-muted">{t('repositories.confirm.name')}</dt>
              <dd className="font-medium">{marker.name ?? '—'}</dd>
              <dt className="text-fg-muted">{t('repositories.confirm.id')}</dt>
              <dd className="font-mono">{marker.id}</dd>
            </dl>
            {writable && (
              <Button
                variant="primary"
                className="justify-self-start"
                disabled={confirm.isPending || !marker.name}
                onClick={() => confirm.mutate({ id: repository.id, project: { id: marker.id, name: marker.name ?? '' } })}
              >
                {t('repositories.confirm.action')}
              </Button>
            )}
            {confirm.isError && (
              <p role="alert" className="text-sm text-danger">
                {errorMessage(confirm.error, t)}
              </p>
            )}
          </>
        ) : (
          <p className="text-sm text-fg-muted">{t('repositories.confirm.noMarker')}</p>
        )}
        {writable && job && job.state !== 'queued' && job.state !== 'leased' && (
          <Button variant="secondary" className="justify-self-start" disabled={probe.isPending} onClick={() => probe.mutate(repository.id)}>
            <RefreshCw aria-hidden />
            {t('repositories.confirm.probeAgain')}
          </Button>
        )}
      </Card>
    </section>
  )
}

function Actions({ repository }: { repository: Repository }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const toast = useToast()
  const scan = useScanRepository()
  const remove = useDeleteRepository()
  const [deleting, setDeleting] = useState(false)
  // Retiring needs a pinned project; a repository already retiring is deleted at once.
  const canRetire = !!repository.project && repository.status !== 'deleting'
  const [retire, setRetire] = useState(canRetire)
  const onDeleted = ({ state, webhook }: { state: string; webhook: { state: string; error?: string | null } }) => {
    // The hook on the Git host outlives the repository when the Broker could not remove it.
    if (webhook.state === 'delete_failed') {
      toast({ tone: 'danger', title: t('repositories.hook.deleteFailed'), description: webhook.error ?? undefined, duration: 15_000 })
    }
    if (state === 'retiring') {
      setDeleting(false)
      toast({ tone: 'success', title: t('repositories.retiring') })
      return
    }
    navigate('/repositories')
  }
  return (
    <>
      {repository.project && repository.status !== 'deleting' && (
        <Button variant="secondary" disabled={scan.isPending} onClick={() => scan.mutate(repository.id)}>
          <RefreshCw aria-hidden />
          {t('repositories.scan')}
        </Button>
      )}
      <Button variant="secondary" onClick={() => setDeleting(true)}>
        <Trash2 aria-hidden />
        {repository.status === 'deleting' ? t('repositories.deleteNow') : t('repositories.delete')}
      </Button>
      <ConfirmDialog
        open={deleting}
        onOpenChange={setDeleting}
        title={t('repositories.deleteTitle', { name: repository.name })}
        impact={
          <>
            {repository.status === 'deleting' ? t('repositories.deleteNowImpact') : t('repositories.deleteImpact')}
            {canRetire && (
              <label className="mt-3 flex items-start gap-3 rounded-lg border p-3 text-fg">
                <Switch checked={retire} onCheckedChange={setRetire} className="mt-0.5" aria-describedby="retire-help" />
                <span>
                  <span className="block font-medium">{t('repositories.retire')}</span>
                  <span id="retire-help" className="block text-sm text-fg-muted">
                    {t('repositories.retireHelp')}
                  </span>
                </span>
              </label>
            )}
          </>
        }
        confirmLabel={t('repositories.delete')}
        pending={remove.isPending}
        onConfirm={() => remove.mutate({ id: repository.id, retire: canRetire && retire }, { onSuccess: onDeleted })}
      />
    </>
  )
}

function Branches({ repository, branches, writable }: { repository: Repository; branches: Branch[]; writable: boolean }) {
  const { t } = useTranslation()
  const reindex = useReindexBranch()
  const prune = usePruneBranch()
  return (
    <section aria-labelledby="branches">
      <SectionTitle id="branches" count={branches.length}>
        {t('repositories.branches.title')}
      </SectionTitle>
      <Card className="overflow-x-auto">
        {branches.length === 0 ? (
          <p className="p-4 text-sm text-fg-muted">{t('repositories.branches.empty')}</p>
        ) : (
          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase tracking-wide text-fg-muted">
              <tr>
                <th className="px-4 py-2 font-medium">{t('repositories.branches.branch')}</th>
                <th className="px-4 py-2 font-medium">{t('repositories.branches.head')}</th>
                <th className="px-4 py-2 font-medium">{t('repositories.branches.snapshot')}</th>
                <th className="px-4 py-2 font-medium">{t('repositories.branches.status')}</th>
                {writable && <th className="px-4 py-2" />}
              </tr>
            </thead>
            <tbody>
              {branches.map((branch) => (
                <tr key={branch.hash} className="border-t">
                  <td className="px-4 py-2">
                    <span className="font-medium">{branch.name}</span>
                    {branch.name === repository.default_branch && (
                      <Badge tone="outline" className="ml-2">
                        {t('repositories.branches.default')}
                      </Badge>
                    )}
                    <div className="font-mono text-xs text-fg-subtle">{branch.artifact_id}</div>
                  </td>
                  <td className="px-4 py-2 font-mono text-xs">{sha12(branch.head_sha)}</td>
                  <td className="px-4 py-2 font-mono text-xs">
                    {branch.knowledge_version ? (
                      <span className="inline-flex items-center gap-1">
                        {`${branch.name}@${branch.knowledge_version}`}
                        <CopyButton value={`${branch.artifact_id}@latest`} label={t('repositories.branches.copyRef')} />
                      </span>
                    ) : (
                      '—'
                    )}
                    {branch.ast_version && branch.knowledge_version && branch.ast_version !== branch.knowledge_version && (
                      <Badge tone="info" className="ml-2">
                        {t('repositories.branches.updating')}
                      </Badge>
                    )}
                  </td>
                  <td className="px-4 py-2">
                    <Badge tone={BRANCH_TONE[branch.status] ?? 'neutral'}>{t(`repositories.branchStatus.${branch.status}`, { defaultValue: branch.status })}</Badge>
                  </td>
                  {writable && (
                    <td className="whitespace-nowrap px-4 py-2 text-right">
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={reindex.isPending || !branch.head_sha}
                        onClick={() => reindex.mutate({ id: repository.id, hash: branch.hash, force: branch.indexed_sha === branch.head_sha })}
                      >
                        {t('repositories.branches.reindex')}
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={prune.isPending || !repository.project}
                        title={t('repositories.branches.pruneHint')}
                        onClick={() => prune.mutate({ id: repository.id, hash: branch.hash })}
                      >
                        {t('repositories.branches.prune')}
                      </Button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </section>
  )
}

function Jobs({ jobs, writable }: { jobs: IndexingJob[]; writable: boolean }) {
  const { t } = useTranslation()
  const retry = useRetryJob()
  return (
    <section aria-labelledby="jobs">
      <SectionTitle id="jobs" count={jobs.length}>
        {t('repositories.jobs.title')}
      </SectionTitle>
      <Card>
        {jobs.length === 0 ? (
          <p className="p-4 text-sm text-fg-muted">{t('repositories.jobs.empty')}</p>
        ) : (
          <ul aria-label={t('repositories.jobs.title')}>
            {jobs.map((job) => (
              <li key={job.id} className="grid gap-1 border-t px-4 py-3 first:border-t-0">
                <div className="flex flex-wrap items-center gap-2 text-sm">
                  <span className="font-medium">{t(`repositories.jobKind.${job.kind}`, { defaultValue: job.kind })}</span>
                  {job.branch && <span className="font-mono text-xs">{job.branch}</span>}
                  {job.commit && <span className="font-mono text-xs text-fg-subtle">{sha12(job.commit)}</span>}
                  <Badge tone={JOB_TONE[job.state] ?? 'neutral'}>{t(`repositories.jobState.${job.state}`, { defaultValue: job.state })}</Badge>
                  <span className="text-xs text-fg-subtle">
                    <RelativeTime value={job.created_at} />
                  </span>
                  {writable && ['failed', 'cancelled'].includes(job.state) && (
                    <Button size="sm" variant="ghost" className="ml-auto" disabled={retry.isPending} onClick={() => retry.mutate(job.id)}>
                      {t('repositories.jobs.retry')}
                    </Button>
                  )}
                </div>
                {job.error_code && (
                  <p className="text-xs text-danger">
                    {job.error_code}
                    {job.error_message ? `: ${job.error_message}` : ''}
                  </p>
                )}
              </li>
            ))}
          </ul>
        )}
      </Card>
    </section>
  )
}
