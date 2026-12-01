import { useId, useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { Link, useParams } from 'react-router'
import { AlertTriangle, GitBranch, KeyRound, Plus, Server } from 'lucide-react'
import { useRegisterRepository, useRepositories, useWorkers } from '@/api/queries'
import type { Repository, WebhookSecret } from '@/api/schemas'
import { useSession } from '@/app/session'
import { Page, PageHeader, SectionTitle } from '@/components/page'
import { Badge, StatusDot } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { CopyButton } from '@/components/ui/copy-button'
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Field } from '@/components/ui/label'
import { RelativeTime } from '@/components/ui/relative-time'
import { SkeletonList } from '@/components/ui/skeleton'
import { EmptyState, ErrorState } from '@/components/ui/states'
import { errorMessage, fieldError } from '@/lib/errors'
import { RepositoryDetail } from './RepositoryDetail'
import { STATUS_TONE } from './status'

/** Repositories the Broker indexes: register, follow their workers' keys and open one. */
export function RepositoriesPage() {
  const { id } = useParams()
  return id ? <RepositoryDetail id={id} /> : <RepositoryList />
}

function RepositoryList() {
  const { t } = useTranslation()
  const { can } = useSession()
  const repositories = useRepositories()
  const [registering, setRegistering] = useState(false)
  return (
    <Page>
      <PageHeader
        title={t('repositories.title')}
        description={t('repositories.description')}
        actions={
          can('repositories.write') && (
            <Button variant="primary" onClick={() => setRegistering(true)}>
              <Plus aria-hidden />
              {t('repositories.register')}
            </Button>
          )
        }
      />
      <div className="grid gap-8 lg:grid-cols-[minmax(0,1fr)_minmax(0,24rem)] lg:items-start">
        <section aria-labelledby="repository-list">
          <SectionTitle id="repository-list" count={repositories.data?.repositories.length}>
            {t('repositories.list')}
          </SectionTitle>
          {repositories.isError ? (
            <ErrorState
              title={t('repositories.error')}
              message={errorMessage(repositories.error, t)}
              onRetry={() => void repositories.refetch()}
              retrying={repositories.isFetching}
            />
          ) : repositories.isPending ? (
            <Card className="p-4">
              <SkeletonList rows={3} label={t('common.loading')} />
            </Card>
          ) : repositories.data.repositories.length === 0 ? (
            <Card>
              <EmptyState icon={<GitBranch />} title={t('repositories.empty.title')}>
                {t('repositories.empty.body')}
              </EmptyState>
            </Card>
          ) : (
            <ul className="grid gap-3">
              {repositories.data.repositories.map((repository) => (
                <li key={repository.id}>
                  <RepositoryCard repository={repository} />
                </li>
              ))}
            </ul>
          )}
        </section>
        <WorkersPanel />
      </div>
      <RegisterDialog open={registering} onOpenChange={setRegistering} />
    </Page>
  )
}

function RepositoryCard({ repository }: { repository: Repository }) {
  const { t } = useTranslation()
  return (
    <Card className="p-4">
      <div className="flex flex-wrap items-start gap-x-3 gap-y-1">
        <GitBranch aria-hidden className="mt-0.5 size-4 shrink-0 text-fg-muted" />
        <div className="min-w-0 flex-1">
          <h3 className="font-semibold">
            <Link to={`/repositories/${repository.id}`} className="hover:underline">
              {repository.name}
            </Link>
          </h3>
          <p className="truncate font-mono text-xs text-fg-muted">{repository.url}</p>
        </div>
        <Badge tone={STATUS_TONE[repository.status]}>{t(`repositories.status.${repository.status}`)}</Badge>
      </div>
      {repository.project && (
        <p className="mt-2 text-sm text-fg-muted">
          {t('repositories.project')}: <span className="font-medium text-fg">{repository.project.name}</span>
          {repository.default_branch && <> · {t('repositories.defaultBranch', { branch: repository.default_branch })}</>}
        </p>
      )}
    </Card>
  )
}

/** The workers that index, and the public keys a Git host must authorize for them. */
function WorkersPanel() {
  const { t } = useTranslation()
  const workers = useWorkers()
  return (
    <section aria-labelledby="workers" className="lg:sticky lg:top-5">
      <SectionTitle id="workers" count={workers.data?.workers.length}>
        {t('repositories.workers.title')}
      </SectionTitle>
      <Card className="grid gap-3 p-4">
        <p className="text-sm text-fg-muted">{t('repositories.workers.body')}</p>
        {workers.isPending ? (
          <SkeletonList rows={2} label={t('common.loading')} />
        ) : workers.isError ? (
          <p role="alert" className="text-sm text-danger">
            {errorMessage(workers.error, t)}
          </p>
        ) : workers.data.workers.length === 0 ? (
          <p className="flex gap-2 rounded-lg bg-warning-soft px-3 py-2 text-sm">
            <Server aria-hidden className="mt-0.5 size-4 shrink-0 text-warning" />
            {t('repositories.workers.none')}
          </p>
        ) : (
          <ul className="grid gap-3" aria-label={t('repositories.workers.title')}>
            {workers.data.workers.map((worker) => (
              <li key={worker.worker_id} className="grid gap-1 border-t pt-3 first:border-t-0 first:pt-0">
                <div className="flex items-center gap-2 text-sm">
                  <StatusDot tone={worker.online ? 'success' : 'neutral'} />
                  <span className="font-medium">{worker.hostname}</span>
                  <span className="text-fg-subtle">{worker.code_version}</span>
                </div>
                <p className="text-xs text-fg-muted">
                  {worker.online ? t('repositories.workers.online') : t('repositories.workers.offline')} ·{' '}
                  <RelativeTime value={worker.heartbeat_at} />
                </p>
                {worker.ssh_public_keys.map((key) => (
                  <p key={key.fingerprint} className="flex min-w-0 items-center gap-1 text-xs">
                    <KeyRound aria-hidden className="size-3.5 shrink-0 text-fg-subtle" />
                    <span className="text-fg-muted">{key.type}</span>
                    <code className="truncate">{key.fingerprint}</code>
                    <CopyButton value={key.fingerprint} label={t('repositories.workers.copyKey')} />
                  </p>
                ))}
              </li>
            ))}
          </ul>
        )}
      </Card>
    </section>
  )
}

/** The webhook URL and its secret, shown once, with the header the sender signs with. */
export function WebhookSecretView({ webhook }: { webhook: WebhookSecret }) {
  const { t } = useTranslation()
  return (
    <div className="grid gap-3">
      <Field id="webhook-url" label={t('repositories.webhook.url')}>
        <div className="flex items-start gap-1 rounded-md border bg-surface-2 p-2">
          <code id="webhook-url" className="min-w-0 flex-1 break-all text-sm">
            {webhook.url}
          </code>
          <CopyButton value={webhook.url} label={t('repositories.webhook.copyUrl')} />
        </div>
      </Field>
      <Field id="webhook-secret" label={t('repositories.webhook.secret')} hint={t('repositories.webhook.secretHint', { header: webhook.signature_header })}>
        <div className="flex items-start gap-1 rounded-md border bg-surface-2 p-2">
          <code id="webhook-secret" className="min-w-0 flex-1 break-all text-sm" aria-label={t('repositories.webhook.secret')}>
            {webhook.secret}
          </code>
          <CopyButton value={webhook.secret} label={t('repositories.webhook.copySecret')} />
        </div>
      </Field>
    </div>
  )
}

function RegisterDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const { t } = useTranslation()
  const uid = useId()
  const register = useRegisterRepository()
  const [name, setName] = useState('')
  const [url, setUrl] = useState('')
  const [done, setDone] = useState<{ id: string; webhook: WebhookSecret } | null>(null)
  const close = (next: boolean) => {
    if (next) return onOpenChange(true)
    register.reset()
    setDone(null)
    setName('')
    setUrl('')
    onOpenChange(false)
  }
  const submit = (event: FormEvent) => {
    event.preventDefault()
    register.mutate({ name, url }, { onSuccess: (result) => setDone({ id: result.repository.id, webhook: result.webhook }) })
  }
  const urlError = fieldError(register.error, 'url', t)
  const nameError = fieldError(register.error, 'name', t)
  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{done ? t('repositories.registered') : t('repositories.register')}</DialogTitle>
          <DialogDescription>{done ? t('repositories.registeredBody') : t('repositories.registerBody')}</DialogDescription>
        </DialogHeader>
        {done ? (
          <>
            <DialogBody>
              <WebhookSecretView webhook={done.webhook} />
            </DialogBody>
            <DialogFooter>
              <Button variant="primary" asChild>
                <Link to={`/repositories/${done.id}`} onClick={() => close(false)}>
                  {t('repositories.open')}
                </Link>
              </Button>
            </DialogFooter>
          </>
        ) : (
          <form onSubmit={submit}>
            <DialogBody className="grid gap-4">
              <Field id={`${uid}-name`} label={t('repositories.name')} error={nameError}>
                <Input id={`${uid}-name`} value={name} onChange={(e) => setName(e.target.value)} required />
              </Field>
              <Field id={`${uid}-url`} label={t('repositories.url')} hint={t('repositories.urlHint')} error={urlError}>
                <Input
                  id={`${uid}-url`}
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  className="font-mono"
                  spellCheck={false}
                  placeholder="git@github.com:org/repo.git"
                  required
                />
              </Field>
              {register.isError && !urlError && !nameError && (
                <p role="alert" className="flex gap-2 text-sm text-danger">
                  <AlertTriangle aria-hidden className="mt-0.5 size-4 shrink-0" />
                  {errorMessage(register.error, t)}
                </p>
              )}
            </DialogBody>
            <DialogFooter>
              <Button variant="secondary" onClick={() => close(false)}>
                {t('common.cancel')}
              </Button>
              <Button type="submit" variant="primary" disabled={register.isPending}>
                {t('repositories.register')}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}
