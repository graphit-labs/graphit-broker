import { useId, useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { Link, useParams, useSearchParams } from 'react-router'
import { AlertTriangle, CheckCircle2, GitBranch, KeyRound, Plus, RefreshCw, Server } from 'lucide-react'
import { useInstallWebhook, useRegisterRepository, useRepositories, useWorkers } from '@/api/queries'
import { PROVIDERS, type Repository, type RepositoryInput, type Webhook, type WebhookSecret } from '@/api/schemas'
import { useSession } from '@/app/session'
import { Page, PageHeader, SectionTitle } from '@/components/page'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Field } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { SkeletonList } from '@/components/ui/skeleton'
import { EmptyState, ErrorState } from '@/components/ui/states'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { errorMessage, fieldError } from '@/lib/errors'
import { ApiTokensView } from './ApiTokens'
import { RepositoryDetail } from './RepositoryDetail'
import { STATUS_TONE } from './status'
import { WebhookSecretView } from './WebhookPanel'
import { WorkersView } from './Workers'

/** Repositories the Broker indexes: register, follow their workers' keys and open one. */
export function RepositoriesPage() {
  const { id } = useParams()
  return id ? <RepositoryDetail id={id} /> : <RepositoryList />
}

const VIEWS = ['repositories', 'workers', 'tokens'] as const
type View = (typeof VIEWS)[number]

function RepositoryList() {
  const { t } = useTranslation()
  const { can } = useSession()
  const [params, setParams] = useSearchParams()
  const view: View = VIEWS.find((v) => v === params.get('view')) ?? 'repositories'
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
      <Tabs value={view} onValueChange={(v) => setParams(v === 'repositories' ? {} : { view: v }, { replace: true })} className="mb-4">
        <TabsList>
          <TabsTrigger value="repositories">
            <GitBranch />
            {t('repositories.list')}
          </TabsTrigger>
          <TabsTrigger value="workers">
            <Server />
            {t('repositories.workers.title')}
          </TabsTrigger>
          <TabsTrigger value="tokens">
            <KeyRound />
            {t('repositories.tokens.title')}
          </TabsTrigger>
        </TabsList>
      </Tabs>
      {view === 'workers' ? <WorkersView /> : view === 'tokens' ? <ApiTokensView /> : <RepositoryListView />}
      <RegisterDialog open={registering} onOpenChange={setRegistering} />
    </Page>
  )
}

function RepositoryListView() {
  const { t } = useTranslation()
  const repositories = useRepositories()
  const workers = useWorkers()
  return (
    <section aria-labelledby="repository-list" className="grid gap-3">
      <SectionTitle id="repository-list" count={repositories.data?.repositories.length}>
        {t('repositories.list')}
      </SectionTitle>
      {workers.data?.workers.length === 0 && (
        <p className="flex gap-2 rounded-lg bg-warning-soft px-3 py-2 text-sm">
          <Server aria-hidden className="mt-0.5 size-4 shrink-0 text-warning" />
          {t('repositories.workers.none')}
        </p>
      )}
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
        {repository.webhook.state === 'failed' && <Badge tone="danger">{t('repositories.hook.failedShort')}</Badge>}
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

const AUTO = 'auto'

function RegisterDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const { t } = useTranslation()
  const uid = useId()
  const register = useRegisterRepository()
  const install = useInstallWebhook()
  const [name, setName] = useState('')
  const [url, setUrl] = useState('')
  const [provider, setProvider] = useState(AUTO)
  const [apiUrl, setApiUrl] = useState('')
  const [apiToken, setApiToken] = useState('')
  const [done, setDone] = useState<{ repository: Repository; secret: WebhookSecret; hook: Webhook } | null>(null)
  const close = (next: boolean) => {
    if (next) return onOpenChange(true)
    register.reset()
    install.reset()
    setDone(null)
    setName('')
    setUrl('')
    setProvider(AUTO)
    setApiUrl('')
    setApiToken('')
    onOpenChange(false)
  }
  const submit = (event: FormEvent) => {
    event.preventDefault()
    const input: RepositoryInput = { name, url }
    if (provider !== AUTO) input.provider = provider
    if (apiUrl.trim()) input.api_url = apiUrl.trim()
    if (apiToken) input.api_token = apiToken
    register.mutate(input, { onSuccess: (result) => setDone({ repository: result.repository, secret: result.webhook, hook: result.repository.webhook }) })
  }
  const retry = () => {
    if (done) install.mutate(done.repository.id, { onSuccess: (result) => setDone({ ...done, hook: result.webhook }) })
  }
  const urlError = fieldError(register.error, 'url', t)
  const nameError = fieldError(register.error, 'name', t)
  const apiUrlError = fieldError(register.error, 'api_url', t)
  const tokenError = fieldError(register.error, 'api_token', t)
  const description = !done
    ? t('repositories.registerBody')
    : done.hook.state === 'active'
      ? t('repositories.registeredManaged')
      : done.hook.state === 'failed'
        ? t('repositories.registeredFailed')
        : t('repositories.registeredBody')
  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{done ? t('repositories.registered') : t('repositories.register')}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        {done ? (
          <>
            <DialogBody className="grid gap-4">
              {done.hook.state === 'active' ? (
                <p className="flex gap-2 rounded-lg bg-success-soft px-3 py-2 text-sm">
                  <CheckCircle2 aria-hidden className="mt-0.5 size-4 shrink-0 text-success" />
                  {t('repositories.hook.created', { host: done.repository.host })}
                </p>
              ) : (
                <>
                  {done.hook.state === 'failed' && (
                    <div role="alert" className="grid gap-2 rounded-lg bg-danger-soft px-3 py-2 text-sm">
                      <p className="flex gap-2">
                        <AlertTriangle aria-hidden className="mt-0.5 size-4 shrink-0 text-danger" />
                        {done.hook.error ?? t('repositories.hook.failedShort')}
                      </p>
                      {install.isError && <p className="text-danger">{errorMessage(install.error, t)}</p>}
                      <Button size="sm" variant="secondary" className="justify-self-start" disabled={install.isPending} onClick={retry}>
                        <RefreshCw aria-hidden />
                        {t('repositories.hook.retry')}
                      </Button>
                    </div>
                  )}
                  <WebhookSecretView webhook={done.secret} />
                </>
              )}
            </DialogBody>
            <DialogFooter>
              <Button variant="primary" asChild>
                <Link to={`/repositories/${done.repository.id}`} onClick={() => close(false)}>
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
              <Field id={`${uid}-provider`} label={t('repositories.providerLabel')}>
                <Select value={provider} onValueChange={setProvider}>
                  <SelectTrigger id={`${uid}-provider`}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={AUTO}>{t('repositories.providerAuto')}</SelectItem>
                    {PROVIDERS.map((p) => (
                      <SelectItem key={p} value={p}>
                        {t(`repositories.provider.${p}`)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>
              <Field id={`${uid}-api-url`} label={t('repositories.apiUrl')} hint={t('repositories.apiUrlHint')} error={apiUrlError}>
                <Input
                  id={`${uid}-api-url`}
                  value={apiUrl}
                  onChange={(e) => setApiUrl(e.target.value)}
                  className="font-mono"
                  spellCheck={false}
                  placeholder="https://gitlab.example.com/api/v4"
                />
              </Field>
              <Field id={`${uid}-api-token`} label={t('repositories.apiToken')} hint={t('repositories.apiTokenHint')} error={tokenError}>
                <Input id={`${uid}-api-token`} type="password" autoComplete="off" value={apiToken} onChange={(e) => setApiToken(e.target.value)} />
              </Field>
              {register.isError && !urlError && !nameError && !apiUrlError && !tokenError && (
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
