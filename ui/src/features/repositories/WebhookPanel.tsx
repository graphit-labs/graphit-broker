import { useId, useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertTriangle, RefreshCw } from 'lucide-react'
import { useClearRepositoryToken, useInstallWebhook, useRotateWebhookSecret, useSetRepositoryToken } from '@/api/queries'
import type { Repository, WebhookSecret } from '@/api/schemas'
import { SectionTitle } from '@/components/page'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { CopyButton } from '@/components/ui/copy-button'
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Field } from '@/components/ui/label'
import { RelativeTime } from '@/components/ui/relative-time'
import { errorMessage, fieldError } from '@/lib/errors'
import { WEBHOOK_TONE } from './status'

/** The repository's webhook on the Git host: its state, the token behind it, and how to fix or rotate it. */
export function WebhookPanel({ repository, writable }: { repository: Repository; writable: boolean }) {
  const { t } = useTranslation()
  const hook = repository.webhook
  const install = useInstallWebhook()
  const rotate = useRotateWebhookSecret()
  const clear = useClearRepositoryToken()
  const [secret, setSecret] = useState<WebhookSecret | null>(null)
  const [settingToken, setSettingToken] = useState(false)
  const [clearing, setClearing] = useState(false)
  const error = install.error ?? rotate.error ?? clear.error
  return (
    <section aria-labelledby="webhook">
      <SectionTitle id="webhook">{t('repositories.hook.title')}</SectionTitle>
      <Card className="grid gap-3 p-4">
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone={WEBHOOK_TONE[hook.state]}>{t(`repositories.hook.state.${hook.state}`)}</Badge>
          <span className="text-sm text-fg-muted">{t(`repositories.hook.stateBody.${hook.state}`)}</span>
        </div>
        {hook.state === 'failed' && hook.error && (
          <p role="alert" className="flex gap-2 rounded-lg bg-danger-soft px-3 py-2 text-sm">
            <AlertTriangle aria-hidden className="mt-0.5 size-4 shrink-0 text-danger" />
            {hook.error}
          </p>
        )}
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-sm">
          <dt className="text-fg-muted">{t('repositories.hook.hookId')}</dt>
          <dd className="font-mono text-xs leading-5">{hook.hook_id ?? '—'}</dd>
          <dt className="text-fg-muted">{t('repositories.hook.token')}</dt>
          <dd>{t(`repositories.hook.tokenSource.${hook.token}`)}</dd>
          <dt className="text-fg-muted">{t('repositories.apiUrl')}</dt>
          <dd className="truncate font-mono text-xs leading-5">{hook.api_url ?? '—'}</dd>
          <dt className="text-fg-muted">{t('repositories.hook.header')}</dt>
          <dd className="font-mono text-xs leading-5">{hook.signature_header}</dd>
        </dl>
        {hook.previous_secret_expires_at && (
          <p className="text-sm text-fg-muted">
            {t('repositories.hook.previousSecret')} <RelativeTime value={hook.previous_secret_expires_at} />
          </p>
        )}
        {writable && (
          <div className="flex flex-wrap gap-2">
            {(hook.state === 'failed' || (hook.state === 'manual' && hook.api_url)) && (
              <Button size="sm" variant="primary" disabled={install.isPending} onClick={() => install.mutate(repository.id)}>
                <RefreshCw aria-hidden />
                {hook.state === 'failed' ? t('repositories.hook.retry') : t('repositories.hook.create')}
              </Button>
            )}
            <Button size="sm" variant="secondary" disabled={rotate.isPending} onClick={() => rotate.mutate(repository.id, { onSuccess: setSecret })}>
              {t('repositories.rotate')}
            </Button>
            {repository.provider !== 'generic' && (
              <Button size="sm" variant="secondary" onClick={() => setSettingToken(true)}>
                {hook.token === 'repository' ? t('repositories.hook.replaceToken') : t('repositories.hook.setToken')}
              </Button>
            )}
            {hook.token === 'repository' && (
              <Button size="sm" variant="danger-ghost" onClick={() => setClearing(true)}>
                {t('repositories.hook.removeToken')}
              </Button>
            )}
          </div>
        )}
        {error && (
          <p role="alert" className="text-sm text-danger">
            {errorMessage(error, t)}
          </p>
        )}
      </Card>
      <Dialog open={!!secret} onOpenChange={(open) => !open && setSecret(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t('repositories.rotated')}</DialogTitle>
            <DialogDescription>{hook.state === 'active' ? t('repositories.hook.rotatedManaged') : t('repositories.registeredBody')}</DialogDescription>
          </DialogHeader>
          <DialogBody className="grid gap-3">
            {secret && <WebhookSecretView webhook={secret} />}
            <p className="text-sm text-fg-muted">{t('repositories.hook.grace')}</p>
          </DialogBody>
        </DialogContent>
      </Dialog>
      {settingToken && <RepositoryTokenDialog repository={repository} onClose={() => setSettingToken(false)} />}
      <ConfirmDialog
        open={clearing}
        onOpenChange={setClearing}
        title={t('repositories.hook.removeTokenTitle')}
        impact={t('repositories.hook.removeTokenImpact', { host: repository.host })}
        confirmLabel={t('repositories.hook.removeToken')}
        pending={clear.isPending}
        onConfirm={() => clear.mutate(repository.id, { onSuccess: () => setClearing(false) })}
      />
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
      {webhook.signing_token && (
        <Field id="webhook-signing-token" label={t('repositories.webhook.signingToken')} hint={t('repositories.webhook.signingTokenHint')}>
          <div className="flex items-start gap-1 rounded-md border bg-surface-2 p-2">
            <code id="webhook-signing-token" className="min-w-0 flex-1 break-all text-sm" aria-label={t('repositories.webhook.signingToken')}>
              {webhook.signing_token}
            </code>
            <CopyButton value={webhook.signing_token} label={t('repositories.webhook.copySigningToken')} />
          </div>
        </Field>
      )}
    </div>
  )
}

function RepositoryTokenDialog({ repository, onClose }: { repository: Repository; onClose: () => void }) {
  const { t } = useTranslation()
  const uid = useId()
  const save = useSetRepositoryToken()
  const [token, setToken] = useState('')
  const submit = (event: FormEvent) => {
    event.preventDefault()
    save.mutate({ id: repository.id, token }, { onSuccess: onClose })
  }
  const tokenError = fieldError(save.error, 'token', t)
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('repositories.hook.tokenTitle', { name: repository.name })}</DialogTitle>
          <DialogDescription>{t('repositories.hook.tokenBody')}</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit}>
          <DialogBody className="grid gap-4">
            <Field
              id={`${uid}-token`}
              label={t('repositories.tokens.token')}
              hint={t(`repositories.tokens.permission.${repository.provider}`, { defaultValue: t('repositories.tokens.tokenHint') })}
              error={tokenError}
            >
              <Input id={`${uid}-token`} type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} required />
            </Field>
            {save.isError && !tokenError && (
              <p role="alert" className="flex gap-2 text-sm text-danger">
                <AlertTriangle aria-hidden className="mt-0.5 size-4 shrink-0" />
                {errorMessage(save.error, t)}
              </p>
            )}
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" onClick={onClose}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" variant="primary" disabled={save.isPending}>
              {t('repositories.tokens.save')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
