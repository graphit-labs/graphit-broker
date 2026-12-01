import { useId, useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertTriangle, KeyRound, Plus } from 'lucide-react'
import { useApiTokens, useDeleteApiToken, useSetApiToken } from '@/api/queries'
import { PROVIDERS } from '@/api/schemas'
import { useSession } from '@/app/session'
import { SectionTitle } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Field } from '@/components/ui/label'
import { RelativeTime } from '@/components/ui/relative-time'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { SkeletonList } from '@/components/ui/skeleton'
import { EmptyState, ErrorState } from '@/components/ui/states'
import { errorMessage, fieldError } from '@/lib/errors'
import { cn } from '@/lib/utils'

/** Host-wide provider API tokens the Broker manages webhooks with. Tokens are write-only. */
export function ApiTokensView() {
  const { t } = useTranslation()
  const { can } = useSession()
  const writable = can('repositories.write')
  const tokens = useApiTokens()
  const remove = useDeleteApiToken()
  const [editing, setEditing] = useState<{ host?: string; apiUrl?: string | null } | null>(null)
  const [removing, setRemoving] = useState<string | null>(null)
  return (
    <div className="grid gap-8 lg:grid-cols-[minmax(0,1fr)_minmax(0,24rem)] lg:items-start">
      <section aria-labelledby="api-tokens">
        <SectionTitle
          id="api-tokens"
          count={tokens.data?.tokens.length}
          action={
            writable &&
            tokens.data && (
              <Button size="sm" variant="secondary" onClick={() => setEditing({})}>
                <Plus aria-hidden />
                {t('repositories.tokens.add')}
              </Button>
            )
          }
        >
          {t('repositories.tokens.title')}
        </SectionTitle>
        <p className="mb-3 text-sm text-fg-muted">{t('repositories.tokens.body')}</p>
        {tokens.isError ? (
          <ErrorState message={errorMessage(tokens.error, t)} onRetry={() => void tokens.refetch()} retrying={tokens.isFetching} />
        ) : tokens.isPending ? (
          <Card className="p-4">
            <SkeletonList rows={2} label={t('common.loading')} />
          </Card>
        ) : tokens.data.tokens.length === 0 ? (
          <Card>
            <EmptyState icon={<KeyRound />} title={t('repositories.tokens.empty.title')}>
              {t('repositories.tokens.empty.body')}
            </EmptyState>
          </Card>
        ) : (
          <Card>
            <ul aria-label={t('repositories.tokens.title')}>
              {tokens.data.tokens.map((token) => (
                <li key={token.host} className="flex flex-wrap items-center gap-x-3 gap-y-1 border-t px-4 py-3 first:border-t-0">
                  <div className="min-w-0 flex-1">
                    <p className="font-medium">{token.host}</p>
                    <p className={cn('truncate text-xs text-fg-muted', token.api_url && 'font-mono')}>{token.api_url ?? t('repositories.tokens.defaultApi')}</p>
                    <p className="text-xs text-fg-subtle">
                      {t('repositories.tokens.updated', { who: token.created_by })} <RelativeTime value={token.updated_at} />
                    </p>
                  </div>
                  {writable && (
                    <>
                      <Button size="sm" variant="ghost" onClick={() => setEditing({ host: token.host, apiUrl: token.api_url })}>
                        {t('repositories.tokens.replace')}
                      </Button>
                      <Button size="sm" variant="danger-ghost" onClick={() => setRemoving(token.host)}>
                        {t('repositories.tokens.remove')}
                      </Button>
                    </>
                  )}
                </li>
              ))}
            </ul>
          </Card>
        )}
      </section>
      <section aria-labelledby="token-permissions" className="lg:sticky lg:top-5">
        <SectionTitle id="token-permissions">{t('repositories.tokens.permissionsTitle')}</SectionTitle>
        <Card className="p-4">
          <dl className="grid gap-3 text-sm">
            {PROVIDERS.map((provider) => (
              <div key={provider}>
                <dt className="font-medium">{t(`repositories.provider.${provider}`)}</dt>
                <dd className="text-fg-muted">{t(`repositories.tokens.permission.${provider}`)}</dd>
              </div>
            ))}
          </dl>
        </Card>
      </section>
      {editing && <HostTokenDialog host={editing.host} apiUrl={editing.apiUrl} hosts={tokens.data?.allowed_hosts ?? []} onClose={() => setEditing(null)} />}
      <ConfirmDialog
        open={!!removing}
        onOpenChange={(open) => !open && setRemoving(null)}
        title={t('repositories.tokens.removeTitle', { host: removing ?? '' })}
        impact={t('repositories.tokens.removeImpact')}
        confirmLabel={t('repositories.tokens.remove')}
        pending={remove.isPending}
        onConfirm={() => removing && remove.mutate(removing, { onSuccess: () => setRemoving(null) })}
      />
    </div>
  )
}

/** Set or replace a host's token; `host` fixes the host when replacing. */
function HostTokenDialog({
  host: fixed,
  apiUrl: current,
  hosts,
  onClose,
}: {
  host?: string
  apiUrl?: string | null
  hosts: string[]
  onClose: () => void
}) {
  const { t } = useTranslation()
  const uid = useId()
  const save = useSetApiToken()
  const [host, setHost] = useState(fixed ?? hosts[0] ?? '')
  const [apiUrl, setApiUrl] = useState(current ?? '')
  const [token, setToken] = useState('')
  const submit = (event: FormEvent) => {
    event.preventDefault()
    save.mutate({ host, token, api_url: apiUrl.trim() || undefined }, { onSuccess: onClose })
  }
  const hostError = fieldError(save.error, 'host', t)
  const tokenError = fieldError(save.error, 'token', t)
  const apiUrlError = fieldError(save.error, 'api_url', t)
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{fixed ? t('repositories.tokens.replaceTitle', { host: fixed }) : t('repositories.tokens.add')}</DialogTitle>
          <DialogDescription>{t('repositories.tokens.dialogBody')}</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit}>
          <DialogBody className="grid gap-4">
            {!fixed && (
              <Field id={`${uid}-host`} label={t('repositories.tokens.host')} error={hostError}>
                <Select value={host} onValueChange={setHost}>
                  <SelectTrigger id={`${uid}-host`}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {hosts.map((h) => (
                      <SelectItem key={h} value={h}>
                        {h}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>
            )}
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
            <Field id={`${uid}-token`} label={t('repositories.tokens.token')} hint={t('repositories.tokens.tokenHint')} error={tokenError}>
              <Input id={`${uid}-token`} type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} required />
            </Field>
            {save.isError && !hostError && !tokenError && !apiUrlError && (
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
            <Button type="submit" variant="primary" disabled={save.isPending || !host}>
              {t('repositories.tokens.save')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
