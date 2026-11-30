import { useId, useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertTriangle, KeyRound, Plus } from 'lucide-react'
import { useCredentials, useIssueCredential, useRevokeCredential } from '@/api/queries'
import type { Credential, IssuedCredential, LocalUser } from '@/api/schemas'
import { useSession } from '@/app/session'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { CopyButton } from '@/components/ui/copy-button'
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Field, Label } from '@/components/ui/label'
import { RelativeTime } from '@/components/ui/relative-time'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { SkeletonList } from '@/components/ui/skeleton'
import { Checkbox } from '@/components/ui/switch'
import { EmptyState, ErrorState } from '@/components/ui/states'
import { useToast } from '@/components/ui/toast'
import { errorMessage, fieldError, isFieldError } from '@/lib/errors'
import { formatDateTime } from '@/lib/utils'

const EXPIRY_DAYS = [30, 90, 180, 365]

function state(c: Credential): 'revoked' | 'expired' | 'active' {
  if (c.revoked_at) return 'revoked'
  return new Date(c.expires_at).getTime() <= Date.now() ? 'expired' : 'active'
}

/** A service's bearer tokens: issue one (shown once), see expiry and scopes, revoke. */
export function Credentials({ user }: { user: LocalUser }) {
  const { t } = useTranslation()
  const { can } = useSession()
  const list = useCredentials(user.username)
  const [issuing, setIssuing] = useState(false)
  const [revoking, setRevoking] = useState<Credential | null>(null)
  const write = can('users.write')
  const items = [...(list.data?.credentials ?? [])].sort((a, b) => (state(a) === 'active' ? 0 : 1) - (state(b) === 'active' ? 0 : 1) || b.created_at.localeCompare(a.created_at))

  return (
    <Card>
      <CardHeader>
        <CardTitle>
          <KeyRound aria-hidden className="size-4 text-fg-muted" />
          {t('tokens.title')}
        </CardTitle>
        {write && (
          <Button size="sm" variant="secondary" onClick={() => setIssuing(true)} disabled={!user.enabled}>
            <Plus />
            {t('tokens.issue')}
          </Button>
        )}
      </CardHeader>
      {!user.enabled && <p className="border-b px-4 py-2 text-sm text-fg-muted">{t('tokens.disabledUser')}</p>}
      {list.isPending ? (
        <SkeletonList rows={2} label={t('common.loading')} className="p-4" />
      ) : list.isError ? (
        <ErrorState compact className="m-4" message={errorMessage(list.error, t)} onRetry={() => void list.refetch()} />
      ) : items.length === 0 ? (
        <EmptyState compact icon={<KeyRound />} title={t('tokens.empty.title')}>
          {t('tokens.empty.body')}
        </EmptyState>
      ) : (
        <ul className="divide-y" aria-label={t('tokens.title')}>
          {items.map((c) => {
            const s = state(c)
            return (
              <li key={c.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3">
                <div className="min-w-0 flex-1">
                  <p className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-sm">{c.id}</span>
                    <Badge tone={s === 'active' ? 'success' : 'neutral'}>{t(`tokens.state.${s}`)}</Badge>
                  </p>
                  <p className="text-xs text-fg-muted">
                    {t('tokens.created')} <RelativeTime value={c.created_at} /> ·{' '}
                    {s === 'revoked' ? (
                      <>
                        {t('tokens.revokedAt')} <RelativeTime value={c.revoked_at} />
                      </>
                    ) : (
                      <>
                        {s === 'expired' ? t('tokens.expiredAt') : t('tokens.expires')} <RelativeTime value={c.expires_at} />
                      </>
                    )}
                    {' · '}
                    {c.scopes.length ? <span className="font-mono">{c.scopes.join(' ')}</span> : t('tokens.noScopes')}
                  </p>
                </div>
                {write && s === 'active' && (
                  <Button size="sm" variant="danger-ghost" onClick={() => setRevoking(c)}>
                    {t('tokens.revoke')}
                  </Button>
                )}
              </li>
            )
          })}
        </ul>
      )}
      <IssueDialog user={user} open={issuing} onOpenChange={setIssuing} />
      <Revoke user={user} credential={revoking} onClose={() => setRevoking(null)} />
    </Card>
  )
}

function IssueDialog({ user, open, onOpenChange }: { user: LocalUser; open: boolean; onOpenChange: (open: boolean) => void }) {
  const { t, i18n } = useTranslation()
  const uid = useId()
  const issue = useIssueCredential(user.username)
  const [days, setDays] = useState('90')
  const [scopes, setScopes] = useState('')
  const [issued, setIssued] = useState<IssuedCredential | null>(null)
  const [saved, setSaved] = useState(false)
  const close = (next: boolean) => {
    if (next) return onOpenChange(true)
    issue.reset()
    setIssued(null)
    setSaved(false)
    setScopes('')
    onOpenChange(false)
  }
  const submit = (event: FormEvent) => {
    event.preventDefault()
    issue.mutate(
      { expires_in: Number(days) * 86400, scopes: scopes.split(/[\s,]+/).filter(Boolean) },
      { onSuccess: (credential) => setIssued(credential) },
    )
  }
  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{issued ? t('tokens.issuedTitle') : t('tokens.issueTitle', { name: user.name || user.username })}</DialogTitle>
          <DialogDescription>{issued ? t('tokens.issuedBody') : t('tokens.issueBody')}</DialogDescription>
        </DialogHeader>
        {issued ? (
          <>
            <DialogBody className="grid gap-3">
              <div className="flex items-start gap-1 rounded-md border bg-surface-2 p-2">
                <code className="min-w-0 flex-1 break-all text-sm" aria-label={t('tokens.token')}>
                  {issued.token}
                </code>
                <CopyButton value={issued.token} label={t('tokens.copy')} />
              </div>
              <p className="text-sm text-fg-muted">{t('tokens.expiresOn', { date: formatDateTime(new Date(issued.expires_at), i18n.language) })}</p>
              <label className="flex items-start gap-2.5 text-sm">
                <Checkbox checked={saved} onCheckedChange={(v) => setSaved(v === true)} className="mt-0.5" />
                {t('tokens.savedConfirm')}
              </label>
            </DialogBody>
            <DialogFooter>
              <Button variant="primary" disabled={!saved} onClick={() => close(false)}>
                {t('tokens.done')}
              </Button>
            </DialogFooter>
          </>
        ) : (
          <form onSubmit={submit}>
            <DialogBody className="grid gap-4">
              <div className="grid gap-1.5">
                <Label htmlFor={`${uid}-expiry`}>{t('tokens.expiry')}</Label>
                <Select value={days} onValueChange={setDays}>
                  <SelectTrigger id={`${uid}-expiry`} aria-invalid={!!fieldError(issue.error, 'expires_in', t) || undefined}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {EXPIRY_DAYS.map((d) => (
                      <SelectItem key={d} value={String(d)}>
                        {t('tokens.days', { count: d })}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                {fieldError(issue.error, 'expires_in', t) && (
                  <p role="alert" className="text-sm text-danger">
                    {fieldError(issue.error, 'expires_in', t)}
                  </p>
                )}
              </div>
              <Field id={`${uid}-scopes`} label={t('tokens.scopes')} hint={t('tokens.scopesHint')}>
                <Input id={`${uid}-scopes`} value={scopes} onChange={(e) => setScopes(e.target.value)} className="font-mono" spellCheck={false} />
              </Field>
              {issue.isError && !fieldError(issue.error, 'expires_in', t) && (
                <p role="alert" className="flex gap-2 text-sm text-danger">
                  <AlertTriangle aria-hidden className="mt-0.5 size-4 shrink-0" />
                  {isFieldError(issue.error) ? (fieldError(issue.error, 'username', t) ?? errorMessage(issue.error, t)) : errorMessage(issue.error, t)}
                </p>
              )}
            </DialogBody>
            <DialogFooter>
              <Button variant="secondary" onClick={() => close(false)}>
                {t('common.cancel')}
              </Button>
              <Button type="submit" variant="primary" disabled={issue.isPending}>
                {t('tokens.issue')}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}

function Revoke({ user, credential, onClose }: { user: LocalUser; credential: Credential | null; onClose: () => void }) {
  const { t } = useTranslation()
  const revoke = useRevokeCredential(user.username)
  const toast = useToast()
  return (
    <ConfirmDialog
      open={!!credential}
      onOpenChange={(open) => {
        if (!open) {
          revoke.reset()
          onClose()
        }
      }}
      title={t('tokens.revokeTitle')}
      confirmLabel={t('tokens.revoke')}
      pending={revoke.isPending}
      onConfirm={() =>
        credential &&
        revoke.mutate(credential.id, {
          onSuccess: () => {
            toast({ title: t('tokens.revoked'), description: credential.id })
            onClose()
          },
        })
      }
      impact={
        <div className="grid gap-2">
          <p>{t('tokens.revokeImpact', { name: user.name || user.username })}</p>
          {revoke.isError && (
            <p role="alert" className="text-danger">
              {errorMessage(revoke.error, t)}
            </p>
          )}
        </div>
      }
    />
  )
}
