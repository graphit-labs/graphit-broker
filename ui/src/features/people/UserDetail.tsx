import { useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Bot, KeyRound, Pencil, Power, ShieldOff, Trash2, UserRound } from 'lucide-react'
import { useDeleteUser, useResetMfa, useUpdateUser, userInput } from '@/api/queries'
import type { LocalUser } from '@/api/schemas'
import { useSession } from '@/app/session'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { CopyButton } from '@/components/ui/copy-button'
import { Input } from '@/components/ui/input'
import { Field } from '@/components/ui/label'
import { RelativeTime } from '@/components/ui/relative-time'
import { useToast } from '@/components/ui/toast'
import { errorMessage, fieldError } from '@/lib/errors'
import { MIN_PASSWORD, temporaryPassword } from '@/lib/password'
import { displayName, extraRoles } from './labels'
import { Credentials } from './Credentials'
import { UserBadges } from './UserBadges'

type Action = 'disable' | 'enable' | 'password' | 'mfa' | 'delete'

/** One person or service: profile, state, teams, admin roles, and (services) tokens. */
export function UserDetail({ user, onEdit, onDeleted }: { user: LocalUser; onEdit: () => void; onDeleted: () => void }) {
  const { t } = useTranslation()
  const { can } = useSession()
  const write = can('users.write')
  const [action, setAction] = useState<Action | null>(null)
  const Icon = user.kind === 'service' ? Bot : UserRound
  const roles = extraRoles(user)

  return (
    <div className="grid gap-4">
      <Card>
        <CardContent className="grid gap-4">
          <div className="flex flex-wrap items-start gap-3">
            <span className="flex size-10 shrink-0 items-center justify-center rounded-full bg-accent-soft text-accent-soft-fg">
              <Icon aria-hidden className="size-5" />
            </span>
            <div className="min-w-0 flex-1">
              <h2 className="truncate text-lg font-semibold">{displayName(user)}</h2>
              <p className="flex min-w-0 items-center gap-1 text-sm text-fg-muted">
                <span className="truncate font-mono">{user.username}</span>
                <CopyButton value={user.username} label={t('people.copyUsername')} />
              </p>
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                <UserBadges user={user} />
              </div>
            </div>
            {write && (
              <Button variant="secondary" size="sm" onClick={onEdit}>
                <Pencil />
                {t('people.edit')}
              </Button>
            )}
          </div>
          <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
            <Item label={t('userEditor.email')}>{user.email || <Muted>{t('people.none')}</Muted>}</Item>
            <Item label={t('userEditor.organization')}>{user.organization || <Muted>{t('people.none')}</Muted>}</Item>
            <Item label={t('userEditor.teams')}>{user.teams?.length ? user.teams.join(', ') : <Muted>{t('people.noTeams')}</Muted>}</Item>
            <Item label={t('people.adminRoles')}>
              {roles.length ? (
                <span className="flex flex-wrap items-center gap-1.5">
                  {roles.map((r) => (
                    <Badge key={r} tone="accent">
                      {r}
                    </Badge>
                  ))}
                </span>
              ) : (
                <Muted>{t('people.noRoles')}</Muted>
              )}
              {can('roles.read') && (
                <Link to="/admins" className="ml-2 text-accent hover:underline">
                  {t('people.manageAdmins')}
                </Link>
              )}
            </Item>
            <Item label={t('people.created')}>
              <RelativeTime value={user.created_at} />
            </Item>
            <Item label={t('people.updated')}>
              <RelativeTime value={user.updated_at} />
            </Item>
          </dl>
        </CardContent>
      </Card>

      {write && (
        <Card>
          <CardHeader>
            <CardTitle>{t('people.actions')}</CardTitle>
          </CardHeader>
          <CardContent className="flex flex-wrap gap-2">
            {user.enabled ? (
              <Button variant="secondary" onClick={() => setAction('disable')}>
                <Power />
                {t('people.disable')}
              </Button>
            ) : (
              <Button variant="secondary" onClick={() => setAction('enable')}>
                <Power />
                {t('people.enable')}
              </Button>
            )}
            {user.kind === 'human' && (
              <Button variant="secondary" onClick={() => setAction('password')}>
                <KeyRound />
                {t('people.resetPassword')}
              </Button>
            )}
            {user.kind === 'human' && user.mfa_enabled && (
              <Button variant="secondary" onClick={() => setAction('mfa')}>
                <ShieldOff />
                {t('people.resetMfa')}
              </Button>
            )}
            <Button variant="danger-ghost" onClick={() => setAction('delete')}>
              <Trash2 />
              {t('people.delete')}
            </Button>
          </CardContent>
        </Card>
      )}

      {user.kind === 'service' && <Credentials user={user} />}

      <Toggle user={user} action={action === 'disable' || action === 'enable' ? action : null} onClose={() => setAction(null)} />
      <ResetPassword user={user} open={action === 'password'} onClose={() => setAction(null)} />
      <ResetMfa user={user} open={action === 'mfa'} onClose={() => setAction(null)} />
      <Delete user={user} open={action === 'delete'} onClose={() => setAction(null)} onDeleted={onDeleted} />
    </div>
  )
}

function Item({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs font-medium text-fg-muted">{label}</dt>
      <dd className="mt-0.5 [overflow-wrap:anywhere]">{children}</dd>
    </div>
  )
}
const Muted = ({ children }: { children: ReactNode }) => <span className="text-fg-subtle">{children}</span>

function Toggle({ user, action, onClose }: { user: LocalUser; action: 'disable' | 'enable' | null; onClose: () => void }) {
  const { t } = useTranslation()
  const update = useUpdateUser()
  const toast = useToast()
  const name = displayName(user)
  const disabling = action === 'disable'
  return (
    <ConfirmDialog
      open={!!action}
      onOpenChange={(open) => {
        if (!open) {
          update.reset()
          onClose()
        }
      }}
      tone={disabling ? 'danger' : 'primary'}
      title={disabling ? t('people.disableTitle', { name }) : t('people.enableTitle', { name })}
      confirmLabel={disabling ? t('people.disable') : t('people.enable')}
      pending={update.isPending}
      onConfirm={() =>
        update.mutate(
          { username: user.username, input: userInput(user, { enabled: !disabling }) },
          {
            onSuccess: () => {
              toast({ title: disabling ? t('people.disabled') : t('people.enabled'), description: name })
              onClose()
            },
          },
        )
      }
      impact={
        <div className="grid gap-2">
          <p>{disabling ? t(user.kind === 'service' ? 'people.disableImpactService' : 'people.disableImpact') : t('people.enableImpact')}</p>
          {update.isError && (
            <p role="alert" className="text-danger">
              {fieldError(update.error, 'enabled', t) ?? fieldError(update.error, 'roles', t) ?? errorMessage(update.error, t)}
            </p>
          )}
        </div>
      }
    />
  )
}

function ResetPassword({ user, open, onClose }: { user: LocalUser; open: boolean; onClose: () => void }) {
  const { t } = useTranslation()
  const update = useUpdateUser()
  const toast = useToast()
  const [password, setPassword] = useState(temporaryPassword)
  const tooShort = password.length < MIN_PASSWORD
  const close = () => {
    update.reset()
    setPassword(temporaryPassword())
    onClose()
  }
  return (
    <ConfirmDialog
      open={open}
      onOpenChange={(next) => !next && close()}
      title={t('people.resetPasswordTitle', { name: displayName(user) })}
      confirmLabel={t('people.resetPassword')}
      pending={update.isPending || tooShort}
      onConfirm={() =>
        update.mutate(
          { username: user.username, input: userInput(user, { password, password_change_required: true }) },
          {
            onSuccess: () => {
              toast({ title: t('people.passwordReset'), description: displayName(user) })
              close()
            },
          },
        )
      }
      impact={<p>{t('people.resetPasswordImpact')}</p>}
    >
      <Field id="reset-password" label={t('userEditor.password')} hint={t('people.resetPasswordHint')} error={(tooShort ? t('fieldErrors.too_short') : null) ?? fieldError(update.error, 'password', t)}>
        <div className="flex gap-1">
          <Input id="reset-password" value={password} onChange={(e) => setPassword(e.target.value)} className="font-mono" spellCheck={false} autoComplete="new-password" />
          <CopyButton value={password} label={t('userEditor.copyPassword')} size="icon" />
        </div>
      </Field>
      {update.isError && !fieldError(update.error, 'password', t) && (
        <p role="alert" className="text-sm text-danger">
          {errorMessage(update.error, t)}
        </p>
      )}
    </ConfirmDialog>
  )
}

function ResetMfa({ user, open, onClose }: { user: LocalUser; open: boolean; onClose: () => void }) {
  const { t } = useTranslation()
  const reset = useResetMfa()
  const toast = useToast()
  return (
    <ConfirmDialog
      open={open}
      onOpenChange={(next) => {
        if (!next) {
          reset.reset()
          onClose()
        }
      }}
      title={t('people.resetMfaTitle', { name: displayName(user) })}
      confirmLabel={t('people.resetMfa')}
      pending={reset.isPending}
      onConfirm={() =>
        reset.mutate(user.username, {
          onSuccess: () => {
            toast({ title: t('people.mfaReset'), description: displayName(user) })
            onClose()
          },
        })
      }
      impact={
        <div className="grid gap-2">
          <p>{t('people.resetMfaImpact')}</p>
          {reset.isError && (
            <p role="alert" className="text-danger">
              {errorMessage(reset.error, t)}
            </p>
          )}
        </div>
      }
    />
  )
}

function Delete({ user, open, onClose, onDeleted }: { user: LocalUser; open: boolean; onClose: () => void; onDeleted: () => void }) {
  const { t } = useTranslation()
  const remove = useDeleteUser()
  const toast = useToast()
  return (
    <ConfirmDialog
      open={open}
      onOpenChange={(next) => {
        if (!next) {
          remove.reset()
          onClose()
        }
      }}
      title={t('people.deleteTitle', { name: displayName(user) })}
      confirmLabel={t('people.delete')}
      pending={remove.isPending}
      onConfirm={() =>
        remove.mutate(user.username, {
          onSuccess: () => {
            toast({ title: t('people.deleted'), description: displayName(user) })
            onClose()
            onDeleted()
          },
        })
      }
      impact={
        <div className="grid gap-2">
          <p>{t(user.kind === 'service' ? 'people.deleteImpactService' : 'people.deleteImpact')}</p>
          {user.enabled && <p>{t('people.deleteInstead')}</p>}
          {remove.isError && (
            <p role="alert" className="text-danger">
              {fieldError(remove.error, 'username', t) ?? errorMessage(remove.error, t)}
            </p>
          )}
        </div>
      }
    />
  )
}
