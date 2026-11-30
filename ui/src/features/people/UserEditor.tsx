import { useId, useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertTriangle, RefreshCw } from 'lucide-react'
import { useCreateUser, useUpdateUser, userInput } from '@/api/queries'
import type { LocalUser } from '@/api/schemas'
import { Button } from '@/components/ui/button'
import { CopyButton } from '@/components/ui/copy-button'
import { Sheet } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Field } from '@/components/ui/label'
import { Segmented, SegmentedItem } from '@/components/ui/segmented'
import { useToast } from '@/components/ui/toast'
import { errorMessage, fieldError, isFieldError } from '@/lib/errors'
import { MIN_PASSWORD, temporaryPassword } from '@/lib/password'
import { useIsMobile } from '@/lib/use-media'
import { TeamsInput } from './TeamsInput'

const USERNAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/

/** Add a person (with a temporary password) or a service, or edit one's profile and teams. */
export function UserEditor({
  open,
  onOpenChange,
  user,
  kind,
  teams,
  onCreated,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  user?: LocalUser
  kind: 'human' | 'service'
  teams: string[]
  onCreated?: (username: string) => void
}) {
  const { t } = useTranslation()
  const mobile = useIsMobile()
  return (
    <Sheet
      open={open}
      onOpenChange={onOpenChange}
      mobile={mobile}
      title={user ? t('userEditor.editTitle', { name: user.name || user.username }) : t('userEditor.newTitle')}
      description={user ? undefined : t('userEditor.description')}
    >
      {open && <EditorForm key={user?.username ?? kind} user={user} initialKind={kind} teams={teams} onCreated={onCreated} onDone={() => onOpenChange(false)} />}
    </Sheet>
  )
}

function EditorForm({
  user,
  initialKind,
  teams,
  onCreated,
  onDone,
}: {
  user?: LocalUser
  initialKind: 'human' | 'service'
  teams: string[]
  onCreated?: (username: string) => void
  onDone: () => void
}) {
  const { t } = useTranslation()
  const uid = useId()
  const toast = useToast()
  const create = useCreateUser()
  const update = useUpdateUser()
  const save = user ? update : create
  const [kind, setKind] = useState<'human' | 'service'>(user?.kind ?? initialKind)
  const [draft, setDraft] = useState({
    username: user?.username ?? '',
    name: user?.name ?? '',
    email: user?.email ?? '',
    organization: user?.organization ?? '',
    teams: user?.teams ?? [],
    password: user ? '' : temporaryPassword(),
  })
  const [submitted, setSubmitted] = useState(false)
  const set = (patch: Partial<typeof draft>) => {
    if (save.isError) save.reset()
    setDraft((d) => ({ ...d, ...patch }))
  }

  const local = {
    username: !USERNAME.test(draft.username.trim()) ? t('userEditor.errors.username') : null,
    password: !user && kind === 'human' && draft.password.length < MIN_PASSWORD ? t('fieldErrors.too_short') : null,
  }
  const error = (field: keyof typeof local | 'name' | 'email' | 'organization' | 'teams') =>
    (submitted && field in local ? local[field as keyof typeof local] : null) ?? fieldError(save.error, field, t)

  const submit = (event: FormEvent) => {
    event.preventDefault()
    setSubmitted(true)
    if (Object.values(local).some(Boolean)) return
    const profile = { name: draft.name.trim(), email: draft.email.trim(), organization: draft.organization.trim(), teams: draft.teams }
    if (user) {
      update.mutate(
        { username: user.username, input: userInput(user, profile) },
        {
          onSuccess: () => {
            toast({ title: t('userEditor.saved'), description: user.name || user.username })
            onDone()
          },
        },
      )
    } else {
      const username = draft.username.trim()
      create.mutate(
        {
          username,
          subject: crypto.randomUUID(),
          kind,
          ...profile,
          ...(kind === 'human' ? { password: draft.password, password_change_required: true } : {}),
          enabled: true,
        },
        {
          onSuccess: () => {
            toast({ title: kind === 'human' ? t('userEditor.createdPerson') : t('userEditor.createdService'), description: username })
            onCreated?.(username)
            onDone()
          },
        },
      )
    }
  }

  return (
    <form onSubmit={submit} noValidate className="flex min-h-0 flex-1 flex-col">
      <div className="grid min-h-0 flex-1 content-start gap-5 overflow-y-auto px-5 py-4 scrollbar-thin">
        {!user && (
          <Segmented aria-label={t('userEditor.kind')} value={kind} onValueChange={(v) => setKind(v as 'human' | 'service')} className="w-full sm:w-auto">
            <SegmentedItem value="human" className="flex-1">
              {t('userEditor.person')}
            </SegmentedItem>
            <SegmentedItem value="service" className="flex-1">
              {t('userEditor.service')}
            </SegmentedItem>
          </Segmented>
        )}
        {!user && (
          <Field id={`${uid}-username`} label={t('userEditor.username')} hint={t('userEditor.usernameHint')} error={error('username')}>
            <Input
              id={`${uid}-username`}
              value={draft.username}
              onChange={(e) => set({ username: e.target.value })}
              autoCapitalize="none"
              spellCheck={false}
              autoComplete="off"
              className="font-mono"
              aria-invalid={!!error('username') || undefined}
            />
          </Field>
        )}
        <Field id={`${uid}-name`} label={kind === 'human' ? t('userEditor.name') : t('userEditor.serviceName')} error={error('name')}>
          <Input id={`${uid}-name`} value={draft.name} onChange={(e) => set({ name: e.target.value })} autoComplete="off" />
        </Field>
        {kind === 'human' && (
          <Field id={`${uid}-email`} label={t('userEditor.email')} error={error('email')}>
            <Input id={`${uid}-email`} type="email" value={draft.email} onChange={(e) => set({ email: e.target.value })} autoComplete="off" />
          </Field>
        )}
        <Field id={`${uid}-org`} label={t('userEditor.organization')} hint={t('userEditor.organizationHint')} error={error('organization')}>
          <Input id={`${uid}-org`} value={draft.organization} onChange={(e) => set({ organization: e.target.value })} autoComplete="off" />
        </Field>
        <Field id={`${uid}-teams`} label={t('userEditor.teams')} hint={t('userEditor.teamsHint')} error={error('teams')}>
          <TeamsInput id={`${uid}-teams`} value={draft.teams} onChange={(teams) => set({ teams })} known={teams} />
        </Field>
        {!user && kind === 'human' && (
          <Field id={`${uid}-password`} label={t('userEditor.password')} hint={t('userEditor.passwordHint')} error={error('password')}>
            <div className="flex gap-1">
              <Input
                id={`${uid}-password`}
                value={draft.password}
                onChange={(e) => set({ password: e.target.value })}
                autoComplete="new-password"
                spellCheck={false}
                className="font-mono"
                aria-invalid={!!error('password') || undefined}
              />
              <CopyButton value={draft.password} label={t('userEditor.copyPassword')} size="icon" />
              <Button variant="ghost" size="icon" aria-label={t('userEditor.newPassword')} onClick={() => set({ password: temporaryPassword() })}>
                <RefreshCw />
              </Button>
            </div>
          </Field>
        )}
        {!user && kind === 'service' && <p className="text-sm text-fg-muted">{t('userEditor.serviceHelp')}</p>}
      </div>
      <div className="grid gap-3 border-t bg-surface px-5 py-3">
        {save.isError && (
          <p role="alert" className="flex gap-2 text-sm text-danger">
            <AlertTriangle aria-hidden className="mt-0.5 size-4 shrink-0" />
            {isFieldError(save.error) ? t('editor.fixErrors') : errorMessage(save.error, t)}
          </p>
        )}
        <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
          <Button variant="secondary" onClick={onDone}>
            {t('common.cancel')}
          </Button>
          <Button type="submit" variant="primary" disabled={save.isPending}>
            {user ? t('userEditor.save') : kind === 'human' ? t('userEditor.addPerson') : t('userEditor.addService')}
          </Button>
        </div>
      </div>
    </form>
  )
}
