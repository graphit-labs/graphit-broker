import { useId, useState, type FormEvent } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Fingerprint, Plus, ShieldCheck, Trash2, UserRound } from 'lucide-react'
import { useAssign, useAssignments, useLocalUsers, useRoles, useUnassign } from '@/api/queries'
import type { Assignments, LocalUser } from '@/api/schemas'
import { useSession } from '@/app/session'
import { Page, PageHeader } from '@/components/page'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Field, Label } from '@/components/ui/label'
import { RelativeTime } from '@/components/ui/relative-time'
import { Segmented, SegmentedItem } from '@/components/ui/segmented'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { SkeletonList } from '@/components/ui/skeleton'
import { EmptyState, ErrorState } from '@/components/ui/states'
import { useToast } from '@/components/ui/toast'
import { errorMessage, fieldError, isFieldError } from '@/lib/errors'
import { cn } from '@/lib/utils'
import { useIsDesktop } from '@/lib/use-media'
import { RolesPanel } from './RolesPanel'

type Assignment = Assignments['assignments'][number]

/** `local|<subject>` belongs to a local account; anything else is an identity-provider subject. */
function owner(subject: string, users: LocalUser[]): LocalUser | undefined {
  return subject.startsWith('local|') ? users.find((u) => `local|${u.subject}` === subject) : undefined
}

/** Who administers the Broker: role assignments, adding and removing them, and custom roles. */
export function AdminsPage() {
  const { t } = useTranslation()
  const { can } = useSession()
  const assignments = useAssignments()
  const users = useLocalUsers(can('users.read'))
  const desktop = useIsDesktop()
  const [adding, setAdding] = useState(false)
  const [removing, setRemoving] = useState<Assignment | null>(null)
  const people = users.data?.users ?? []
  const write = can('roles.write')
  const rows = [...(assignments.data?.assignments ?? [])].sort((a, b) => (a.role === 'admin' ? 0 : 1) - (b.role === 'admin' ? 0 : 1) || a.subject.localeCompare(b.subject))
  const admins = rows.filter((a) => a.role === 'admin').length

  return (
    <Page wide>
      <PageHeader
        title={t('admins.title')}
        description={t('admins.description')}
        actions={
          write && (
            <Button variant="primary" onClick={() => setAdding(true)}>
              <Plus />
              {t('admins.add')}
            </Button>
          )
        }
      />
      <div className={cn('grid gap-6', desktop && 'grid-cols-[minmax(0,1fr)_24rem] items-start')}>
        <section aria-labelledby="assignments" className="grid min-w-0 gap-3">
          <h2 id="assignments" className="sr-only">
            {t('admins.assignments')}
          </h2>
          {assignments.isPending ? (
            <Card className="p-4">
              <SkeletonList rows={4} label={t('common.loading')} />
            </Card>
          ) : assignments.isError ? (
            <ErrorState title={t('admins.error')} message={errorMessage(assignments.error, t)} onRetry={() => void assignments.refetch()} retrying={assignments.isFetching} />
          ) : rows.length === 0 ? (
            <Card>
              <EmptyState icon={<ShieldCheck />} title={t('admins.empty.title')}>
                {t('admins.empty.body')}
              </EmptyState>
            </Card>
          ) : (
            <Card>
              <ul className="divide-y" aria-label={t('admins.assignments')}>
                {rows.map((a) => {
                  const user = owner(a.subject, people)
                  const last = a.role === 'admin' && admins === 1
                  return (
                    <li key={`${a.subject}|${a.role}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-3">
                      {user ? <UserRound aria-hidden className="size-4 shrink-0 text-fg-muted" /> : <Fingerprint aria-hidden className="size-4 shrink-0 text-fg-muted" />}
                      <div className="min-w-0 flex-1 basis-48">
                        {user ? (
                          <Link to={`/people/${encodeURIComponent(user.username)}`} className="block truncate font-medium hover:underline">
                            {user.name || user.username}
                          </Link>
                        ) : (
                          <span className="block truncate font-medium">{t('admins.external')}</span>
                        )}
                        <span className="block truncate font-mono text-xs text-fg-muted" title={a.subject}>
                          {user ? user.username : a.subject}
                        </span>
                      </div>
                      <Badge tone={a.role === 'admin' ? 'accent' : 'neutral'}>{a.role}</Badge>
                      <span className="text-xs text-fg-muted">
                        {t('admins.since')} <RelativeTime value={a.created_at} />
                      </span>
                      {write && (
                        <Button
                          variant="ghost"
                          size="icon-sm"
                          aria-label={t('admins.removeFor', { name: user?.name || user?.username || a.subject, role: a.role })}
                          onClick={() => setRemoving(a)}
                          title={last ? t('admins.lastAdmin') : undefined}
                        >
                          <Trash2 />
                        </Button>
                      )}
                    </li>
                  )
                })}
              </ul>
            </Card>
          )}
          <p className="text-sm text-fg-muted">{t('admins.claimsNote')}</p>
        </section>
        <RolesPanel />
      </div>
      <AddAdmin open={adding} onOpenChange={setAdding} users={people} />
      <RemoveAdmin assignment={removing} users={people} admins={admins} onClose={() => setRemoving(null)} />
    </Page>
  )
}

function AddAdmin({ open, onOpenChange, users }: { open: boolean; onOpenChange: (open: boolean) => void; users: LocalUser[] }) {
  const { t } = useTranslation()
  const uid = useId()
  const roles = useRoles(open)
  const assign = useAssign()
  const toast = useToast()
  const [chosen, setMode] = useState<'local' | 'external' | null>(null)
  // Local accounts first when there are any; the list may load after the dialog mounts.
  const mode = chosen ?? (users.length ? 'local' : 'external')
  const [username, setUsername] = useState('')
  const [external, setExternal] = useState('')
  const [role, setRole] = useState('admin')
  const subject = mode === 'local' ? (users.find((u) => u.username === username) ? `local|${users.find((u) => u.username === username)!.subject}` : '') : external.trim()
  const close = () => {
    assign.reset()
    setUsername('')
    setExternal('')
    setRole('admin')
    setMode(null)
    onOpenChange(false)
  }
  const submit = (event: FormEvent) => {
    event.preventDefault()
    if (!subject) return
    assign.mutate(
      { subject, role },
      {
        onSuccess: () => {
          toast({ title: t('admins.added', { role }) })
          close()
        },
      },
    )
  }
  return (
    <Dialog open={open} onOpenChange={(next) => !next && close()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('admins.add')}</DialogTitle>
          <DialogDescription>{t('admins.addBody')}</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit}>
          <DialogBody className="grid gap-4">
            <Segmented aria-label={t('admins.who')} value={mode} onValueChange={(v) => setMode(v as 'local' | 'external')} className="w-full">
              <SegmentedItem value="local" className="flex-1 justify-center">
                {t('admins.localAccount')}
              </SegmentedItem>
              <SegmentedItem value="external" className="flex-1 justify-center">
                {t('admins.externalIdentity')}
              </SegmentedItem>
            </Segmented>
            {mode === 'local' ? (
              <div className="grid gap-1.5">
                <Label htmlFor={`${uid}-user`}>{t('admins.account')}</Label>
                <Select value={username} onValueChange={setUsername}>
                  <SelectTrigger id={`${uid}-user`} aria-invalid={!!fieldError(assign.error, 'subject', t) || undefined}>
                    <SelectValue placeholder={t('editor.pickPerson')} />
                  </SelectTrigger>
                  <SelectContent>
                    {users
                      .filter((u) => u.enabled)
                      .map((u) => (
                        <SelectItem key={u.username} value={u.username}>
                          {u.name || u.username}
                        </SelectItem>
                      ))}
                  </SelectContent>
                </Select>
              </div>
            ) : (
              <Field id={`${uid}-subject`} label={t('admins.identity')} hint={t('admins.identityHint')} error={fieldError(assign.error, 'subject', t)}>
                <Input id={`${uid}-subject`} value={external} onChange={(e) => setExternal(e.target.value)} className="font-mono" placeholder="https://login.example.com|00u123" spellCheck={false} />
              </Field>
            )}
            <div className="grid gap-1.5">
              <Label htmlFor={`${uid}-role`}>{t('admins.role')}</Label>
              <Select value={role} onValueChange={setRole}>
                <SelectTrigger id={`${uid}-role`} aria-invalid={!!fieldError(assign.error, 'role', t) || undefined}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(roles.data?.roles ?? [{ name: 'admin', permissions: [] }])
                    .filter((r) => r.name !== 'user')
                    .map((r) => (
                      <SelectItem key={r.name} value={r.name}>
                        {r.name === 'admin' ? t('admins.fullAdmin') : r.name}
                      </SelectItem>
                    ))}
                </SelectContent>
              </Select>
              {fieldError(assign.error, 'role', t) && (
                <p role="alert" className="text-sm text-danger">
                  {fieldError(assign.error, 'role', t)}
                </p>
              )}
            </div>
            {assign.isError && !isFieldError(assign.error) && (
              <p role="alert" className="text-sm text-danger">
                {errorMessage(assign.error, t)}
              </p>
            )}
            {mode === 'local' && fieldError(assign.error, 'subject', t) && (
              <p role="alert" className="text-sm text-danger">
                {fieldError(assign.error, 'subject', t)}
              </p>
            )}
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" onClick={close}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" variant="primary" disabled={!subject || assign.isPending}>
              {t('admins.add')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function RemoveAdmin({ assignment, users, admins, onClose }: { assignment: Assignment | null; users: LocalUser[]; admins: number; onClose: () => void }) {
  const { t } = useTranslation()
  const { session } = useSession()
  const unassign = useUnassign()
  const toast = useToast()
  const user = assignment ? owner(assignment.subject, users) : undefined
  const name = user?.name || user?.username || assignment?.subject || ''
  const self = !!user && user.subject === session.subject
  return (
    <ConfirmDialog
      open={!!assignment}
      onOpenChange={(open) => {
        if (!open) {
          unassign.reset()
          onClose()
        }
      }}
      title={t('admins.removeTitle', { name, role: assignment?.role })}
      confirmLabel={t('admins.remove')}
      pending={unassign.isPending}
      onConfirm={() =>
        assignment &&
        unassign.mutate(
          { subject: assignment.subject, role: assignment.role },
          {
            onSuccess: () => {
              toast({ title: t('admins.removed'), description: name })
              onClose()
            },
          },
        )
      }
      impact={
        <div className="grid gap-2">
          <p>{assignment?.role === 'admin' ? t('admins.removeImpactAdmin', { name }) : t('admins.removeImpact', { name, role: assignment?.role })}</p>
          {self && <p className="font-medium text-fg">{t('admins.removeSelf')}</p>}
          {assignment?.role === 'admin' && admins === 1 && <p className="text-warning">{t('admins.lastAdmin')}</p>}
          {unassign.isError && (
            <p role="alert" className="text-danger">
              {fieldError(unassign.error, 'subject', t) ?? errorMessage(unassign.error, t)}
            </p>
          )}
        </div>
      }
    />
  )
}
