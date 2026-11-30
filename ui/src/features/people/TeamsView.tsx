import { useId, useState, type FormEvent } from 'react'
import { Link } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Plus, UserPlus, Users, X } from 'lucide-react'
import { useUpdateUser, userInput } from '@/api/queries'
import type { LocalUser } from '@/api/schemas'
import { useSession } from '@/app/session'
import { Button } from '@/components/ui/button'
import { Card, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Field, Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { EmptyState } from '@/components/ui/states'
import { useToast } from '@/components/ui/toast'
import { errorMessage } from '@/lib/errors'
import { displayName, teamsOf } from './labels'

/**
 * Teams as local accounts carry them. Grants given to a team reach every member; membership is
 * edited on the accounts. Single sign-on users get their teams from the identity provider.
 */
export function TeamsView({ users }: { users: LocalUser[] }) {
  const { t } = useTranslation()
  const { can } = useSession()
  const write = can('users.write')
  const teams = teamsOf(users)
  const [adding, setAdding] = useState<string | null>(null)
  const [removing, setRemoving] = useState<{ team: string; user: LocalUser } | null>(null)

  return (
    <div className="grid gap-4">
      <div className="flex flex-wrap items-center gap-3">
        <p className="min-w-0 flex-1 basis-64 text-sm text-fg-muted">{t('teams.description')}</p>
        {write && (
          <Button variant="secondary" onClick={() => setAdding('')}>
            <Plus />
            {t('teams.new')}
          </Button>
        )}
      </div>
      {teams.length === 0 ? (
        <Card>
          <EmptyState icon={<Users />} title={t('teams.empty.title')}>
            {t('teams.empty.body')}
          </EmptyState>
        </Card>
      ) : (
        <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
          {teams.map((team) => (
            <Card key={team.name} className="min-w-0">
              <CardHeader>
                <CardTitle>
                  <Users aria-hidden className="size-4 text-fg-muted" />
                  <span className="truncate">{team.name}</span>
                </CardTitle>
                <span className="text-sm text-fg-muted tabular">{t('editor.members', { count: team.members.length })}</span>
              </CardHeader>
              <ul className="divide-y" aria-label={t('teams.membersOf', { name: team.name })}>
                {team.members.map((u) => (
                  <li key={u.username} className="flex items-center gap-2 px-4 py-2">
                    <Link to={`/people/${encodeURIComponent(u.username)}`} className="min-w-0 flex-1 truncate hover:underline">
                      {displayName(u)}
                    </Link>
                    {write && (
                      <Button variant="ghost" size="icon-sm" aria-label={t('teams.removeMember', { name: displayName(u), team: team.name })} onClick={() => setRemoving({ team: team.name, user: u })}>
                        <X />
                      </Button>
                    )}
                  </li>
                ))}
              </ul>
              {write && (
                <div className="border-t px-4 py-2">
                  <Button variant="ghost" size="sm" onClick={() => setAdding(team.name)}>
                    <UserPlus />
                    {t('teams.addMember')}
                  </Button>
                </div>
              )}
            </Card>
          ))}
        </div>
      )}
      <AddMember team={adding} users={users} onClose={() => setAdding(null)} />
      <RemoveMember target={removing} onClose={() => setRemoving(null)} />
    </div>
  )
}

function AddMember({ team, users, onClose }: { team: string | null; users: LocalUser[]; onClose: () => void }) {
  const { t } = useTranslation()
  const uid = useId()
  const update = useUpdateUser()
  const toast = useToast()
  const [name, setName] = useState('')
  const [member, setMember] = useState('')
  const creating = team === ''
  const teamName = creating ? name.trim() : (team ?? '')
  const candidates = users.filter((u) => !u.teams?.includes(teamName))
  const close = () => {
    update.reset()
    setName('')
    setMember('')
    onClose()
  }
  const submit = (event: FormEvent) => {
    event.preventDefault()
    const user = users.find((u) => u.username === member)
    if (!user || !teamName) return
    update.mutate(
      { username: user.username, input: userInput(user, { teams: [...(user.teams ?? []), teamName].sort() }) },
      {
        onSuccess: () => {
          toast({ title: t('teams.added', { name: displayName(user), team: teamName }) })
          close()
        },
      },
    )
  }
  return (
    <Dialog open={team !== null} onOpenChange={(open) => !open && close()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{creating ? t('teams.new') : t('teams.addTo', { team })}</DialogTitle>
          <DialogDescription>{t('teams.addBody')}</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit}>
          <DialogBody className="grid gap-4">
            {creating && (
              <Field id={`${uid}-name`} label={t('teams.name')}>
                <Input id={`${uid}-name`} value={name} onChange={(e) => setName(e.target.value)} autoComplete="off" />
              </Field>
            )}
            <div className="grid gap-1.5">
              <Label htmlFor={`${uid}-member`}>{t('teams.member')}</Label>
              <Select value={member} onValueChange={setMember}>
                <SelectTrigger id={`${uid}-member`}>
                  <SelectValue placeholder={t('editor.pickPerson')} />
                </SelectTrigger>
                <SelectContent>
                  {candidates.map((u) => (
                    <SelectItem key={u.username} value={u.username}>
                      {displayName(u)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <p className="text-sm text-fg-muted">{t('teams.addImpact')}</p>
            {update.isError && (
              <p role="alert" className="text-sm text-danger">
                {errorMessage(update.error, t)}
              </p>
            )}
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" onClick={close}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" variant="primary" disabled={!member || !teamName || update.isPending}>
              {t('teams.addMember')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function RemoveMember({ target, onClose }: { target: { team: string; user: LocalUser } | null; onClose: () => void }) {
  const { t } = useTranslation()
  const update = useUpdateUser()
  const toast = useToast()
  return (
    <ConfirmDialog
      open={!!target}
      onOpenChange={(open) => {
        if (!open) {
          update.reset()
          onClose()
        }
      }}
      title={target ? t('teams.removeTitle', { name: displayName(target.user), team: target.team }) : ''}
      confirmLabel={t('teams.remove')}
      pending={update.isPending}
      onConfirm={() =>
        target &&
        update.mutate(
          { username: target.user.username, input: userInput(target.user, { teams: (target.user.teams ?? []).filter((x) => x !== target.team) }) },
          {
            onSuccess: () => {
              toast({ title: t('teams.removed', { name: displayName(target.user), team: target.team }) })
              onClose()
            },
          },
        )
      }
      impact={
        <div className="grid gap-2">
          <p>{target && t('teams.removeImpact', { team: target.team })}</p>
          {update.isError && (
            <p role="alert" className="text-danger">
              {errorMessage(update.error, t)}
            </p>
          )}
        </div>
      }
    />
  )
}
