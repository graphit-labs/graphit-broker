import { useId, useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { Lock, Pencil, Plus, Trash2 } from 'lucide-react'
import { useDeleteRole, useRoles, useSaveRole } from '@/api/queries'
import type { Roles } from '@/api/schemas'
import { useSession } from '@/app/session'
import { Button } from '@/components/ui/button'
import { Card, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Field } from '@/components/ui/label'
import { SkeletonList } from '@/components/ui/skeleton'
import { ErrorState } from '@/components/ui/states'
import { Checkbox } from '@/components/ui/switch'
import { useToast } from '@/components/ui/toast'
import { errorMessage, fieldError, isFieldError } from '@/lib/errors'

type Role = Roles['roles'][number]
const BUILTIN = ['admin', 'user']

/** Secondary panel: custom roles built from the Broker's admin actions. Built-in roles are fixed. */
export function RolesPanel() {
  const { t } = useTranslation()
  const { can } = useSession()
  const roles = useRoles()
  const write = can('roles.write')
  const [editing, setEditing] = useState<{ open: boolean; role?: Role }>({ open: false })
  const [deleting, setDeleting] = useState<Role | null>(null)
  return (
    <section aria-labelledby="roles-title" className="min-w-0">
      <Card>
        <CardHeader>
          <CardTitle id="roles-title">{t('roles.title')}</CardTitle>
          {write && (
            <Button size="sm" variant="secondary" onClick={() => setEditing({ open: true })}>
              <Plus />
              {t('roles.new')}
            </Button>
          )}
        </CardHeader>
        <p className="border-b px-4 py-2 text-sm text-fg-muted">{t('roles.description')}</p>
        {roles.isPending ? (
          <SkeletonList rows={3} label={t('common.loading')} className="p-4" />
        ) : roles.isError ? (
          <ErrorState compact className="m-4" message={errorMessage(roles.error, t)} onRetry={() => void roles.refetch()} />
        ) : (
          <ul className="divide-y" aria-label={t('roles.title')}>
            {roles.data.roles.map((role) => {
              const builtin = BUILTIN.includes(role.name)
              return (
                <li key={role.name} className="flex items-start gap-2 px-4 py-3">
                  <div className="min-w-0 flex-1">
                    <p className="flex items-center gap-1.5 font-medium">
                      {role.name}
                      {builtin && <Lock aria-label={t('roles.builtin')} className="size-3.5 text-fg-subtle" />}
                    </p>
                    <p className="text-xs text-fg-muted [overflow-wrap:anywhere]">
                      {builtin ? t(`roles.builtins.${role.name}`) : role.permissions.map((p) => t(`actions.${p}`, { defaultValue: p })).join(' · ')}
                    </p>
                  </div>
                  {write && !builtin && (
                    <>
                      <Button variant="ghost" size="icon-sm" aria-label={t('roles.editRole', { name: role.name })} onClick={() => setEditing({ open: true, role })}>
                        <Pencil />
                      </Button>
                      <Button variant="ghost" size="icon-sm" aria-label={t('roles.deleteRole', { name: role.name })} onClick={() => setDeleting(role)}>
                        <Trash2 />
                      </Button>
                    </>
                  )}
                </li>
              )
            })}
          </ul>
        )}
      </Card>
      <RoleEditor open={editing.open} role={editing.role} actions={roles.data?.actions ?? []} onOpenChange={(open) => setEditing((e) => ({ ...e, open }))} />
      <DeleteRole role={deleting} onClose={() => setDeleting(null)} />
    </section>
  )
}

function RoleEditor({ open, role, actions, onOpenChange }: { open: boolean; role?: Role; actions: string[]; onOpenChange: (open: boolean) => void }) {
  const { t } = useTranslation()
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{role ? t('roles.editRole', { name: role.name }) : t('roles.new')}</DialogTitle>
          <DialogDescription>{t('roles.editorBody')}</DialogDescription>
        </DialogHeader>
        {open && <RoleForm key={role?.name ?? 'new'} role={role} actions={actions} onDone={() => onOpenChange(false)} />}
      </DialogContent>
    </Dialog>
  )
}

function RoleForm({ role, actions, onDone }: { role?: Role; actions: string[]; onDone: () => void }) {
  const { t } = useTranslation()
  const uid = useId()
  const save = useSaveRole()
  const toast = useToast()
  const [name, setName] = useState(role?.name ?? '')
  const [permissions, setPermissions] = useState<string[]>(role?.permissions ?? ['session.read'])
  const toggle = (action: string, on: boolean) => {
    if (save.isError) save.reset()
    setPermissions((p) => (on ? [...new Set([...p, action])] : p.filter((x) => x !== action)))
  }
  const submit = (event: FormEvent) => {
    event.preventDefault()
    save.mutate(
      { name: name.trim(), permissions },
      {
        onSuccess: () => {
          toast({ title: t('roles.saved'), description: name.trim() })
          onDone()
        },
      },
    )
  }
  return (
    <form onSubmit={submit} className="flex min-h-0 flex-col">
      <DialogBody className="grid gap-4">
        <Field id={`${uid}-name`} label={t('roles.name')} hint={t('roles.nameHint')} error={fieldError(save.error, 'name', t)}>
          <Input id={`${uid}-name`} value={name} onChange={(e) => setName(e.target.value)} readOnly={!!role} className="font-mono" autoComplete="off" />
        </Field>
        <fieldset className="grid gap-2" aria-describedby={fieldError(save.error, 'permissions', t) ? `${uid}-perm-error` : undefined}>
          <legend className="mb-1 text-sm font-medium">{t('roles.permissions')}</legend>
          {actions.map((action) => (
            <label key={action} className="flex items-start gap-2.5 text-sm">
              <Checkbox checked={permissions.includes(action)} onCheckedChange={(on) => toggle(action, on === true)} className="mt-0.5" />
              <span>
                {t(`actions.${action}`, { defaultValue: action })}
                <span className="ml-1.5 font-mono text-xs text-fg-subtle">{action}</span>
              </span>
            </label>
          ))}
          {fieldError(save.error, 'permissions', t) && (
            <p id={`${uid}-perm-error`} role="alert" className="text-sm text-danger">
              {fieldError(save.error, 'permissions', t)}
            </p>
          )}
        </fieldset>
        {save.isError && !isFieldError(save.error) && (
          <p role="alert" className="text-sm text-danger">
            {errorMessage(save.error, t)}
          </p>
        )}
      </DialogBody>
      <DialogFooter>
        <Button variant="secondary" onClick={onDone}>
          {t('common.cancel')}
        </Button>
        <Button type="submit" variant="primary" disabled={!name.trim() || save.isPending}>
          {t('roles.save')}
        </Button>
      </DialogFooter>
    </form>
  )
}

function DeleteRole({ role, onClose }: { role: Role | null; onClose: () => void }) {
  const { t } = useTranslation()
  const remove = useDeleteRole()
  const toast = useToast()
  return (
    <ConfirmDialog
      open={!!role}
      onOpenChange={(open) => {
        if (!open) {
          remove.reset()
          onClose()
        }
      }}
      title={t('roles.deleteTitle', { name: role?.name })}
      confirmLabel={t('roles.delete')}
      pending={remove.isPending}
      onConfirm={() =>
        role &&
        remove.mutate(role.name, {
          onSuccess: () => {
            toast({ title: t('roles.deleted'), description: role.name })
            onClose()
          },
        })
      }
      impact={
        <div className="grid gap-2">
          <p>{t('roles.deleteImpact')}</p>
          {remove.isError && (
            <p role="alert" className="text-danger">
              {errorMessage(remove.error, t)}
            </p>
          )}
        </div>
      }
    />
  )
}
