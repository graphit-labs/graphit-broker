import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { CheckCircle2, MinusCircle } from 'lucide-react'
import type { GrantRule, LocalUser } from '@/api/schemas'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { callerFor, evaluate, RIGHTS, type Who } from '@/lib/access'
import { RIGHT_ICON } from '@/lib/right-icons'
import { knownTeams } from './audience'

/**
 * "What can X do on project Y?" Lists every right with the grants that give it, evaluated in
 * the browser from the grants document (the Broker has no endpoint for this yet).
 */
export function WhatCanPanel({
  who,
  project,
  onWho,
  onProject,
  rules,
  users,
  projects,
}: {
  who: Who
  project: string
  onWho: (who: Who) => void
  onProject: (project: string) => void
  rules: GrantRule[]
  users: LocalUser[]
  projects: Array<{ id: string; name: string }>
}) {
  const { t } = useTranslation()
  const uid = useId()
  const caller = who ? callerFor(who, users) : null
  const result = caller && project ? evaluate(rules, caller, project) : null
  const granted = result?.filter((r) => r.grants.length > 0) ?? []
  const denied = result?.filter((r) => r.grants.length === 0) ?? []
  const disabledUser = who.startsWith('user:') && users.find((u) => `user:${u.username}` === who)?.enabled === false

  return (
    <div className="grid gap-4">
      <div className="grid gap-3">
        <div className="grid gap-1.5">
          <Label htmlFor={`${uid}-who`}>{t('whatCan.who')}</Label>
          <Select value={who} onValueChange={onWho}>
            <SelectTrigger id={`${uid}-who`}>
              <SelectValue placeholder={t('whatCan.pickWho')} />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                {users.map((u) => (
                  <SelectItem key={u.username} value={`user:${u.username}`}>
                    {u.name ?? u.username}
                  </SelectItem>
                ))}
              </SelectGroup>
              <SelectGroup>
                {knownTeams(users, rules).map((team) => (
                  <SelectItem key={team} value={`team:${team}`}>
                    {t('audience.team', { name: team })}
                  </SelectItem>
                ))}
              </SelectGroup>
              <SelectGroup>
                <SelectItem value="authenticated">{t('audience.authenticated')}</SelectItem>
              </SelectGroup>
            </SelectContent>
          </Select>
        </div>
        <div className="grid gap-1.5">
          <Label htmlFor={`${uid}-project`}>{t('whatCan.project')}</Label>
          <Select value={project} onValueChange={onProject}>
            <SelectTrigger id={`${uid}-project`}>
              <SelectValue placeholder={t('whatCan.pickProject')} />
            </SelectTrigger>
            <SelectContent>
              {projects.map((p) => (
                <SelectItem key={p.id} value={p.id}>
                  {p.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>

      {!result ? (
        <p className="text-sm text-fg-muted">{t('whatCan.idle')}</p>
      ) : (
        <div className="grid gap-3" aria-live="polite">
          {disabledUser && <p className="rounded-md bg-warning-soft px-3 py-2 text-sm text-fg">{t('whatCan.disabled')}</p>}
          {who.startsWith('team:') && <p className="text-xs text-fg-muted">{t('whatCan.teamNote')}</p>}
          {granted.length === 0 ? (
            <p className="rounded-md bg-surface-2 px-3 py-2 text-sm">{t('whatCan.nothing')}</p>
          ) : (
            <ul className="grid gap-2" aria-label={t('whatCan.can')}>
              {granted.map(({ right, grants }) => {
                const Icon = RIGHT_ICON[right]
                return (
                  <li key={right} className="flex items-start gap-2">
                    <CheckCircle2 aria-hidden className="mt-0.5 size-4 shrink-0 text-success" />
                    <div className="min-w-0">
                      <p className="flex items-center gap-1.5 text-sm font-medium">
                        <Icon aria-hidden className="size-3.5 text-fg-muted" />
                        {t(`rights.${right}`)}
                      </p>
                      <p className="text-xs text-fg-muted">{t('whatCan.via', { names: grants.map((g) => g.name).join(', ') })}</p>
                    </div>
                  </li>
                )
              })}
            </ul>
          )}
          {denied.length > 0 && denied.length < RIGHTS.length && (
            <details className="text-sm">
              <summary className="cursor-pointer text-fg-muted hover:text-fg">{t('whatCan.cannot', { count: denied.length })}</summary>
              <ul className="mt-2 grid gap-1.5">
                {denied.map(({ right }) => (
                  <li key={right} className="flex items-center gap-2 text-fg-muted">
                    <MinusCircle aria-hidden className="size-4 shrink-0" />
                    {t(`rights.${right}`)}
                  </li>
                ))}
              </ul>
            </details>
          )}
        </div>
      )}
    </div>
  )
}
