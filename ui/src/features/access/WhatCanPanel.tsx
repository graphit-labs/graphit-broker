import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { CheckCircle2, CircleDashed, MinusCircle } from 'lucide-react'
import { useAccess } from '@/api/queries'
import type { GrantRule, LocalUser, ProjectRef } from '@/api/schemas'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { SkeletonList } from '@/components/ui/skeleton'
import { ErrorState } from '@/components/ui/states'
import { rightsFromAccess } from '@/lib/access'
import { errorMessage } from '@/lib/errors'
import { RIGHT_ICON } from '@/lib/right-icons'
import { knownTeams } from './audience'

/**
 * "What can X do on project Y?" The Broker evaluates it with its own authorization code
 * (`GET access`); this panel groups the answer into plain-language rights and names the grants
 * behind each. `who` uses the API's principal syntax: `user:<username>`, `team:<name>`, `authenticated`.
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
  who: string
  project: string
  onWho: (who: string) => void
  onProject: (project: string) => void
  rules: GrantRule[]
  users: LocalUser[]
  projects: ProjectRef[]
}) {
  const { t } = useTranslation()
  const uid = useId()
  const access = useAccess(who && project ? who : '', project)
  const grantName = (id: string) => rules.find((r) => r.id === id)?.name ?? id
  const rights = access.data ? rightsFromAccess(access.data) : []
  const granted = rights.filter((r) => r.state !== 'no')
  const denied = rights.filter((r) => r.state === 'no')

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
                <SelectItem value="anonymous">{t('audience.anonymous')}</SelectItem>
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
                  {p.name ?? <span className="font-mono text-xs">{p.id}</span>}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>

      {!who || !project ? (
        <p className="text-sm text-fg-muted">{t('whatCan.idle')}</p>
      ) : access.isPending ? (
        <SkeletonList rows={4} label={t('common.loading')} />
      ) : access.isError ? (
        <ErrorState compact message={errorMessage(access.error, t)} onRetry={() => void access.refetch()} retrying={access.isFetching} />
      ) : (
        <div className="grid gap-3" aria-live="polite">
          {!access.data.enabled && <p className="rounded-md bg-warning-soft px-3 py-2 text-sm text-fg">{t('whatCan.disabled')}</p>}
          {!access.data.known && who.startsWith('user:') && <p className="text-xs text-fg-muted">{t('whatCan.unknownUser')}</p>}
          {who.startsWith('team:') && <p className="text-xs text-fg-muted">{t('whatCan.teamNote')}</p>}
          {granted.length === 0 ? (
            <p className="rounded-md bg-surface-2 px-3 py-2 text-sm">{t('whatCan.nothing')}</p>
          ) : (
            <ul className="grid gap-2" aria-label={t('whatCan.can')}>
              {granted.map(({ right, state, grants }) => {
                const Icon = RIGHT_ICON[right]
                return (
                  <li key={right} className="flex items-start gap-2">
                    {state === 'yes' ? (
                      <CheckCircle2 aria-hidden className="mt-0.5 size-4 shrink-0 text-success" />
                    ) : (
                      <CircleDashed aria-hidden className="mt-0.5 size-4 shrink-0 text-warning" />
                    )}
                    <div className="min-w-0">
                      <p className="flex items-center gap-1.5 text-sm font-medium">
                        <Icon aria-hidden className="size-3.5 text-fg-muted" />
                        {t(`rights.${right}`)}
                        {state === 'partial' && <span className="font-normal text-fg-muted">({t('whatCan.partly')})</span>}
                      </p>
                      <p className="text-xs text-fg-muted [overflow-wrap:anywhere]">{t('whatCan.via', { names: grants.map(grantName).join(', ') })}</p>
                    </div>
                  </li>
                )
              })}
            </ul>
          )}
          {denied.length > 0 && granted.length > 0 && (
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
