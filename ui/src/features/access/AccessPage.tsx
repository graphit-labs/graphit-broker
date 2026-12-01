import { useDeferredValue, useEffect, useMemo, useState, type ReactNode } from 'react'
import { useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { ArrowUpCircle, FolderGit2, Globe2, HelpCircle, KeyRound, MoreHorizontal, Pencil, Plus, Search, Sparkles, Trash2 } from 'lucide-react'
import { useDeleteGrant, useGrants, useImpact, useLocalUsers } from '@/api/queries'
import type { GrantRule, LocalUser, ProjectRef } from '@/api/schemas'
import { useSession } from '@/app/session'
import { Page, PageHeader } from '@/components/page'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardHeader, CardTitle } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Sheet } from '@/components/ui/dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import { SkeletonList } from '@/components/ui/skeleton'
import { EmptyState, ErrorState } from '@/components/ui/states'
import { useToast } from '@/components/ui/toast'
import { allProjects, canUpgrade, detectPreset, rightsFromCapabilityNames } from '@/lib/access'
import { errorMessage } from '@/lib/errors'
import { useIsMobile, useIsWide } from '@/lib/use-media'
import { cn } from '@/lib/utils'
import { Audience, useAudienceLabel } from './audience'
import { GrantEditor } from './GrantEditor'
import { UpgradeGrant } from './UpgradeGrant'
import { WhatCanPanel } from './WhatCanPanel'

type Project = ProjectRef

/**
 * Access: who can do what, listed per project by name. Grants are edited with presets that
 * bundle what Graphit needs; "What can X do on Y?" sits beside the list on wide screens.
 */
export function AccessPage() {
  const { t } = useTranslation()
  const { can } = useSession()
  const grants = useGrants()
  const users = useLocalUsers(can('users.read'))
  const wide = useIsWide()
  const mobile = useIsMobile()
  const [params, setParams] = useSearchParams()
  const [filter, setFilter] = useState('')
  const query = useDeferredValue(filter.trim().toLowerCase())
  const [editing, setEditing] = useState<{ open: boolean; rule?: GrantRule }>({ open: false })
  const [removing, setRemoving] = useState<GrantRule | null>(null)
  const [upgrading, setUpgrading] = useState<GrantRule | null>(null)

  const who = params.get('who') ?? ''
  // On narrow screens the panel is a sheet; a ?who= deep link opens it straight away.
  const [whatCanOpen, setWhatCanOpen] = useState(() => !!who)
  const focusProject = params.get('project') ?? ''
  const setParam = (key: string, value: string) => {
    const next = new URLSearchParams(params)
    if (value) next.set(key, value)
    else next.delete(key)
    setParams(next, { replace: true })
  }

  // Deep links (?who=…) from the command palette open the side panel on narrow screens.
  const [seenWho, setSeenWho] = useState(who)
  if (who !== seenWho) {
    setSeenWho(who)
    if (who && !wide) setWhatCanOpen(true)
  }

  useEffect(() => {
    if (focusProject) document.getElementById(`project-${focusProject}`)?.scrollIntoView({ block: 'start' })
  }, [focusProject, grants.data])

  const rules = useMemo(() => grants.data?.rules ?? [], [grants.data])
  const people = users.data?.users ?? []
  // Named projects first, by name; projects the Hub has no name for keep their id.
  const projects: Project[] = useMemo(
    () => [...(grants.data?.projects ?? [])].sort((a, b) => (a.name ? 0 : 1) - (b.name ? 0 : 1) || (a.name ?? a.id).localeCompare(b.name ?? b.id)),
    [grants.data],
  )

  const label = useAudienceLabel()
  const matches = (rule: GrantRule, project?: Project) =>
    !query ||
    rule.name.toLowerCase().includes(query) ||
    label(rule, people).toLowerCase().includes(query) ||
    (rule.principal ?? '').toLowerCase().includes(query) ||
    (!!project && (project.name ?? project.id).toLowerCase().includes(query))

  const everywhere = rules.filter((r) => allProjects(r) && matches(r))
  const groups = projects
    .map((project) => ({ project, rules: rules.filter((r) => !allProjects(r) && (r.projects ?? []).includes(project.id) && matches(r, project)) }))
    .filter((g) => g.rules.length > 0)

  const panel = (
    <WhatCanPanel
      who={who}
      project={params.get('on') ?? focusProject}
      onWho={(v) => setParam('who', v)}
      onProject={(v) => setParam('on', v)}
      rules={rules}
      users={people}
      projects={projects}
    />
  )

  return (
    <Page wide>
      <PageHeader
        title={t('access.title')}
        description={t('access.description')}
        actions={
          <>
            {!wide && (
              <Button variant="secondary" onClick={() => setWhatCanOpen(true)}>
                <HelpCircle />
                {t('whatCan.title')}
              </Button>
            )}
            {can('grants.write') && (
              <Button variant="primary" onClick={() => setEditing({ open: true })}>
                <Plus />
                {t('access.grant')}
              </Button>
            )}
          </>
        }
      />

      <div className={cn(wide && 'grid grid-cols-[minmax(0,1fr)_22rem] items-start gap-6')}>
        <div className="grid min-w-0 gap-4">
          <div className="relative max-w-md">
            <Search aria-hidden className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-fg-subtle" />
            <Input type="search" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder={t('access.filter')} aria-label={t('access.filter')} className="pl-8" />
          </div>

          {grants.isPending ? (
            <Card className="p-4">
              <SkeletonList rows={6} label={t('common.loading')} />
            </Card>
          ) : grants.isError ? (
            <ErrorState title={t('access.error')} message={errorMessage(grants.error, t)} onRetry={() => void grants.refetch()} retrying={grants.isFetching} />
          ) : rules.length === 0 ? (
            <Card>
              <EmptyState
                icon={<KeyRound />}
                title={t('access.empty.title')}
                action={
                  can('grants.write') ? (
                    <Button variant="primary" onClick={() => setEditing({ open: true })}>
                      <Plus />
                      {t('access.grant')}
                    </Button>
                  ) : undefined
                }
              >
                {t('access.empty.body')}
              </EmptyState>
            </Card>
          ) : everywhere.length === 0 && groups.length === 0 ? (
            <Card>
              <EmptyState compact icon={<Search />} title={t('access.noMatch', { query: filter })} />
            </Card>
          ) : (
            <>
              {everywhere.length > 0 && (
                <ProjectGroup
                  id="project-all"
                  icon={<Globe2 />}
                  title={t('access.allProjects')}
                  hint={t('access.allProjectsHint')}
                  rules={everywhere}
                  users={people}
                  canWrite={can('grants.write')}
                  onEdit={(rule) => setEditing({ open: true, rule })}
                  onRemove={setRemoving}
                  onUpgrade={setUpgrading}
                />
              )}
              {groups.map(({ project, rules: projectRules }) => (
                <ProjectGroup
                  key={project.id}
                  id={`project-${project.id}`}
                  icon={<FolderGit2 />}
                  title={project.name || t('access.unnamed')}
                  hint={<span className="font-mono">{project.id}</span>}
                  highlight={focusProject === project.id}
                  rules={projectRules}
                  users={people}
                  canWrite={can('grants.write')}
                  onEdit={(rule) => setEditing({ open: true, rule })}
                  onRemove={setRemoving}
                  onUpgrade={setUpgrading}
                />
              ))}
            </>
          )}
        </div>

        {wide && (
          <aside aria-labelledby="whatcan-title" className="sticky top-5 rounded-lg border bg-surface p-4 shadow-sm">
            <h2 id="whatcan-title" className="mb-1 font-semibold">
              {t('whatCan.title')}
            </h2>
            <p className="mb-4 text-sm text-fg-muted">{t('whatCan.description')}</p>
            {panel}
          </aside>
        )}
      </div>

      {!wide && (
        <Sheet open={whatCanOpen} onOpenChange={setWhatCanOpen} title={t('whatCan.title')} description={t('whatCan.description')} mobile={mobile}>
          <div className="overflow-y-auto px-5 pb-8 pt-4">{panel}</div>
        </Sheet>
      )}

      <GrantEditor
        open={editing.open}
        onOpenChange={(open) => setEditing((e) => ({ ...e, open }))}
        rule={editing.rule}
        rules={rules}
        users={people}
        projects={projects}
      />

      <UpgradeGrant rule={upgrading} onClose={() => setUpgrading(null)} />
      <RemoveGrant rule={removing} onClose={() => setRemoving(null)} users={people} />
    </Page>
  )
}

function ProjectGroup({
  id,
  icon,
  title,
  hint,
  rules,
  users,
  canWrite,
  highlight,
  onEdit,
  onRemove,
  onUpgrade,
}: {
  id: string
  icon: ReactNode
  title: string
  hint: ReactNode
  rules: GrantRule[]
  users: LocalUser[]
  canWrite: boolean
  highlight?: boolean
  onEdit: (rule: GrantRule) => void
  onRemove: (rule: GrantRule) => void
  onUpgrade: (rule: GrantRule) => void
}) {
  const { t } = useTranslation()
  return (
    <Card id={id} className={cn('scroll-mt-5', highlight && 'border-accent ring-2 ring-accent/30')}>
      <CardHeader className="flex-wrap">
        <span aria-hidden className="text-fg-muted [&_svg]:size-4">
          {icon}
        </span>
        <CardTitle className="min-w-0">
          <span className="truncate">{title}</span>
        </CardTitle>
        <span className="hidden min-w-0 truncate text-xs text-fg-muted sm:inline">{hint}</span>
      </CardHeader>
      <ul className="divide-y" aria-label={t('access.grantsFor', { name: title })}>
        {rules.map((rule) => (
          <GrantRow key={rule.id} rule={rule} users={users} canWrite={canWrite} onEdit={() => onEdit(rule)} onRemove={() => onRemove(rule)} onUpgrade={() => onUpgrade(rule)} />
        ))}
      </ul>
    </Card>
  )
}

function GrantRow({
  rule,
  users,
  canWrite,
  onEdit,
  onRemove,
  onUpgrade,
}: {
  rule: GrantRule
  users: LocalUser[]
  canWrite: boolean
  onEdit: () => void
  onRemove: () => void
  onUpgrade: () => void
}) {
  const { t } = useTranslation()
  const { preset, ai } = detectPreset(rule)
  const managed = !!rule.managed_by
  return (
    <li className="flex items-start gap-3 px-4 py-3">
      <div className="grid min-w-0 flex-1 gap-1 sm:grid-cols-[minmax(0,14rem)_minmax(0,1fr)] sm:items-center sm:gap-4">
        <Audience rule={rule} users={users} />
        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
          <Badge tone={preset === 'custom' ? 'warning' : preset === 'ai-only' ? 'info' : 'accent'}>{t(`presets.${preset}.name`)}</Badge>
          {ai && preset !== 'ai-only' && (
            <Badge tone="info">
              <Sparkles aria-hidden />
              AI
            </Badge>
          )}
          <span className="min-w-0 truncate text-sm text-fg-muted" title={rule.name}>
            {rule.name}
          </span>
          {managed && (
            <Badge tone="outline" title={t('access.managedHint')}>
              {t('access.managed')}
            </Badge>
          )}
          {canWrite && !managed && canUpgrade(rule) && (
            <Button variant="link" size="sm" onClick={onUpgrade} className="text-sm">
              <ArrowUpCircle />
              {t('upgrade.action')}
            </Button>
          )}
        </div>
      </div>
      {canWrite && !managed && (
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <Button variant="ghost" size="icon-sm" aria-label={t('access.actionsFor', { name: rule.name })}>
              <MoreHorizontal />
            </Button>
          </DropdownMenuTrigger>
          <DropdownMenuContent>
            <DropdownMenuItem onSelect={onEdit}>
              <Pencil />
              {t('access.edit')}
            </DropdownMenuItem>
            {canUpgrade(rule) && (
              <DropdownMenuItem onSelect={onUpgrade}>
                <ArrowUpCircle />
                {t('upgrade.action')}
              </DropdownMenuItem>
            )}
            <DropdownMenuItem tone="danger" onSelect={onRemove}>
              <Trash2 />
              {t('access.remove')}
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      )}
    </li>
  )
}

/** Confirms a removal and states, from the Broker's own evaluation, who loses what. */
function RemoveGrant({ rule, onClose, users }: { rule: GrantRule | null; onClose: () => void; users: LocalUser[] }) {
  const { t } = useTranslation()
  const remove = useDeleteGrant()
  const impact = useImpact(rule?.id ?? null)
  const toast = useToast()
  const label = useAudienceLabel()
  const projectName = (project: ProjectRef | null) => (project ? project.name || project.id : t('remove.everywhere'))
  // People come labelled by the Broker; audiences (`team:x`, `authenticated`…) read as in the list.
  const who = ({ principal, label: text }: { principal: string; label: string }) => {
    const [kind, ...rest] = principal.split(':')
    if (kind === 'user') return text
    return label({ access: kind as GrantRule['access'], principal: rest.join(':') || undefined }, users)
  }

  return (
    <ConfirmDialog
      open={!!rule}
      onOpenChange={(open) => !open && onClose()}
      title={t('remove.title')}
      confirmLabel={t('remove.confirm')}
      pending={remove.isPending || impact.isPending}
      onConfirm={() =>
        rule &&
        remove.mutate(rule.id, {
          onSuccess: () => {
            toast({ title: t('remove.done'), description: rule.name })
            onClose()
          },
          onError: (error) => toast({ tone: 'danger', title: t('remove.failed'), description: errorMessage(error, t) }),
        })
      }
      impact={
        rule && (
          <div className="grid gap-3">
            <p>
              <span className="font-medium text-fg">{rule.name}</span> — {label(rule, users)}
            </p>
            {impact.isPending ? (
              <SkeletonList rows={2} label={t('remove.checking')} />
            ) : impact.isError ? (
              <ErrorState compact message={errorMessage(impact.error, t)} onRetry={() => void impact.refetch()} />
            ) : impact.data.affected.length === 0 ? (
              <p>{t('remove.nothingLost')}</p>
            ) : (
              <ul className="grid max-h-56 gap-3 overflow-y-auto rounded-md bg-surface-2 p-3 text-sm" aria-label={t('remove.whoLoses')}>
                {impact.data.affected.map((person) => (
                  <li key={person.principal}>
                    <span className="font-medium text-fg">{t('remove.loses', { who: who(person) })}</span>
                    <ul className="mt-1 grid gap-1">
                      {person.lost.map(({ project, capabilities }) => (
                        <li key={project?.id ?? '*'}>
                          <span className={project && !project.name ? 'font-mono text-xs' : undefined}>{projectName(project)}</span>
                          {': '}
                          {rightsFromCapabilityNames(capabilities)
                            .map((r) => t(`rights.${r}`))
                            .join(' · ')}
                        </li>
                      ))}
                    </ul>
                  </li>
                ))}
              </ul>
            )}
            {impact.data && impact.data.unaffected > 0 && <p className="text-sm">{t('remove.unaffected', { count: impact.data.unaffected })}</p>}
          </div>
        )
      }
    />
  )
}
