import { useDeferredValue, useEffect, useMemo, useState, type ReactNode } from 'react'
import { useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { FolderGit2, Globe2, HelpCircle, KeyRound, MoreHorizontal, Pencil, Plus, Search, Sparkles, Trash2 } from 'lucide-react'
import { useCatalog, useDeleteGrant, useGrants, useLocalUsers } from '@/api/queries'
import type { GrantRule, LocalUser } from '@/api/schemas'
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
import { allProjects, detectPreset, removalImpact } from '@/lib/access'
import { errorMessage } from '@/lib/errors'
import { useIsMobile, useIsWide } from '@/lib/use-media'
import { cn } from '@/lib/utils'
import { Audience, useAudienceLabel } from './audience'
import { GrantEditor } from './GrantEditor'
import { WhatCanPanel } from './WhatCanPanel'

type Project = { id: string; name: string }

/**
 * Access: who can do what, listed per project by name. Grants are edited with presets that
 * bundle what Graphit needs; "What can X do on Y?" sits beside the list on wide screens.
 */
export function AccessPage() {
  const { t } = useTranslation()
  const { can } = useSession()
  const grants = useGrants()
  const users = useLocalUsers(can('users.read'))
  const catalog = useCatalog()
  const wide = useIsWide()
  const mobile = useIsMobile()
  const [params, setParams] = useSearchParams()
  const [filter, setFilter] = useState('')
  const query = useDeferredValue(filter.trim().toLowerCase())
  const [editing, setEditing] = useState<{ open: boolean; rule?: GrantRule }>({ open: false })
  const [removing, setRemoving] = useState<GrantRule | null>(null)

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
  const projects: Project[] = useMemo(() => {
    const known = catalog.data?.projects ?? []
    const ids = new Set(rules.flatMap((r) => (r.projects ?? []).filter((p) => p !== '*')))
    const unknown = [...ids].filter((id) => !known.some((p) => p.id === id)).map((id) => ({ id, name: '' }))
    return [...known].sort((a, b) => a.name.localeCompare(b.name)).concat(unknown)
  }, [catalog.data, rules])

  const label = useAudienceLabel()
  const matches = (rule: GrantRule, project?: Project) =>
    !query ||
    rule.name.toLowerCase().includes(query) ||
    label(rule, people).toLowerCase().includes(query) ||
    (rule.principal ?? '').toLowerCase().includes(query) ||
    (!!project && project.name.toLowerCase().includes(query))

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
      projects={projects.filter((p) => p.name)}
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

          {grants.isPending || catalog.isPending ? (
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
              {catalog.isError && <ErrorState compact message={t('access.namesFailed')} onRetry={() => void catalog.refetch()} />}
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
        projects={projects.filter((p) => p.name)}
      />

      <RemoveGrant rule={removing} onClose={() => setRemoving(null)} rules={rules} users={people} projects={projects} />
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
          <GrantRow key={rule.id} rule={rule} users={users} canWrite={canWrite} onEdit={() => onEdit(rule)} onRemove={() => onRemove(rule)} />
        ))}
      </ul>
    </Card>
  )
}

function GrantRow({ rule, users, canWrite, onEdit, onRemove }: { rule: GrantRule; users: LocalUser[]; canWrite: boolean; onEdit: () => void; onRemove: () => void }) {
  const { t } = useTranslation()
  const { preset, ai } = detectPreset(rule)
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
        </div>
      </div>
      {canWrite && (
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

/** Confirms a removal and states who loses what that no other grant still gives. */
function RemoveGrant({ rule, onClose, rules, users, projects }: { rule: GrantRule | null; onClose: () => void; rules: GrantRule[]; users: LocalUser[]; projects: Project[] }) {
  const { t } = useTranslation()
  const remove = useDeleteGrant()
  const toast = useToast()
  const label = useAudienceLabel()
  const impact = rule ? removalImpact(rule, rules, users, projects.map((p) => p.id)) : null
  const name = (id: string) => projects.find((p) => p.id === id)?.name || id

  return (
    <ConfirmDialog
      open={!!rule}
      onOpenChange={(open) => !open && onClose()}
      title={t('remove.title')}
      confirmLabel={t('remove.confirm')}
      pending={remove.isPending}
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
        rule &&
        impact && (
          <div className="grid gap-3">
            <p>
              <span className="font-medium text-fg">{rule.name}</span> — {label(rule, users)}
            </p>
            {impact.lost.length === 0 ? (
              <p>{t('remove.nothingLost')}</p>
            ) : (
              <>
                <p>{t('remove.loses', { who: label(rule, users) })}</p>
                <ul className="grid max-h-48 gap-2 overflow-y-auto rounded-md bg-surface-2 p-3 text-sm">
                  {impact.lost.map(({ project, rights }) => (
                    <li key={project}>
                      <span className="font-medium text-fg">{name(project)}</span>
                      <span className="block">{rights.map((r) => t(`rights.${r}`)).join(' · ')}</span>
                    </li>
                  ))}
                </ul>
              </>
            )}
            {impact.people.length > 0 && (
              <p className="text-sm">{t('remove.people', { count: impact.people.length, names: impact.people.map((u) => u.name ?? u.username).join(', ') })}</p>
            )}
          </div>
        )
      }
    />
  )
}
