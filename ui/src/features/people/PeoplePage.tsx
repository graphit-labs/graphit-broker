import { useDeferredValue, useState } from 'react'
import { Link, useNavigate, useParams, useSearchParams } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Bot, ChevronRight, Plus, Search, UserRound, Users, UsersRound } from 'lucide-react'
import { useLocalUsers } from '@/api/queries'
import type { LocalUser } from '@/api/schemas'
import { useSession } from '@/app/session'
import { BackLink, Page, PageHeader } from '@/components/page'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Segmented, SegmentedItem } from '@/components/ui/segmented'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { SkeletonList } from '@/components/ui/skeleton'
import { EmptyState, ErrorState } from '@/components/ui/states'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { errorMessage } from '@/lib/errors'
import { useIsDesktop } from '@/lib/use-media'
import { cn } from '@/lib/utils'
import { displayName, matchesFilter, teamsOf, type KindFilter, type PeopleFilter } from './labels'
import { TeamsView } from './TeamsView'
import { UserBadges } from './UserBadges'
import { UserDetail } from './UserDetail'
import { UserEditor } from './UserEditor'

const FILTERS: PeopleFilter[] = ['all', 'disabled', 'mfa', 'password']

/**
 * People & services: local accounts with their state, the person or service's detail beside
 * the list on wide screens (its own route on narrow ones), and teams.
 */
export function PeoplePage() {
  const { t } = useTranslation()
  const { can } = useSession()
  const users = useLocalUsers()
  const desktop = useIsDesktop()
  const navigate = useNavigate()
  const { username } = useParams()
  const [params, setParams] = useSearchParams()
  const view = params.get('view') === 'teams' ? 'teams' : 'accounts'
  const [text, setText] = useState('')
  const query = useDeferredValue(text.trim().toLowerCase())
  const [kind, setKind] = useState<KindFilter>('all')
  const [filter, setFilter] = useState<PeopleFilter>('all')
  const [editor, setEditor] = useState<{ open: boolean; user?: LocalUser; kind: 'human' | 'service' }>({ open: false, kind: 'human' })

  const all = users.data?.users ?? []
  const selected = username ? all.find((u) => u.username === username) : undefined
  const shown = all.filter((u) => matchesFilter(u, kind, filter, query))
  const teams = teamsOf(all).map((team) => team.name)

  const editorSheet = (
    <UserEditor
      open={editor.open}
      onOpenChange={(next) => setEditor((e) => ({ ...e, open: next }))}
      user={editor.user}
      kind={editor.kind}
      teams={teams}
      onCreated={(name) => navigate(`/people/${encodeURIComponent(name)}`)}
    />
  )

  // Narrow screens: the detail is its own page with a back link.
  if (username && !desktop) {
    return (
      <Page>
        <BackLink to="/people" className="mb-3">
          {t('people.back')}
        </BackLink>
        {users.isPending ? (
          <SkeletonList rows={4} label={t('common.loading')} />
        ) : users.isError ? (
          <ErrorState message={errorMessage(users.error, t)} onRetry={() => void users.refetch()} />
        ) : selected ? (
          <UserDetail user={selected} onEdit={() => setEditor({ open: true, user: selected, kind: selected.kind })} onDeleted={() => navigate('/people')} />
        ) : (
          <EmptyState icon={<UserRound />} title={t('people.notFound')} />
        )}
        {editorSheet}
      </Page>
    )
  }

  return (
    <Page wide>
      <PageHeader
        title={t('people.title')}
        description={t('people.description')}
        actions={
          can('users.write') && (
            <>
              <Button variant="secondary" onClick={() => setEditor({ open: true, kind: 'service' })}>
                <Bot />
                {t('people.addService')}
              </Button>
              <Button variant="primary" onClick={() => setEditor({ open: true, kind: 'human' })}>
                <Plus />
                {t('people.addPerson')}
              </Button>
            </>
          )
        }
      />
      <Tabs value={view} onValueChange={(v) => setParams(v === 'teams' ? { view: 'teams' } : {}, { replace: true })} className="mb-4">
        <TabsList>
          <TabsTrigger value="accounts">
            <UsersRound />
            {t('people.accounts')}
          </TabsTrigger>
          <TabsTrigger value="teams">
            <Users />
            {t('people.teams')}
          </TabsTrigger>
        </TabsList>
      </Tabs>

      {users.isPending ? (
        <Card className="p-4">
          <SkeletonList rows={6} label={t('common.loading')} />
        </Card>
      ) : users.isError ? (
        <ErrorState title={t('people.error')} message={errorMessage(users.error, t)} onRetry={() => void users.refetch()} retrying={users.isFetching} />
      ) : view === 'teams' ? (
        <TeamsView users={all} />
      ) : all.length === 0 ? (
        <Card>
          <EmptyState icon={<UsersRound />} title={t('people.empty.title')}>
            {t('people.empty.body')}
          </EmptyState>
        </Card>
      ) : (
        <div className={cn(desktop && 'grid grid-cols-[minmax(0,26rem)_minmax(0,1fr)] items-start gap-6')}>
          <div className="grid min-w-0 gap-3">
            <div className="relative">
              <Search aria-hidden className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-fg-subtle" />
              <Input type="search" value={text} onChange={(e) => setText(e.target.value)} placeholder={t('people.search')} aria-label={t('people.search')} className="pl-8" />
            </div>
            <div className="flex flex-wrap gap-2">
              <Segmented aria-label={t('people.kind')} value={kind} onValueChange={(v) => setKind(v as KindFilter)}>
                <SegmentedItem value="all">{t('people.kinds.all')}</SegmentedItem>
                <SegmentedItem value="human">{t('people.kinds.human')}</SegmentedItem>
                <SegmentedItem value="service">{t('people.kinds.service')}</SegmentedItem>
              </Segmented>
              <Select value={filter} onValueChange={(v) => setFilter(v as PeopleFilter)}>
                <SelectTrigger aria-label={t('people.filter')} className="w-auto min-w-40 flex-1">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {FILTERS.map((f) => (
                    <SelectItem key={f} value={f}>
                      {t(`people.filters.${f}`)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <Card>
              {shown.length === 0 ? (
                <EmptyState compact icon={<Search />} title={t('people.noMatch')} />
              ) : (
                <ul className="divide-y" aria-label={t('people.accounts')}>
                  {shown.map((u) => (
                    <li key={u.username}>
                      <Link
                        to={`/people/${encodeURIComponent(u.username)}`}
                        aria-current={u.username === username ? 'page' : undefined}
                        className={cn('flex min-h-14 items-center gap-3 px-4 py-2.5 hover:bg-surface-2', u.username === username && 'bg-accent-soft/50 hover:bg-accent-soft/50')}
                      >
                        {u.kind === 'service' ? <Bot aria-hidden className="size-4 shrink-0 text-fg-muted" /> : <UserRound aria-hidden className="size-4 shrink-0 text-fg-muted" />}
                        <span className="min-w-0 flex-1">
                          <span className={cn('block truncate font-medium', !u.enabled && 'text-fg-muted line-through')}>{displayName(u)}</span>
                          <span className="block truncate font-mono text-xs text-fg-muted">{u.username}</span>
                          <span className="mt-1 flex flex-wrap gap-1 empty:hidden sm:hidden">
                            <UserBadges user={u} />
                          </span>
                        </span>
                        <span className="hidden flex-wrap justify-end gap-1 sm:flex">
                          <UserBadges user={u} />
                        </span>
                        <ChevronRight aria-hidden className="size-4 shrink-0 text-fg-subtle lg:hidden" />
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </Card>
          </div>
          {desktop && (
            <section aria-label={t('people.detail')} className="min-w-0">
              {selected ? (
                <UserDetail user={selected} onEdit={() => setEditor({ open: true, user: selected, kind: selected.kind })} onDeleted={() => navigate('/people')} />
              ) : (
                <Card>
                  <EmptyState icon={<UserRound />} title={username ? t('people.notFound') : t('people.pick')}>
                    {t('people.pickBody')}
                  </EmptyState>
                </Card>
              )}
            </section>
          )}
        </div>
      )}
      {editorSheet}
    </Page>
  )
}
