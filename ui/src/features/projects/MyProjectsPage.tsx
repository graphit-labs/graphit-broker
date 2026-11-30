import { useTranslation } from 'react-i18next'
import { Bot, FolderGit2, Globe2, Terminal } from 'lucide-react'
import { useMyProjects, useProjectNames } from '@/api/queries'
import { Page, PageHeader, SectionTitle } from '@/components/page'
import { Card } from '@/components/ui/card'
import { CopyButton } from '@/components/ui/copy-button'
import { Skeleton, SkeletonList } from '@/components/ui/skeleton'
import { EmptyState, ErrorState } from '@/components/ui/states'
import { rightsFromCapabilities } from '@/lib/access'
import { RIGHT_ICON } from '@/lib/right-icons'
import { errorMessage } from '@/lib/errors'

/** Every user: the projects I can reach, what I can do there, and how to connect Graphit. */
export function MyProjectsPage() {
  const { t } = useTranslation()
  const projects = useMyProjects()
  const names = useProjectNames()

  return (
    <Page>
      <PageHeader title={t('projects.title')} description={t('projects.description')} />

      {projects.isError ? (
        <ErrorState title={t('projects.error')} message={errorMessage(projects.error, t)} onRetry={() => void projects.refetch()} retrying={projects.isFetching} />
      ) : (
        <div className="grid gap-8 lg:grid-cols-[minmax(0,1fr)_minmax(0,24rem)] lg:items-start">
          <section aria-labelledby="my-projects" className="order-2 lg:order-1">
            <SectionTitle id="my-projects" count={projects.data?.projects.length}>
              {t('projects.list')}
            </SectionTitle>
            {projects.data?.all_projects && (
              <p className="mb-3 flex items-center gap-2 rounded-lg bg-info-soft px-3 py-2 text-sm">
                <Globe2 aria-hidden className="size-4 shrink-0 text-info" />
                {t('projects.allProjects')}
              </p>
            )}
            {projects.isPending ? (
              <Card className="p-4">
                <SkeletonList rows={4} label={t('common.loading')} />
              </Card>
            ) : projects.data.projects.length === 0 ? (
              <Card>
                <EmptyState icon={<FolderGit2 />} title={t('projects.empty.title')}>
                  {t('projects.empty.body')}
                </EmptyState>
              </Card>
            ) : (
              <ul className="grid gap-3">
                {[...projects.data.projects]
                  .sort((a, b) => (names.data?.get(a.id) ?? a.id).localeCompare(names.data?.get(b.id) ?? b.id))
                  .map((project) => {
                    const rights = rightsFromCapabilities(project.capabilities)
                    const name = names.data?.get(project.id)
                    return (
                      <li key={project.id} id={project.id}>
                        <Card className="p-4">
                          <div className="flex flex-wrap items-start gap-x-3 gap-y-1">
                            <FolderGit2 aria-hidden className="mt-0.5 size-4 shrink-0 text-fg-muted" />
                            <div className="min-w-0 flex-1">
                              {names.isPending ? <Skeleton className="h-5 w-40" /> : <h3 className="font-semibold">{name ?? t('projects.unnamed')}</h3>}
                              <p className="flex min-w-0 items-center gap-1 text-xs text-fg-muted">
                                <span className="truncate font-mono">{project.id}</span>
                                <CopyButton value={project.id} label={t('projects.copyId')} />
                              </p>
                            </div>
                          </div>
                          <ul className="mt-3 flex flex-wrap gap-x-4 gap-y-2" aria-label={t('projects.rightsLabel')}>
                            {rights.map((right) => {
                              const Icon = RIGHT_ICON[right]
                              return (
                                <li key={right} className="inline-flex items-center gap-1.5 text-sm">
                                  <Icon aria-hidden className="size-4 text-success" />
                                  {t(`rights.${right}`)}
                                </li>
                              )
                            })}
                          </ul>
                        </Card>
                      </li>
                    )
                  })}
              </ul>
            )}
          </section>

          <section aria-labelledby="connect" className="order-1 lg:sticky lg:top-5 lg:order-2">
            <SectionTitle id="connect">{t('projects.connect.title')}</SectionTitle>
            <Card className="grid gap-4 p-4">
              <p className="text-sm text-fg-muted">{t('projects.connect.body')}</p>
              {projects.isPending ? (
                <Skeleton className="h-28" />
              ) : (
                <ConnectCommands command={projects.data.provider_command} />
              )}
              <p className="flex gap-2 text-xs text-fg-muted">
                <Bot aria-hidden className="size-3.5 shrink-0" />
                {t('projects.connect.after')}
              </p>
            </Card>
          </section>
        </div>
      )}
    </Page>
  )
}

/** The Broker sends both commands in one string, separated by a blank line. */
function ConnectCommands({ command }: { command: string }) {
  const { t } = useTranslation()
  const parts = command
    .split(/\n\s*\n/)
    .map((part) => part.trim())
    .filter(Boolean)
  return (
    <div className="grid gap-3">
      <ol className="grid gap-3">
        {parts.map((part, i) => (
          <li key={i} className="grid gap-1.5">
            <span className="text-sm font-medium">{t(i === 0 ? 'projects.connect.step1' : 'projects.connect.step2')}</span>
            <div className="flex items-start gap-1 rounded-lg border bg-surface-2 p-2">
              <Terminal aria-hidden className="mt-0.5 size-3.5 shrink-0 text-fg-subtle" />
              <code className="min-w-0 flex-1 text-xs leading-5 [overflow-wrap:anywhere]">{part}</code>
              <CopyButton value={part} label={t('projects.connect.copyOne')} />
            </div>
          </li>
        ))}
      </ol>
      {parts.length > 1 && <CopyButton value={parts.join('\n')} label={t('projects.connect.copyAll')} showLabel variant="secondary" className="justify-self-start" />}
    </div>
  )
}
