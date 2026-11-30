import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { FileText, Plus, ScrollText, Trash2 } from 'lucide-react'
import { useInstructions, useSaveInstructions } from '@/api/queries'
import type { Instructions } from '@/api/schemas'
import { useSession } from '@/app/session'
import { Page, PageHeader } from '@/components/page'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { Input, Textarea } from '@/components/ui/input'
import { Field } from '@/components/ui/label'
import { SkeletonList } from '@/components/ui/skeleton'
import { EmptyState, ErrorState } from '@/components/ui/states'
import { useToast } from '@/components/ui/toast'
import { errorMessage } from '@/lib/errors'
import { cn } from '@/lib/utils'

/** Template paths Graphit clients sync; any other valid `.md` path is accepted too. */
const SUGGESTED_PATHS = [
  'policy/mandates/task-coordinator.md',
  'policy/mandates/ast.md',
  'policy/hooks/project-hook-context.md',
  'skills/ast/entry.md',
  'skills/knowledge/entry.md',
  'roles/scout.md',
  'coordinator/prompt.md',
]

const VALID_PATH = (path: string) =>
  path.endsWith('.md') && !path.startsWith('defaults/') && !/[\\:]/.test(path) && path.split('/').every((part) => part !== '' && part !== '.' && part !== '..')

type Draft = { original: string | null; path: string; markdown: string; enabled: boolean }

/**
 * Agent instructions: organization-wide overrides of the instruction templates every Graphit
 * client on this Broker syncs. Reading needs configuration access; editing needs the admin role.
 */
export function InstructionsPage() {
  const { t } = useTranslation()
  const { isAdmin, session } = useSession()
  const editable = isAdmin || session.permissions.includes('*')
  const doc = useInstructions()
  const save = useSaveInstructions()
  const toast = useToast()
  const uid = useId()
  const [draft, setDraft] = useState<Draft | null>(null)
  const [pending, setPending] = useState<Draft | null>(null)
  const [deleting, setDeleting] = useState(false)

  const templates = doc.data?.templates ?? {}
  const paths = Object.keys(templates).sort()
  const stored = draft?.original ? templates[draft.original] : undefined
  const dirty = !!draft && (draft.original === null || draft.path !== draft.original || draft.markdown !== stored?.markdown)
  const pathError = draft && draft.path && !VALID_PATH(draft.path.trim()) ? t('instructions.errors.path') : draft && draft.path.trim() !== draft.original && templates[draft.path.trim()] ? t('instructions.errors.taken') : null

  const open = (next: Draft) => (dirty ? setPending(next) : setDraft(next))
  const select = (path: string) => open({ original: path, path, markdown: templates[path]!.markdown, enabled: templates[path]!.enabled })
  const create = () => open({ original: null, path: '', markdown: '', enabled: false })

  /** Writes the whole document with this draft applied (`enabled` as given) or removed. */
  const write = (enabled: boolean | 'delete') => {
    if (!draft) return
    const next: Instructions = { templates: { ...templates } }
    if (draft.original) delete next.templates[draft.original]
    const path = draft.path.trim()
    if (enabled !== 'delete') next.templates[path] = { markdown: draft.markdown, enabled }
    save.mutate(next, {
      onSuccess: () => {
        toast({ title: t(enabled === 'delete' ? 'instructions.deleted' : enabled ? 'instructions.activated' : 'instructions.saved'), description: path })
        setDeleting(false)
        setDraft(enabled === 'delete' ? null : { original: path, path, markdown: draft.markdown, enabled })
      },
      onError: (error) => toast({ tone: 'danger', title: t('instructions.failed'), description: errorMessage(error, t) }),
    })
  }

  return (
    <Page wide>
      <PageHeader
        title={t('instructions.title')}
        description={t('instructions.description')}
        actions={
          editable && (
            <Button variant="primary" onClick={create}>
              <Plus />
              {t('instructions.new')}
            </Button>
          )
        }
      />
      <ul className="mb-5 grid max-w-3xl list-disc gap-1 pl-5 text-sm text-fg-muted">
        <li>{t('instructions.how.sync')}</li>
        <li>{t('instructions.how.precedence')}</li>
        <li>{t('instructions.how.secrets')}</li>
        {!editable && <li className="font-medium text-fg">{t('instructions.readOnly')}</li>}
      </ul>
      {doc.isPending ? (
        <Card className="p-4">
          <SkeletonList rows={4} label={t('common.loading')} />
        </Card>
      ) : doc.isError ? (
        <ErrorState title={t('instructions.error')} message={errorMessage(doc.error, t)} onRetry={() => void doc.refetch()} retrying={doc.isFetching} />
      ) : (
        <div className="grid items-start gap-6 lg:grid-cols-[minmax(0,20rem)_minmax(0,1fr)]">
          <Card className="min-w-0">
            {paths.length === 0 ? (
              <EmptyState compact icon={<ScrollText />} title={t('instructions.empty.title')}>
                {t('instructions.empty.body')}
              </EmptyState>
            ) : (
              <ul className="divide-y" aria-label={t('instructions.list')}>
                {paths.map((path) => (
                  <li key={path}>
                    <button
                      type="button"
                      onClick={() => select(path)}
                      aria-current={draft?.original === path ? 'true' : undefined}
                      className={cn('flex min-h-12 w-full items-center gap-2 px-4 py-2 text-left hover:bg-surface-2', draft?.original === path && 'bg-accent-soft/50')}
                    >
                      <FileText aria-hidden className="size-4 shrink-0 text-fg-muted" />
                      <span className="min-w-0 flex-1 truncate font-mono text-sm" title={path}>
                        {path}
                      </span>
                      <Badge tone={templates[path]!.enabled ? 'success' : 'neutral'}>{templates[path]!.enabled ? t('instructions.active') : t('instructions.draft')}</Badge>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </Card>

          <Card className="min-w-0">
            {!draft ? (
              <EmptyState icon={<FileText />} title={t('instructions.pick')}>
                {editable ? t('instructions.pickBody') : t('instructions.pickReadOnly')}
              </EmptyState>
            ) : (
              <CardContent className="grid gap-4">
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="min-w-0 flex-1 truncate font-semibold">{draft.original ?? t('instructions.newTitle')}</h2>
                  {draft.original && <Badge tone={draft.enabled ? 'success' : 'neutral'}>{draft.enabled ? t('instructions.active') : t('instructions.draft')}</Badge>}
                  {dirty && <Badge tone="warning">{t('instructions.unsaved')}</Badge>}
                </div>
                <Field id={`${uid}-path`} label={t('instructions.path')} hint={t('instructions.pathHint')} error={pathError}>
                  <Input
                    id={`${uid}-path`}
                    value={draft.path}
                    onChange={(e) => setDraft({ ...draft, path: e.target.value })}
                    readOnly={!editable}
                    list={`${uid}-paths`}
                    spellCheck={false}
                    className="font-mono"
                    placeholder={SUGGESTED_PATHS[0]}
                    aria-invalid={!!pathError || undefined}
                  />
                  <datalist id={`${uid}-paths`}>
                    {SUGGESTED_PATHS.map((p) => (
                      <option key={p} value={p} />
                    ))}
                  </datalist>
                </Field>
                <Field id={`${uid}-markdown`} label={t('instructions.markdown')} hint={t('instructions.markdownHint')}>
                  <Textarea
                    id={`${uid}-markdown`}
                    value={draft.markdown}
                    onChange={(e) => setDraft({ ...draft, markdown: e.target.value })}
                    readOnly={!editable}
                    rows={14}
                    spellCheck={false}
                    className="font-mono text-sm"
                  />
                </Field>
                {editable && (
                  <div className="flex flex-wrap gap-2">
                    <Button variant="secondary" disabled={!draft.path || !!pathError || save.isPending} onClick={() => write(draft.original ? draft.enabled : false)}>
                      {draft.original ? t('instructions.save') : t('instructions.saveDraft')}
                    </Button>
                    {draft.enabled && draft.original ? (
                      <Button variant="secondary" disabled={!!pathError || save.isPending} onClick={() => write(false)}>
                        {t('instructions.deactivate')}
                      </Button>
                    ) : (
                      <Button variant="primary" disabled={!draft.path || !!pathError || save.isPending} onClick={() => write(true)}>
                        {t('instructions.activate')}
                      </Button>
                    )}
                    {draft.original && (
                      <Button variant="danger-ghost" className="sm:ml-auto" onClick={() => setDeleting(true)}>
                        <Trash2 />
                        {t('instructions.delete')}
                      </Button>
                    )}
                  </div>
                )}
              </CardContent>
            )}
          </Card>
        </div>
      )}
      <ConfirmDialog
        open={deleting}
        onOpenChange={setDeleting}
        title={t('instructions.deleteTitle', { path: draft?.original })}
        confirmLabel={t('instructions.delete')}
        pending={save.isPending}
        onConfirm={() => write('delete')}
        impact={<p>{stored?.enabled ? t('instructions.deleteImpactActive') : t('instructions.deleteImpactDraft')}</p>}
      />
      <ConfirmDialog
        open={!!pending}
        onOpenChange={(o) => !o && setPending(null)}
        title={t('instructions.discardTitle')}
        confirmLabel={t('instructions.discard')}
        onConfirm={() => {
          setDraft(pending)
          setPending(null)
        }}
        impact={<p>{t('instructions.discardImpact')}</p>}
      />
    </Page>
  )
}
