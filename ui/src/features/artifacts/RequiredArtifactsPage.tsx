import { useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowDown, ArrowUp, PackageCheck, Plus, Trash2 } from 'lucide-react'
import { useRequiredArtifacts, useSaveRequiredArtifacts } from '@/api/queries'
import { ARTIFACT_TYPES, type ArtifactType, type RequiredArtifact } from '@/api/schemas'
import { useSession } from '@/app/session'
import { Page, PageHeader } from '@/components/page'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { SkeletonList } from '@/components/ui/skeleton'
import { EmptyState, ErrorState } from '@/components/ui/states'
import { Checkbox, Switch } from '@/components/ui/switch'
import { useToast } from '@/components/ui/toast'
import { errorMessage } from '@/lib/errors'
import { cn } from '@/lib/utils'
import { hasProblems, MAX_ENTRIES, problems, type RowProblems } from './validate'

/** A table row: the stored entry plus a key that survives reordering. */
type Row = RequiredArtifact & { key: number }

const strip = (rows: Row[]): RequiredArtifact[] => rows.map(({ key: _key, ...entry }) => entry)

/**
 * Required artifacts: Hub artifacts every Graphit client on this Broker installs and keeps in
 * each project on every init and sync. Reading needs configuration access; editing needs the
 * admin role.
 */
export function RequiredArtifactsPage() {
  const { t } = useTranslation()
  const { isAdmin, session } = useSession()
  const editable = isAdmin || session.permissions.includes('*')
  const doc = useRequiredArtifacts()
  const save = useSaveRequiredArtifacts()
  const toast = useToast()
  const next = useRef(0)
  const keyed = (entry: RequiredArtifact): Row => ({ ...entry, key: next.current++ })
  // Null while the table shows the stored document unchanged.
  const [draft, setDraft] = useState<Row[] | null>(null)
  const stored = useMemo(() => doc.data?.artifacts ?? [], [doc.data])
  // Stored rows take negative keys, added rows non-negative ones: keys never collide.
  const rows = useMemo(() => draft ?? stored.map((entry, i) => ({ ...entry, key: -1 - i })), [draft, stored])
  const dirty = draft !== null && JSON.stringify(strip(draft)) !== JSON.stringify(stored)
  const found = problems(strip(rows))
  const invalid = found.some(hasProblems)

  const edit = (index: number, change: Partial<RequiredArtifact>) => setDraft(rows.map((row, i) => (i === index ? { ...row, ...change } : row)))
  const move = (index: number, by: -1 | 1) => {
    const moved = [...rows]
    const [row] = moved.splice(index, 1)
    moved.splice(index + by, 0, row!)
    setDraft(moved)
  }
  const remove = (index: number) => setDraft(rows.filter((_, i) => i !== index))
  const add = () => setDraft([...rows, keyed({ producer: '', artifact_type: 'skill', id: '', version: 'latest', exact: false, enabled: true })])

  const write = () =>
    save.mutate(
      { artifacts: strip(rows) },
      {
        onSuccess: () => {
          setDraft(null)
          toast({ title: t('requiredArtifacts.saved') })
        },
        onError: (error) => toast({ tone: 'danger', title: t('requiredArtifacts.failed'), description: errorMessage(error, t) }),
      },
    )

  const label = (field: string, row: number) => t('requiredArtifacts.cell', { field: t(`requiredArtifacts.columns.${field}`), row: row + 1 })
  const message = (row: RowProblems) =>
    [row.producer, row.id, row.version].filter(Boolean).map((key) => t(`requiredArtifacts.errors.${key}`)).concat(row.duplicate ? [t('requiredArtifacts.errors.duplicate')] : [])

  return (
    <Page wide>
      <PageHeader
        title={t('requiredArtifacts.title')}
        description={t('requiredArtifacts.description')}
        actions={
          editable && (
            <>
              {dirty && <Badge tone="warning">{t('requiredArtifacts.unsaved')}</Badge>}
              <Button variant="secondary" onClick={add} disabled={!doc.data || rows.length >= MAX_ENTRIES}>
                <Plus />
                {t('requiredArtifacts.add')}
              </Button>
              {dirty && (
                <Button variant="ghost" onClick={() => setDraft(null)} disabled={save.isPending}>
                  {t('requiredArtifacts.discard')}
                </Button>
              )}
              <Button variant="primary" onClick={write} disabled={!dirty || invalid || save.isPending}>
                {t('requiredArtifacts.save')}
              </Button>
            </>
          )
        }
      />
      <ul className="mb-5 grid max-w-3xl list-disc gap-1 pl-5 text-sm text-fg-muted">
        <li>{t('requiredArtifacts.how.sync')}</li>
        <li>{t('requiredArtifacts.how.version')}</li>
        <li>{t('requiredArtifacts.how.disabled')}</li>
        {!editable && <li className="font-medium text-fg">{t('requiredArtifacts.readOnly')}</li>}
      </ul>
      {doc.isPending ? (
        <Card className="p-4">
          <SkeletonList rows={4} label={t('common.loading')} />
        </Card>
      ) : doc.isError ? (
        <ErrorState title={t('requiredArtifacts.error')} message={errorMessage(doc.error, t)} onRetry={() => void doc.refetch()} retrying={doc.isFetching} />
      ) : rows.length === 0 ? (
        <Card>
          <EmptyState icon={<PackageCheck />} title={t('requiredArtifacts.empty.title')}>
            {t('requiredArtifacts.empty.body')}
          </EmptyState>
        </Card>
      ) : (
        <Card className="min-w-0 overflow-x-auto">
          <table className="w-full min-w-[56rem] text-sm" aria-label={t('requiredArtifacts.list')}>
            <thead className="text-left text-xs uppercase tracking-wide text-fg-muted">
              <tr>
                <th className="px-3 py-2 font-medium">{t('requiredArtifacts.columns.producer')}</th>
                <th className="px-3 py-2 font-medium">{t('requiredArtifacts.columns.type')}</th>
                <th className="px-3 py-2 font-medium">{t('requiredArtifacts.columns.id')}</th>
                <th className="px-3 py-2 font-medium">{t('requiredArtifacts.columns.version')}</th>
                <th className="px-3 py-2 text-center font-medium">{t('requiredArtifacts.columns.exact')}</th>
                <th className="px-3 py-2 text-center font-medium">{t('requiredArtifacts.columns.enabled')}</th>
                {editable && (
                  <th className="px-3 py-2">
                    <span className="sr-only">{t('requiredArtifacts.columns.actions')}</span>
                  </th>
                )}
              </tr>
            </thead>
            <tbody>
              {rows.map((row, i) => {
                const errors = message(found[i]!)
                const errorId = `required-artifact-${row.key}-error`
                const described = errors.length ? errorId : undefined
                return [
                  <tr key={row.key} className={cn('border-t align-top', !row.enabled && 'text-fg-muted')}>
                    <td className="px-3 py-2">
                      <Input
                        value={row.producer}
                        onChange={(e) => edit(i, { producer: e.target.value.trim() })}
                        readOnly={!editable}
                        spellCheck={false}
                        autoComplete="off"
                        className="font-mono"
                        placeholder="01J…"
                        aria-label={label('producer', i)}
                        aria-invalid={!!found[i]!.producer || undefined}
                        aria-describedby={described}
                      />
                    </td>
                    <td className="w-36 px-3 py-2">
                      <Select value={row.artifact_type} onValueChange={(value) => edit(i, { artifact_type: value as ArtifactType })} disabled={!editable}>
                        <SelectTrigger aria-label={label('type', i)}>
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {ARTIFACT_TYPES.map((type) => (
                            <SelectItem key={type} value={type}>
                              {type}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    </td>
                    <td className="px-3 py-2">
                      <Input
                        value={row.id}
                        onChange={(e) => edit(i, { id: e.target.value })}
                        readOnly={!editable}
                        spellCheck={false}
                        autoComplete="off"
                        className="font-mono"
                        aria-label={label('id', i)}
                        aria-invalid={!!found[i]!.id || !!found[i]!.duplicate || undefined}
                        aria-describedby={described}
                      />
                    </td>
                    <td className="w-36 px-3 py-2">
                      <Input
                        value={row.version}
                        onChange={(e) => edit(i, { version: e.target.value.trim() })}
                        readOnly={!editable}
                        spellCheck={false}
                        autoComplete="off"
                        className="font-mono"
                        aria-label={label('version', i)}
                        aria-invalid={!!found[i]!.version || undefined}
                        aria-describedby={described}
                      />
                    </td>
                    <td className="px-3 py-2 text-center align-middle">
                      <Checkbox checked={row.exact} onCheckedChange={(checked) => edit(i, { exact: checked === true })} disabled={!editable} aria-label={label('exact', i)} />
                    </td>
                    <td className="px-3 py-2 text-center align-middle">
                      <Switch checked={row.enabled} onCheckedChange={(enabled) => edit(i, { enabled })} disabled={!editable} aria-label={label('enabled', i)} />
                    </td>
                    {editable && (
                      <td className="px-3 py-2">
                        <div className="flex justify-end gap-1">
                          <Button size="icon-sm" variant="ghost" onClick={() => move(i, -1)} disabled={i === 0} aria-label={t('requiredArtifacts.up', { row: i + 1 })}>
                            <ArrowUp />
                          </Button>
                          <Button size="icon-sm" variant="ghost" onClick={() => move(i, 1)} disabled={i === rows.length - 1} aria-label={t('requiredArtifacts.down', { row: i + 1 })}>
                            <ArrowDown />
                          </Button>
                          <Button size="icon-sm" variant="danger-ghost" onClick={() => remove(i)} aria-label={t('requiredArtifacts.remove', { row: i + 1 })}>
                            <Trash2 />
                          </Button>
                        </div>
                      </td>
                    )}
                  </tr>,
                  errors.length > 0 && (
                    <tr key={`${row.key}-error`}>
                      <td colSpan={editable ? 7 : 6} className="px-3 pb-2">
                        <p id={errorId} role="alert" className="text-sm text-danger">
                          {errors.join(' ')}
                        </p>
                      </td>
                    </tr>
                  ),
                ]
              })}
            </tbody>
          </table>
        </Card>
      )}
    </Page>
  )
}
