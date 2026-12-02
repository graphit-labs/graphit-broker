import { useId, useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertTriangle, Pencil } from 'lucide-react'
import { useUpdateRepository } from '@/api/queries'
import type { Repository, RepositoryOptions, RepositoryUpdate } from '@/api/schemas'
import { SectionTitle } from '@/components/page'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Dialog, DialogBody, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input, Textarea } from '@/components/ui/input'
import { Field } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { errorMessage, fieldError } from '@/lib/errors'

const lines = (text: string) =>
  text
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)

function Patterns({ patterns, empty }: { patterns: string[]; empty: string }) {
  if (patterns.length === 0) return <>{empty}</>
  return (
    <span className="flex flex-wrap gap-1">
      {patterns.map((pattern) => (
        <Badge key={pattern} tone="outline" className="font-mono">
          {pattern}
        </Badge>
      ))}
    </span>
  )
}

const OPTIONS = ['scip', 'submodules', 'partial_clone'] as const satisfies readonly (keyof RepositoryOptions)[]

function OptionRow({ option, on }: { option: (typeof OPTIONS)[number]; on: boolean }) {
  const { t } = useTranslation()
  return (
    <>
      <dt className="text-fg-muted">{t(`repositories.options.${option}`)}</dt>
      <dd>{on ? t('repositories.settings.on') : t('repositories.settings.off')}</dd>
    </>
  )
}

/** The repository's own settings: provider, branch filters, on/off, the provider API base and what workers do beyond parsing. */
export function SettingsPanel({ repository, writable }: { repository: Repository; writable: boolean }) {
  const { t } = useTranslation()
  const [editing, setEditing] = useState(false)
  return (
    <section aria-labelledby="settings">
      <SectionTitle
        id="settings"
        action={
          writable &&
          repository.status !== 'deleting' && (
            <Button size="sm" variant="secondary" onClick={() => setEditing(true)}>
              <Pencil aria-hidden />
              {t('repositories.settings.edit')}
            </Button>
          )
        }
      >
        {t('repositories.settings.title')}
      </SectionTitle>
      <Card className="p-4">
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-sm">
          <dt className="text-fg-muted">{t('repositories.providerLabel')}</dt>
          <dd>{t(`repositories.provider.${repository.provider}`, { defaultValue: repository.provider })}</dd>
          <dt className="text-fg-muted">{t('repositories.settings.indexing')}</dt>
          <dd>{repository.status === 'disabled' || repository.status === 'deleting' ? t('repositories.settings.off') : t('repositories.settings.on')}</dd>
          <dt className="text-fg-muted">{t('repositories.settings.include')}</dt>
          <dd>
            <Patterns patterns={repository.branches.include} empty={t('repositories.settings.allBranches')} />
          </dd>
          <dt className="text-fg-muted">{t('repositories.settings.exclude')}</dt>
          <dd>
            <Patterns patterns={repository.branches.exclude} empty={t('repositories.settings.none')} />
          </dd>
          <dt className="text-fg-muted">{t('repositories.settings.max')}</dt>
          <dd className="tabular">{repository.branches.max}</dd>
          <dt className="text-fg-muted">{t('repositories.apiUrl')}</dt>
          <dd className="truncate font-mono text-xs leading-5">{repository.webhook.api_url_override ?? t('repositories.settings.apiFromHost')}</dd>
          {OPTIONS.map((option) => (
            <OptionRow key={option} option={option} on={repository.options[option]} />
          ))}
        </dl>
      </Card>
      {editing && <EditDialog repository={repository} onClose={() => setEditing(false)} />}
    </section>
  )
}

function EditDialog({ repository, onClose }: { repository: Repository; onClose: () => void }) {
  const { t } = useTranslation()
  const uid = useId()
  const update = useUpdateRepository()
  const [name, setName] = useState(repository.name)
  const [include, setInclude] = useState(repository.branches.include.join('\n'))
  const [exclude, setExclude] = useState(repository.branches.exclude.join('\n'))
  const [max, setMax] = useState(String(repository.branches.max))
  const [enabled, setEnabled] = useState(repository.status !== 'disabled')
  const [apiUrl, setApiUrl] = useState(repository.webhook.api_url_override ?? '')
  const [options, setOptions] = useState<RepositoryOptions>(repository.options)
  const submit = (event: FormEvent) => {
    event.preventDefault()
    // Only what changed: changed branch filters queue a scan.
    const input: RepositoryUpdate = {}
    if (name !== repository.name) input.name = name
    const branches = { include: lines(include), exclude: lines(exclude), max: Number(max) }
    if (JSON.stringify(branches) !== JSON.stringify(repository.branches)) input.branches = branches
    if (enabled !== (repository.status !== 'disabled')) input.enabled = enabled
    if (apiUrl.trim() !== (repository.webhook.api_url_override ?? '')) input.api_url = apiUrl.trim()
    if (OPTIONS.some((option) => options[option] !== repository.options[option])) input.options = options
    if (Object.keys(input).length === 0) return onClose()
    update.mutate({ id: repository.id, input }, { onSuccess: onClose })
  }
  const error = (field: string) => fieldError(update.error, field, t)
  const onField = ['name', 'branches', 'api_url'].some((field) => error(field))
  return (
    <Dialog open onOpenChange={(open) => !open && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t('repositories.settings.editTitle', { name: repository.name })}</DialogTitle>
          <DialogDescription>{t('repositories.settings.editBody')}</DialogDescription>
        </DialogHeader>
        <form onSubmit={submit}>
          <DialogBody className="grid gap-4">
            <Field id={`${uid}-name`} label={t('repositories.name')} error={error('name')}>
              <Input id={`${uid}-name`} value={name} onChange={(e) => setName(e.target.value)} required />
            </Field>
            <Field id={`${uid}-include`} label={t('repositories.settings.include')} hint={t('repositories.settings.includeHint')} error={error('branches')}>
              <Textarea
                id={`${uid}-include`}
                value={include}
                onChange={(e) => setInclude(e.target.value)}
                rows={3}
                className="font-mono text-sm"
                spellCheck={false}
                placeholder={'main\nrelease/*'}
              />
            </Field>
            <Field id={`${uid}-exclude`} label={t('repositories.settings.exclude')} hint={t('repositories.settings.excludeHint')}>
              <Textarea
                id={`${uid}-exclude`}
                value={exclude}
                onChange={(e) => setExclude(e.target.value)}
                rows={2}
                className="font-mono text-sm"
                spellCheck={false}
                placeholder="dependabot/**"
              />
            </Field>
            <Field id={`${uid}-max`} label={t('repositories.settings.max')} hint={t('repositories.settings.maxHint')}>
              <Input id={`${uid}-max`} type="number" min={1} value={max} onChange={(e) => setMax(e.target.value)} className="w-28" required />
            </Field>
            <Field id={`${uid}-api-url`} label={t('repositories.apiUrl')} hint={t('repositories.settings.apiUrlHint')} error={error('api_url')}>
              <Input
                id={`${uid}-api-url`}
                value={apiUrl}
                onChange={(e) => setApiUrl(e.target.value)}
                className="font-mono"
                spellCheck={false}
                placeholder="https://gitlab.example.com/api/v4"
              />
            </Field>
            {OPTIONS.map((option) => (
              <label key={option} className="flex items-start gap-3 rounded-lg border p-3">
                <Switch
                  checked={options[option]}
                  onCheckedChange={(on) => setOptions((current) => ({ ...current, [option]: on }))}
                  className="mt-0.5"
                  aria-describedby={`${uid}-${option}-help`}
                />
                <span>
                  <span className="block font-medium">{t(`repositories.options.${option}`)}</span>
                  <span id={`${uid}-${option}-help`} className="block text-sm text-fg-muted">
                    {t(`repositories.options.${option}Help`)}
                  </span>
                </span>
              </label>
            ))}
            <label className="flex items-start gap-3 rounded-lg border p-3">
              <Switch checked={enabled} onCheckedChange={setEnabled} className="mt-0.5" aria-describedby={`${uid}-enabled-help`} />
              <span>
                <span className="block font-medium">{t('repositories.settings.enabled')}</span>
                <span id={`${uid}-enabled-help`} className="block text-sm text-fg-muted">
                  {t('repositories.settings.enabledHelp')}
                </span>
              </span>
            </label>
            {update.isError && !onField && (
              <p role="alert" className="flex gap-2 text-sm text-danger">
                <AlertTriangle aria-hidden className="mt-0.5 size-4 shrink-0" />
                {errorMessage(update.error, t)}
              </p>
            )}
          </DialogBody>
          <DialogFooter>
            <Button variant="secondary" onClick={onClose}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" variant="primary" disabled={update.isPending}>
              {t('repositories.settings.save')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
