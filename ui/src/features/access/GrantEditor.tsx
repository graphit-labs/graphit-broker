import { useId, useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { Collapsible } from 'radix-ui'
import { AlertTriangle, Check, ChevronRight, ChevronsUpDown } from 'lucide-react'
import { useSaveGrant } from '@/api/queries'
import type { GrantRule, LocalUser, ProjectRef } from '@/api/schemas'
import { Button } from '@/components/ui/button'
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from '@/components/ui/command'
import { Sheet } from '@/components/ui/dialog'
import { Input, Textarea } from '@/components/ui/input'
import { Field, Label } from '@/components/ui/label'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { Segmented, SegmentedItem } from '@/components/ui/segmented'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Checkbox, Switch } from '@/components/ui/switch'
import { useToast } from '@/components/ui/toast'
import { AI_CAPS, CAPABILITY_GROUPS, detectPreset, GRANT_ID, grantId, presetGrant, S3_OPS, type PresetId } from '@/lib/access'
import { errorMessage, fieldError, isFieldError } from '@/lib/errors'
import { useIsMobile } from '@/lib/use-media'
import { cn } from '@/lib/utils'
import { knownTeams, useAudienceLabel } from './audience'
import { ProjectPicker } from './ProjectPicker'

type Draft = {
  access: GrantRule['access']
  principal: string
  projects: string[]
  capabilities: string[]
  s3_operations: string[]
  s3_prefixes: string
  s3_route: string
  name: string
  id: string
  nameTouched: boolean
}

const OTHER_AUDIENCES: GrantRule['access'][] = ['organization', 'subject', 'authenticated', 'global']

function fromRule(rule: GrantRule | undefined): Draft {
  if (!rule) {
    const preset = presetGrant('contribute', false)
    return { access: 'team', principal: '', projects: [], ...preset, s3_prefixes: '', s3_route: '', name: '', id: '', nameTouched: false }
  }
  return {
    access: rule.access,
    principal: rule.principal ?? '',
    projects: rule.projects?.length ? rule.projects : ['*'],
    capabilities: rule.capabilities,
    s3_operations: rule.s3_operations ?? [],
    s3_prefixes: (rule.s3_prefixes ?? []).join('\n'),
    s3_route: rule.s3_route ?? '',
    name: rule.name,
    id: rule.id,
    nameTouched: true,
  }
}

/** Create or edit one grant: who, which projects, what level, AI, and raw details under Advanced. */
export function GrantEditor({
  open,
  onOpenChange,
  rule,
  rules,
  users,
  projects,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  rule?: GrantRule
  rules: GrantRule[]
  users: LocalUser[]
  projects: ProjectRef[]
}) {
  const { t } = useTranslation()
  const mobile = useIsMobile()
  return (
    <Sheet
      open={open}
      onOpenChange={onOpenChange}
      mobile={mobile}
      title={rule ? t('editor.editTitle') : t('editor.newTitle')}
      description={t('editor.description')}
    >
      {open && <EditorForm key={rule?.id ?? 'new'} rule={rule} rules={rules} users={users} projects={projects} onDone={() => onOpenChange(false)} />}
    </Sheet>
  )
}

function EditorForm({
  rule,
  rules,
  users,
  projects,
  onDone,
}: {
  rule?: GrantRule
  rules: GrantRule[]
  users: LocalUser[]
  projects: ProjectRef[]
  onDone: () => void
}) {
  const { t } = useTranslation()
  const uid = useId()
  const save = useSaveGrant()
  const toast = useToast()
  const audienceLabel = useAudienceLabel()
  const [draft, setDraft] = useState<Draft>(() => fromRule(rule))
  const [submitted, setSubmitted] = useState(false)
  const creating = !rule

  const detected = detectPreset({
    capabilities: draft.capabilities,
    s3_operations: draft.s3_operations,
    s3_prefixes: draft.s3_prefixes.split('\n').filter(Boolean),
    s3_route: draft.s3_route || undefined,
  })
  const ai = AI_CAPS.every((c) => draft.capabilities.includes(c))
  const needsPrincipal = ['user', 'team', 'organization', 'subject'].includes(draft.access)
  const presetName = t(`presets.${detected.preset}.name`)
  const autoName = needsPrincipal && !draft.principal ? '' : `${audienceLabel({ access: draft.access, principal: draft.principal }, users)} · ${presetName}${ai && detected.preset !== 'ai-only' ? ' + AI' : ''}`
  const name = draft.nameTouched ? draft.name : autoName
  const taken = rules.map((r) => r.id).filter((id) => id !== rule?.id)
  const id = creating ? (draft.id || grantId(name, taken)) : draft.id

  const errors = {
    principal: needsPrincipal && !draft.principal.trim() ? t(`editor.errors.principal.${draft.access}`) : null,
    projects: draft.projects.length === 0 && detected.preset !== 'ai-only' ? t('editor.errors.projects') : null,
    capabilities: draft.capabilities.length === 0 ? t('editor.errors.capabilities') : null,
    name: !name.trim() ? t('editor.errors.name') : null,
    id: !GRANT_ID.test(id) ? t('editor.errors.id') : creating && taken.includes(id) ? t('editor.errors.idTaken') : null,
  }
  // Local checks first; then whatever the Broker refused, next to the field it names.
  const server = (field: string) => fieldError(save.error, field, t)
  const show = (key: keyof typeof errors) => (submitted ? errors[key] : null) ?? server(key)
  const [advancedOpen, setAdvancedOpen] = useState(detected.preset === 'custom')
  const advancedError = ['id', 's3_operations', 's3_prefixes', 's3_route'].some((f) => server(f)) || (submitted && !!errors.id)

  const set = (patch: Partial<Draft>) => {
    // A refusal describes the old values; editing clears it until the next save.
    if (save.isError) save.reset()
    setDraft((d) => ({ ...d, ...patch }))
  }
  const choosePreset = (preset: PresetId) => set(presetGrant(preset, ai))
  const toggleAi = (on: boolean) =>
    set({ capabilities: on ? [...new Set([...draft.capabilities, ...AI_CAPS])].sort() : draft.capabilities.filter((c) => !AI_CAPS.includes(c)) })
  const toggleCap = (cap: string, on: boolean) =>
    set({ capabilities: on ? [...new Set([...draft.capabilities, cap])].sort() : draft.capabilities.filter((c) => c !== cap) })
  const toggleOp = (op: string, on: boolean) =>
    set({ s3_operations: on ? [...new Set([...draft.s3_operations, op])] : draft.s3_operations.filter((o) => o !== op) })

  const submit = (event: FormEvent) => {
    event.preventDefault()
    setSubmitted(true)
    if (Object.values(errors).some(Boolean)) return
    const body = {
      id,
      name: name.trim(),
      access: draft.access,
      ...(needsPrincipal ? { principal: draft.principal.trim() } : {}),
      capabilities: draft.capabilities,
      projects: draft.projects.includes('*') ? ['*'] : draft.projects,
      s3_operations: draft.s3_operations,
      s3_prefixes: draft.s3_prefixes.split('\n').map((s) => s.trim()).filter(Boolean),
      ...(draft.s3_route.trim() ? { s3_route: draft.s3_route.trim() } : {}),
    }
    save.mutate(
      { rule: body, create: creating },
      {
        onSuccess: () => {
          toast({ title: creating ? t('editor.created') : t('editor.saved'), description: body.name })
          onDone()
        },
      },
    )
  }

  const audienceKind = draft.access === 'user' || draft.access === 'team' ? draft.access : 'other'
  const people = users.filter((u) => u.enabled)
  const teams = knownTeams(users, rules)

  return (
    <form onSubmit={submit} noValidate className="flex min-h-0 flex-1 flex-col">
      <div className="grid min-h-0 flex-1 content-start gap-6 overflow-y-auto px-5 py-4 scrollbar-thin">
        {/* 1. Who */}
        <fieldset className="grid gap-2">
          <legend className="mb-2 text-sm font-semibold">{t('editor.who')}</legend>
          <Segmented
            aria-label={t('editor.audienceKind')}
            value={audienceKind}
            onValueChange={(v) => set({ access: v === 'other' ? 'authenticated' : (v as GrantRule['access']), principal: '' })}
            className="w-full sm:w-auto"
          >
            <SegmentedItem value="user" className="flex-1">{t('editor.person')}</SegmentedItem>
            <SegmentedItem value="team" className="flex-1">{t('editor.team')}</SegmentedItem>
            <SegmentedItem value="other" className="flex-1">{t('editor.otherAudience')}</SegmentedItem>
          </Segmented>
          {audienceKind === 'other' && (
            <div className="grid gap-1.5">
              <Label htmlFor={`${uid}-access`}>{t('editor.audience')}</Label>
              <Select value={draft.access} onValueChange={(v) => set({ access: v as GrantRule['access'], principal: '' })}>
                <SelectTrigger id={`${uid}-access`}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {OTHER_AUDIENCES.map((a) => (
                    <SelectItem key={a} value={a}>
                      {t(`editor.audiences.${a}`)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <p className="text-xs text-fg-muted">{t(`editor.audienceHelp.${draft.access}`, { defaultValue: '' })}</p>
              {server('access') && (
                <p role="alert" className="text-sm text-danger">
                  {server('access')}
                </p>
              )}
            </div>
          )}
          {needsPrincipal && (
            <Field id={`${uid}-principal`} label={t(`editor.principal.${draft.access}`)} error={show('principal')}>
              {draft.access === 'user' || draft.access === 'team' ? (
                <PrincipalPicker
                  id={`${uid}-principal`}
                  value={draft.principal}
                  onChange={(principal) => set({ principal })}
                  invalid={!!show('principal')}
                  options={
                    draft.access === 'user'
                      ? people.map((u) => ({ value: u.username, label: u.name ?? u.username, hint: u.kind === 'service' ? t('editor.service') : u.username }))
                      : teams.map((team) => ({ value: team, label: team, hint: t('editor.members', { count: users.filter((u) => u.teams?.includes(team)).length }) }))
                  }
                  placeholder={draft.access === 'user' ? t('editor.pickPerson') : t('editor.pickTeam')}
                />
              ) : (
                <Input
                  id={`${uid}-principal`}
                  value={draft.principal}
                  onChange={(e) => set({ principal: e.target.value })}
                  className={draft.access === 'subject' ? 'font-mono' : undefined}
                  placeholder={draft.access === 'subject' ? 'issuer|subject' : ''}
                  aria-invalid={!!show('principal') || undefined}
                />
              )}
            </Field>
          )}
        </fieldset>

        {/* 2. Where */}
        <Field id={`${uid}-projects`} label={t('editor.where')} error={show('projects')}>
          <ProjectPicker id={`${uid}-projects`} value={draft.projects} onChange={(projects) => set({ projects })} projects={projects} invalid={!!show('projects')} />
        </Field>

        {/* 3. What */}
        <fieldset className="grid gap-2">
          <legend className="mb-2 text-sm font-semibold">{t('editor.what')}</legend>
          <div role="radiogroup" aria-label={t('editor.what')} className="grid gap-2">
            {(['read', 'contribute', 'maintain'] as PresetId[]).map((preset) => {
              const selected = detected.preset === preset
              return (
                <button
                  key={preset}
                  type="button"
                  role="radio"
                  aria-checked={selected}
                  onClick={() => choosePreset(preset)}
                  className={cn(
                    'flex items-start gap-3 rounded-lg border p-3 text-left transition-colors hover:border-border-strong',
                    selected && 'border-accent bg-accent-soft/50 hover:border-accent',
                  )}
                >
                  <span
                    aria-hidden
                    className={cn('mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-full border border-border-input', selected && 'border-accent bg-accent text-accent-fg')}
                  >
                    {selected && <Check className="size-3" strokeWidth={3} />}
                  </span>
                  <span className="min-w-0">
                    <span className="block font-medium">{t(`presets.${preset}.name`)}</span>
                    <span className="block text-sm text-fg-muted">{t(`presets.${preset}.body`)}</span>
                  </span>
                </button>
              )
            })}
          </div>
          {(detected.preset === 'custom' || detected.preset === 'ai-only') && (
            <p className="flex items-start gap-2 rounded-md bg-info-soft px-3 py-2 text-sm">
              <AlertTriangle aria-hidden className="mt-0.5 size-4 shrink-0 text-info" />
              {t(`presets.${detected.preset}.body`)}
            </p>
          )}
          <label className="mt-2 flex items-start gap-3 rounded-lg border p-3">
            <Switch checked={ai} onCheckedChange={toggleAi} className="mt-0.5" aria-describedby={`${uid}-ai-help`} />
            <span>
              <span className="block font-medium">{t('editor.ai')}</span>
              <span id={`${uid}-ai-help`} className="block text-sm text-fg-muted">
                {t('editor.aiHelp')}
              </span>
            </span>
          </label>
          {show('capabilities') && (
            <p role="alert" className="text-sm text-danger">
              {show('capabilities')}
            </p>
          )}
        </fieldset>

        <Field id={`${uid}-name`} label={t('editor.name')} hint={t('editor.nameHint')} error={show('name')}>
          <Input
            id={`${uid}-name`}
            value={name}
            onChange={(e) => set({ name: e.target.value, nameTouched: true })}
            maxLength={256}
            aria-invalid={!!show('name') || undefined}
          />
        </Field>

        {/* Advanced: raw capabilities and storage details */}
        <Collapsible.Root open={advancedOpen || advancedError} onOpenChange={setAdvancedOpen}>
          <Collapsible.Trigger className="group flex items-center gap-1.5 text-sm font-semibold text-fg-muted hover:text-fg">
            <ChevronRight aria-hidden className="size-4 transition-transform group-data-[state=open]:rotate-90" />
            {t('editor.advanced')}
          </Collapsible.Trigger>
          <Collapsible.Content className="mt-3 grid gap-5 rounded-lg border bg-bg p-4">
            <Field id={`${uid}-id`} label={t('editor.id')} hint={creating ? t('editor.idHint') : t('editor.idFixed')} error={show('id')}>
              <Input
                id={`${uid}-id`}
                value={id}
                onChange={(e) => set({ id: e.target.value })}
                readOnly={!creating}
                className="font-mono"
                aria-invalid={!!show('id') || undefined}
              />
            </Field>
            <fieldset className="grid gap-3">
              <legend className="mb-1 text-sm font-medium">{t('editor.capabilities')}</legend>
              {CAPABILITY_GROUPS.map((group) => (
                <div key={group.id} className="grid gap-1.5">
                  <span className="text-xs font-medium text-fg-muted">{t(`capGroups.${group.id}`)}</span>
                  <div className="flex flex-wrap gap-x-4 gap-y-2">
                    {group.caps.map((cap) => (
                      <label key={cap} className="inline-flex items-center gap-2 font-mono text-sm">
                        <Checkbox checked={draft.capabilities.includes(cap)} onCheckedChange={(on) => toggleCap(cap, on === true)} />
                        {cap}
                      </label>
                    ))}
                  </div>
                </div>
              ))}
              {draft.capabilities.filter((c) => !CAPABILITY_GROUPS.some((g) => g.caps.includes(c))).length > 0 && (
                <p className="text-sm text-fg-muted">
                  {t('editor.otherCaps')}{' '}
                  <span className="font-mono">{draft.capabilities.filter((c) => !CAPABILITY_GROUPS.some((g) => g.caps.includes(c))).join(', ')}</span>
                </p>
              )}
            </fieldset>
            <fieldset className="grid gap-1.5" aria-invalid={!!server('s3_operations') || undefined}>
              <legend className="mb-1 text-sm font-medium">{t('editor.storageOps')}</legend>
              <div className="flex flex-wrap gap-x-4 gap-y-2">
                {S3_OPS.map((op) => (
                  <label key={op} className="inline-flex items-center gap-2 text-sm">
                    <Checkbox checked={draft.s3_operations.includes(op)} onCheckedChange={(on) => toggleOp(op, on === true)} />
                    {t(`ops.${op}`)}
                  </label>
                ))}
              </div>
              {server('s3_operations') ? (
                <p role="alert" className="text-sm text-danger">
                  {server('s3_operations')}
                </p>
              ) : (
                <p className="text-xs text-fg-muted">{t('editor.storageOpsHint')}</p>
              )}
            </fieldset>
            <Field id={`${uid}-prefixes`} label={t('editor.prefixes')} hint={t('editor.prefixesHint')} error={server('s3_prefixes')}>
              <Textarea
                id={`${uid}-prefixes`}
                value={draft.s3_prefixes}
                onChange={(e) => set({ s3_prefixes: e.target.value })}
                rows={2}
                className="font-mono text-sm"
                placeholder="v1/projects/{project}/hub"
                aria-invalid={!!server('s3_prefixes') || undefined}
                aria-describedby={server('s3_prefixes') ? `${uid}-prefixes-error` : `${uid}-prefixes-hint`}
              />
            </Field>
            <Field id={`${uid}-route`} label={t('editor.route')} hint={t('editor.routeHint')} error={server('s3_route')}>
              <Input
                id={`${uid}-route`}
                value={draft.s3_route}
                onChange={(e) => set({ s3_route: e.target.value })}
                className="font-mono"
                aria-invalid={!!server('s3_route') || undefined}
                aria-describedby={server('s3_route') ? `${uid}-route-error` : `${uid}-route-hint`}
              />
            </Field>
          </Collapsible.Content>
        </Collapsible.Root>
      </div>

      <div className="grid gap-3 border-t bg-surface px-5 py-3">
        {save.isError && (
          <div role="alert" className="flex gap-2.5 rounded-lg bg-danger-soft p-3 text-sm">
            <AlertTriangle aria-hidden className="mt-0.5 size-4 shrink-0 text-danger" />
            <div>
              <p className="font-medium">{t('editor.refused')}</p>
              <p className="text-fg-muted">{isFieldError(save.error) ? t('editor.fixErrors') : errorMessage(save.error, t)}</p>
            </div>
          </div>
        )}
        {submitted && Object.values(errors).some(Boolean) && (
          <p role="alert" className="text-sm text-danger">
            {t('editor.fixErrors')}
          </p>
        )}
        <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
          <Button variant="secondary" onClick={onDone}>
            {t('common.cancel')}
          </Button>
          <Button type="submit" variant="primary" disabled={save.isPending}>
            {creating ? t('editor.create') : t('editor.save')}
          </Button>
        </div>
      </div>
    </form>
  )
}

/** Pick from known people or teams, or type a name the console doesn't know (e.g. SSO users). */
function PrincipalPicker({
  id,
  value,
  onChange,
  options,
  placeholder,
  invalid,
}: {
  id: string
  value: string
  onChange: (value: string) => void
  options: Array<{ value: string; label: string; hint?: string }>
  placeholder: string
  invalid: boolean
}) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const [search, setSearch] = useState('')
  const selected = options.find((o) => o.value === value)
  const typed = search.trim()
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger
        id={id}
        aria-invalid={invalid || undefined}
        className="flex h-8 w-full items-center gap-2 rounded-md border border-border-input bg-surface px-2.5 text-left text-base shadow-sm hover:border-fg-subtle aria-invalid:border-danger pointer-coarse:h-11"
      >
        <span className={cn('min-w-0 flex-1 truncate', !value && 'text-fg-subtle')}>{selected?.label ?? (value || placeholder)}</span>
        <ChevronsUpDown aria-hidden className="size-4 shrink-0 text-fg-muted" />
      </PopoverTrigger>
      <PopoverContent className="w-[var(--radix-popover-trigger-width)] min-w-64 p-0">
        <Command>
          <CommandInput value={search} onValueChange={setSearch} placeholder={placeholder} aria-label={placeholder} />
          <CommandList>
            <CommandEmpty>{t('editor.noMatch')}</CommandEmpty>
            <CommandGroup>
              {options.map((o) => (
                <CommandItem
                  key={o.value}
                  value={`${o.label} ${o.value}`}
                  onSelect={() => {
                    onChange(o.value)
                    setOpen(false)
                  }}
                >
                  <Check aria-hidden className={cn(o.value === value ? '!text-accent' : 'invisible')} />
                  <span className="truncate">{o.label}</span>
                  {o.hint && <span className="ml-auto truncate text-xs text-fg-muted">{o.hint}</span>}
                </CommandItem>
              ))}
              {typed && !options.some((o) => o.value === typed) && (
                <CommandItem
                  value={`use ${typed}`}
                  keywords={[typed]}
                  onSelect={() => {
                    onChange(typed)
                    setOpen(false)
                  }}
                >
                  <span className="invisible size-4" />
                  {t('editor.useTyped', { value: typed })}
                </CommandItem>
              )}
            </CommandGroup>
          </CommandList>
        </Command>
      </PopoverContent>
    </Popover>
  )
}
