import type { ProjectRef } from '@/api/schemas'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, ChevronsUpDown, Globe2, X } from 'lucide-react'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList, CommandSeparator } from '@/components/ui/command'
import { cn } from '@/lib/utils'

/** Multi-select of projects by name. `["*"]` means every project. */
export function ProjectPicker({
  id,
  value,
  onChange,
  projects,
  invalid,
}: {
  id: string
  value: string[]
  onChange: (value: string[]) => void
  projects: ProjectRef[]
  invalid?: boolean
}) {
  const { t } = useTranslation()
  const [open, setOpen] = useState(false)
  const all = value.includes('*')
  const name = (pid: string) => projects.find((p) => p.id === pid)?.name ?? pid
  const toggle = (pid: string) => onChange(value.includes(pid) ? value.filter((v) => v !== pid) : [...value.filter((v) => v !== '*'), pid])

  return (
    <div className="grid gap-2">
      <Popover open={open} onOpenChange={setOpen}>
        <PopoverTrigger
          id={id}
          aria-invalid={invalid || undefined}
          className={cn(
            'flex min-h-8 w-full items-center gap-2 rounded-md border border-border-input bg-surface px-2.5 text-left text-base shadow-sm hover:border-fg-subtle pointer-coarse:min-h-11',
            'aria-invalid:border-danger',
          )}
        >
          <span className={cn('min-w-0 flex-1 truncate', value.length === 0 && 'text-fg-subtle')}>
            {all ? t('access.allProjects') : value.length === 0 ? t('editor.pickProjects') : t('editor.projectsChosen', { count: value.length })}
          </span>
          <ChevronsUpDown aria-hidden className="size-4 shrink-0 text-fg-muted" />
        </PopoverTrigger>
        <PopoverContent className="w-[var(--radix-popover-trigger-width)] min-w-64 p-0">
          <Command>
            <CommandInput placeholder={t('editor.findProject')} aria-label={t('editor.findProject')} />
            <CommandList>
              <CommandEmpty>{t('editor.noProject')}</CommandEmpty>
              <CommandGroup>
                <CommandItem value="all every *" onSelect={() => onChange(all ? [] : ['*'])}>
                  <Check aria-hidden className={cn(all ? '!text-accent' : 'invisible')} />
                  <Globe2 />
                  {t('access.allProjects')}
                </CommandItem>
              </CommandGroup>
              <CommandSeparator className="h-px bg-border" />
              <CommandGroup heading={t('editor.projects')}>
                {projects.map((p) => (
                  <CommandItem key={p.id} value={`${p.name ?? ''} ${p.id}`} onSelect={() => toggle(p.id)}>
                    <Check aria-hidden className={cn(value.includes(p.id) ? '!text-accent' : 'invisible')} />
                    {p.name ? <span className="truncate">{p.name}</span> : <span className="truncate font-mono text-xs">{p.id}</span>}
                  </CommandItem>
                ))}
              </CommandGroup>
            </CommandList>
          </Command>
        </PopoverContent>
      </Popover>
      {!all && value.length > 0 && (
        <ul className="flex flex-wrap gap-1.5" aria-label={t('editor.projectsChosen', { count: value.length })}>
          {value.map((pid) => (
            <li key={pid} className="inline-flex items-center gap-1 rounded-md bg-surface-2 py-0.5 pl-2 pr-0.5 text-sm">
              {name(pid)}
              <button
                type="button"
                onClick={() => toggle(pid)}
                aria-label={t('editor.removeProject', { name: name(pid) })}
                className="inline-flex size-5 items-center justify-center rounded-sm text-fg-muted hover:bg-surface-3 hover:text-fg pointer-coarse:size-8"
              >
                <X className="size-3" />
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
