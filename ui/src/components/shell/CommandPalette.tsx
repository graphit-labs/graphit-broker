import { useState } from 'react'
import { useNavigate } from 'react-router'
import { useTranslation } from 'react-i18next'
import { Dialog as DialogPrimitive } from 'radix-ui'
import { FolderGit2, Moon, Sun, UserRound, Bot } from 'lucide-react'
import { useGrants, useLocalUsers, useMyProjects } from '@/api/queries'
import { visibleNav } from '@/app/nav'
import { usePalette } from '@/app/palette'
import { useSession } from '@/app/session'
import { Dialog, DialogContent } from '@/components/ui/dialog'
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from '@/components/ui/command'
import { Kbd } from '@/components/ui/kbd'
import { useTheme } from '@/lib/theme'

/** Ctrl/Cmd+K: go to an area, find a project by name, or find a person. */
export function CommandPalette() {
  const { t } = useTranslation()
  const { open, setOpen } = usePalette()
  const navigate = useNavigate()
  const { can } = useSession()
  const [search, setSearch] = useState('')
  // Admins search every project the Broker knows; members search their own.
  const directory = useGrants(open && can('grants.read'))
  const mine = useMyProjects(open && !can('grants.read'))
  const projects = (directory.data?.projects ?? mine.data?.projects ?? []).filter((p) => p.name)
  const users = useLocalUsers(open && can('users.read'))
  const { resolved, setPreference } = useTheme()

  const run = (action: () => void) => {
    setOpen(false)
    setSearch('')
    action()
  }
  // People open in Access with "What can they do?" ready, when the session may read grants.
  const personTarget = (username: string) => (can('grants.read') ? `/access?who=user:${encodeURIComponent(username)}` : '/people')
  const projectTarget = (id: string) => (can('grants.read') ? `/access?project=${id}` : `/projects#${id}`)

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        if (!next) setSearch('')
      }}
    >
      <DialogContent side="top" hideClose className="overflow-hidden p-0" aria-describedby={undefined}>
        <DialogPrimitive.Title className="sr-only">{t('palette.title')}</DialogPrimitive.Title>
        <Command label={t('palette.title')} loop>
          <CommandInput value={search} onValueChange={setSearch} placeholder={t('palette.placeholder')} />
          <CommandList>
            <CommandEmpty>{t('palette.empty')}</CommandEmpty>
            <CommandGroup heading={t('palette.goTo')}>
              {visibleNav(can).map((area) => (
                <CommandItem key={area.id} value={`go ${t(`nav.${area.id}`)} ${area.id}`} onSelect={() => run(() => navigate(area.path))}>
                  <area.icon />
                  {t(`nav.${area.id}`)}
                </CommandItem>
              ))}
            </CommandGroup>
            {projects.length > 0 && (
              <CommandGroup heading={t('palette.projects')}>
                {projects.map((p) => (
                  <CommandItem key={p.id} value={`project ${p.name} ${p.id}`} onSelect={() => run(() => navigate(projectTarget(p.id)))}>
                    <FolderGit2 />
                    <span className="truncate">{p.name}</span>
                  </CommandItem>
                ))}
              </CommandGroup>
            )}
            {(users.data?.users.length ?? 0) > 0 && (
              <CommandGroup heading={t('palette.people')}>
                {users.data!.users.map((u) => (
                  <CommandItem
                    key={u.username}
                    value={`person ${u.name ?? ''} ${u.username} ${u.email ?? ''}`}
                    onSelect={() => run(() => navigate(personTarget(u.username)))}
                  >
                    {u.kind === 'service' ? <Bot /> : <UserRound />}
                    <span className="truncate">{u.name ?? u.username}</span>
                    <span className="ml-auto truncate font-mono text-xs text-fg-muted">{u.username}</span>
                  </CommandItem>
                ))}
              </CommandGroup>
            )}
            <CommandGroup heading={t('palette.preferences')}>
              <CommandItem value="theme toggle dark light" onSelect={() => run(() => setPreference(resolved === 'dark' ? 'light' : 'dark'))}>
                {resolved === 'dark' ? <Sun /> : <Moon />}
                {resolved === 'dark' ? t('palette.lightTheme') : t('palette.darkTheme')}
              </CommandItem>
            </CommandGroup>
          </CommandList>
          <div className="hidden items-center gap-4 border-t px-3 py-2 text-xs text-fg-muted sm:flex">
            <span className="flex items-center gap-1">
              <Kbd>↑</Kbd>
              <Kbd>↓</Kbd> {t('palette.hintMove')}
            </span>
            <span className="flex items-center gap-1">
              <Kbd>↵</Kbd> {t('palette.hintOpen')}
            </span>
            <span className="flex items-center gap-1">
              <Kbd>Esc</Kbd> {t('palette.hintClose')}
            </span>
          </div>
        </Command>
      </DialogContent>
    </Dialog>
  )
}
