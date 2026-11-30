import { useState, type KeyboardEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { X } from 'lucide-react'
import { Input } from '@/components/ui/input'

/** Team names as removable chips; type a name and press Enter or comma. Known teams are suggested. */
export function TeamsInput({ id, value, onChange, known }: { id: string; value: string[]; onChange: (teams: string[]) => void; known: string[] }) {
  const { t } = useTranslation()
  const [text, setText] = useState('')
  const add = (raw: string) => {
    const name = raw.trim()
    if (name && !value.includes(name)) onChange([...value, name].sort())
    setText('')
  }
  const onKey = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'Enter' || event.key === ',') {
      event.preventDefault()
      add(text)
    } else if (event.key === 'Backspace' && !text && value.length) onChange(value.slice(0, -1))
  }
  return (
    <div className="grid gap-2">
      {value.length > 0 && (
        <ul className="flex flex-wrap gap-1.5" aria-label={t('userEditor.teams')}>
          {value.map((team) => (
            <li key={team} className="inline-flex items-center gap-1 rounded-md bg-surface-2 py-0.5 pl-2 pr-0.5 text-sm">
              {team}
              <button
                type="button"
                onClick={() => onChange(value.filter((v) => v !== team))}
                aria-label={t('userEditor.removeTeam', { name: team })}
                className="inline-flex size-5 items-center justify-center rounded-sm text-fg-muted hover:bg-surface-3 hover:text-fg pointer-coarse:size-8"
              >
                <X className="size-3" />
              </button>
            </li>
          ))}
        </ul>
      )}
      <Input id={id} value={text} onChange={(e) => setText(e.target.value)} onKeyDown={onKey} onBlur={() => add(text)} list={`${id}-known`} placeholder={t('userEditor.addTeam')} />
      <datalist id={`${id}-known`}>
        {known.filter((k) => !value.includes(k)).map((k) => (
          <option key={k} value={k} />
        ))}
      </datalist>
    </div>
  )
}
