import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import { storage, store } from './utils'

export type ThemePreference = 'light' | 'dark' | 'system'
type ThemeState = { preference: ThemePreference; resolved: 'light' | 'dark'; setPreference: (p: ThemePreference) => void }

const KEY = 'broker.theme'
const ThemeContext = createContext<ThemeState | null>(null)
const query = () => window.matchMedia('(prefers-color-scheme: dark)')

function readPreference(): ThemePreference {
  const value = storage(KEY)
  return value === 'light' || value === 'dark' ? value : 'system'
}

function apply(resolved: 'light' | 'dark') {
  const root = document.documentElement
  root.classList.toggle('dark', resolved === 'dark')
  root.style.colorScheme = resolved
}

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [preference, setPref] = useState<ThemePreference>(readPreference)
  const [systemDark, setSystemDark] = useState(() => query().matches)

  useEffect(() => {
    const media = query()
    const onChange = (event: MediaQueryListEvent) => setSystemDark(event.matches)
    media.addEventListener('change', onChange)
    return () => media.removeEventListener('change', onChange)
  }, [])

  const resolved = preference === 'system' ? (systemDark ? 'dark' : 'light') : preference
  useEffect(() => apply(resolved), [resolved])

  const setPreference = useCallback((next: ThemePreference) => {
    store(KEY, next)
    setPref(next)
  }, [])

  const value = useMemo(() => ({ preference, resolved, setPreference }), [preference, resolved, setPreference])
  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>
}

export function useTheme(): ThemeState {
  const value = useContext(ThemeContext)
  if (!value) throw new Error('useTheme needs ThemeProvider')
  return value
}
