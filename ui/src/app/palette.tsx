import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'

type PaletteState = { open: boolean; setOpen: (open: boolean) => void }
const PaletteContext = createContext<PaletteState | null>(null)

/** Holds the command palette's open state and binds Ctrl/Cmd+K. */
export function PaletteProvider({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false)
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        setOpen((value) => !value)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])
  const value = useMemo(() => ({ open, setOpen }), [open])
  return <PaletteContext.Provider value={value}>{children}</PaletteContext.Provider>
}

export function usePalette(): PaletteState {
  const value = useContext(PaletteContext)
  if (!value) throw new Error('usePalette needs PaletteProvider')
  return value
}
