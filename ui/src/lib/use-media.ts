import { useSyncExternalStore } from 'react'

/** Subscribes to a CSS media query. Breakpoints match the Tailwind ones (md 48rem, lg 64rem, xl 80rem). */
export function useMediaQuery(query: string): boolean {
  return useSyncExternalStore(
    (notify) => {
      const media = window.matchMedia(query)
      media.addEventListener('change', notify)
      return () => media.removeEventListener('change', notify)
    },
    () => window.matchMedia(query).matches,
    () => false,
  )
}

export const useIsDesktop = () => useMediaQuery('(min-width: 64rem)')
export const useIsMobile = () => !useMediaQuery('(min-width: 48rem)')
export const useIsWide = () => useMediaQuery('(min-width: 80rem)')
