import { createContext, useCallback, useContext, useMemo, type ReactNode } from 'react'
import { useQuery } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { ApiError, setCsrfToken } from '@/api/client'
import { sessionQuery } from '@/api/queries'
import type { Permission, Session } from '@/api/schemas'
import { Logo } from '@/components/shell/Logo'
import { ErrorState } from '@/components/ui/states'
import { Skeleton } from '@/components/ui/skeleton'
import { SignInPage } from '@/features/signin/SignInPage'
import { errorMessage } from '@/lib/errors'

type SessionState = { session: Session; can: (permission: Permission) => boolean; isAdmin: boolean }
const SessionContext = createContext<SessionState | null>(null)

/** Loads the admin session; shows sign-in when there is none. */
export function SessionGate({ children }: { children: ReactNode }) {
  const { t } = useTranslation()
  const query = useQuery(sessionQuery)
  const session = query.data
  if (session) setCsrfToken(session.csrf_token)

  const can = useCallback(
    (permission: Permission) => !!session && (session.permissions.includes(permission) || session.permissions.includes('*')),
    [session],
  )
  const value = useMemo(() => (session ? { session, can, isAdmin: session.roles.includes('admin') } : null), [session, can])

  if (query.isPending) {
    return (
      <div role="status" aria-label={t('common.loading')} className="flex h-dvh flex-col items-center justify-center gap-4 bg-bg">
        <Logo className="size-10" />
        <Skeleton className="h-3 w-32" />
      </div>
    )
  }
  if (query.error instanceof ApiError && query.error.status === 401) return <SignInPage />
  if (query.isError || !value) {
    return (
      <div className="mx-auto flex h-dvh max-w-md items-center px-4">
        <ErrorState className="w-full" title={t('session.failed')} message={errorMessage(query.error, t)} onRetry={() => void query.refetch()} retrying={query.isFetching} />
      </div>
    )
  }
  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>
}

export function useSession(): SessionState {
  const value = useContext(SessionContext)
  if (!value) throw new Error('useSession needs SessionGate')
  return value
}
