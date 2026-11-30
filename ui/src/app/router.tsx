import { createBrowserRouter, Navigate, type RouteObject } from 'react-router'
import { AppShell } from '@/components/shell/AppShell'
import { ComingSoon } from '@/features/ComingSoon'
import { NotFound, RouteError } from '@/features/RouteError'
import { MyProjectsPage } from '@/features/projects/MyProjectsPage'
import { AccessPage } from '@/features/access/AccessPage'
import { NAV, visibleNav, type NavArea } from './nav'
import { useSession } from './session'

/** Areas the session may not see behave as if they did not exist. */
function Gate({ area, children }: { area: NavArea['id']; children: React.ReactNode }) {
  const { can } = useSession()
  return can(NAV.find((a) => a.id === area)!.permission) ? <>{children}</> : <NotFound />
}

function Home() {
  const { can } = useSession()
  const first = visibleNav(can)[0]
  return first ? <Navigate to={first.path} replace /> : <NotFound />
}

export const routes: RouteObject[] = [
  {
    element: <AppShell />,
    errorElement: <RouteError />,
    children: [
      { index: true, element: <Home /> },
      { path: 'projects', element: <Gate area="projects"><MyProjectsPage /></Gate> },
      { path: 'access', element: <Gate area="access"><AccessPage /></Gate> },
      { path: 'people', element: <Gate area="people"><ComingSoon area="people" /></Gate> },
      { path: 'admins', element: <Gate area="admins"><ComingSoon area="admins" /></Gate> },
      { path: 'platform', element: <Gate area="platform"><ComingSoon area="platform" /></Gate> },
      { path: 'instructions', element: <Gate area="instructions"><ComingSoon area="instructions" /></Gate> },
      { path: '*', element: <NotFound /> },
    ],
  },
]

export const createRouter = () => createBrowserRouter(routes, { basename: import.meta.env.BASE_URL.replace(/\/$/, '') || undefined })
