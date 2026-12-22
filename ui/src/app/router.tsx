import { createBrowserRouter, Navigate, type RouteObject } from 'react-router'
import { AppShell } from '@/components/shell/AppShell'
import { NotFound, RouteError } from '@/features/RouteError'
import { MyProjectsPage } from '@/features/projects/MyProjectsPage'
import { MeshPage } from '@/features/mesh/MeshPage'
import { AccessPage } from '@/features/access/AccessPage'
import { AdminsPage } from '@/features/admins/AdminsPage'
import { InstructionsPage } from '@/features/instructions/InstructionsPage'
import { RequiredArtifactsPage } from '@/features/artifacts/RequiredArtifactsPage'
import { PeoplePage } from '@/features/people/PeoplePage'
import { PlatformPage } from '@/features/platform/PlatformPage'
import { RepositoriesPage } from '@/features/repositories/RepositoriesPage'
import { UsagePage } from '@/features/usage/UsagePage'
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
      { path: 'mesh', element: <Gate area="mesh"><MeshPage /></Gate> },
      { path: 'access', element: <Gate area="access"><AccessPage /></Gate> },
      { path: 'people/:username?', element: <Gate area="people"><PeoplePage /></Gate> },
      { path: 'admins', element: <Gate area="admins"><AdminsPage /></Gate> },
      { path: 'repositories/:id?', element: <Gate area="repositories"><RepositoriesPage /></Gate> },
      { path: 'platform', element: <Gate area="platform"><PlatformPage /></Gate> },
      { path: 'usage', element: <Gate area="usage"><UsagePage /></Gate> },
      { path: 'instructions', element: <Gate area="instructions"><InstructionsPage /></Gate> },
      { path: 'required-artifacts', element: <Gate area="artifacts"><RequiredArtifactsPage /></Gate> },
      { path: '*', element: <NotFound /> },
    ],
  },
]

/** The Broker serves the console at /admin/ (dev and production alike). */
export const BASENAME = '/admin'

export const createRouter = () => createBrowserRouter(routes, { basename: BASENAME })
