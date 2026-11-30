import { render } from '@testing-library/react'
import { createMemoryRouter, RouterProvider } from 'react-router'
import { createQueryClient, Providers } from '@/app/providers'
import { routes } from '@/app/router'
import { SessionGate } from '@/app/session'

/** Renders the whole app (session gate, shell, routes) at a path, against the mock Broker. */
export function renderApp(path = '/') {
  const client = createQueryClient()
  client.setDefaultOptions({ queries: { ...client.getDefaultOptions().queries, retry: false } })
  const router = createMemoryRouter(routes, { initialEntries: [path] })
  const result = render(
    <Providers client={client}>
      <SessionGate>
        <RouterProvider router={router} />
      </SessionGate>
    </Providers>,
  )
  return { ...result, router, client }
}
