import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { RouterProvider } from 'react-router'
import './styles/index.css'
import './i18n'
import { createQueryClient, Providers } from './app/providers'
import { createRouter } from './app/router'
import { SessionGate } from './app/session'

async function enableMocking() {
  if (!import.meta.env.DEV || import.meta.env.MODE === 'broker') return
  const [{ worker }, { registerMockStrings }, { default: i18n }] = await Promise.all([import('./mocks/browser'), import('./mocks/i18n'), import('./i18n')])
  registerMockStrings(i18n)
  try {
    await worker.start({ onUnhandledRequest: 'bypass', quiet: true, serviceWorker: { url: '/admin/mockServiceWorker.js' } })
  } catch (error) {
    // Some embedded browsers refuse service workers. Answer from the same handlers in the page.
    console.warn('[mocks] Service worker unavailable, mocking fetch in the page instead.', error)
    const [{ getResponse }, { handlers }] = await Promise.all([import('msw'), import('./mocks/handlers')])
    const original = window.fetch.bind(window)
    window.fetch = async (input, init) => {
      const request = new Request(input, init)
      return (await getResponse(handlers, request.clone())) ?? original(request)
    }
  }
}

void enableMocking().then(() => {
  const client = createQueryClient()
  const router = createRouter()
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <Providers client={client}>
        <SessionGate>
          <RouterProvider router={router} />
        </SessionGate>
      </Providers>
    </StrictMode>,
  )
})
