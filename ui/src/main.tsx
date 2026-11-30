import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { RouterProvider } from 'react-router'
import '@fontsource-variable/inter'
import '@fontsource-variable/jetbrains-mono'
import './styles/index.css'
import './i18n'
import { createQueryClient, Providers } from './app/providers'
import { createRouter } from './app/router'
import { SessionGate } from './app/session'

async function enableMocking() {
  if (!import.meta.env.DEV) return
  const { worker } = await import('./mocks/browser')
  try {
    await worker.start({ onUnhandledRequest: 'bypass', quiet: true })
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
