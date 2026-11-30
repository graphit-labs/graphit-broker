import { storage, store } from '@/lib/utils'

/*
 * Dev-only switches for reviewing the prototype. Stored in localStorage; changing them reloads.
 *   broker.mock.user      who the mock Broker thinks is signed in ("" = signed out)
 *   broker.mock.scenario  normal | empty | error
 */
export type MockScenario = 'normal' | 'empty' | 'error'
export const MOCK_SCENARIOS: MockScenario[] = ['normal', 'empty', 'error']

export function mockScenario(): MockScenario {
  const value = storage('broker.mock.scenario')
  return MOCK_SCENARIOS.includes(value as MockScenario) ? (value as MockScenario) : 'normal'
}

/** Defaults to the admin so the first visit lands in the console; sign out to see sign-in. */
export function mockUser(): string {
  return storage('broker.mock.user') ?? 'ana.souza'
}

export function setMockUser(username: string) {
  store('broker.mock.user', username)
}

export function setMock(key: 'user' | 'scenario', value: string, reload = true) {
  store(`broker.mock.${key}`, value)
  if (reload) window.location.reload()
}

/**
 * The real OIDC flow is a full-page redirect the mock worker can't serve. In dev, "Corp SSO"
 * signs in as the admin and "Partner SSO" comes back with the error hash the Broker uses
 * (`#login_error=…&request_id=…`, admin_upstream_login.rs).
 */
export function simulateOidc(provider: string) {
  if (provider === 'corp') {
    setMock('user', 'ana.souza')
    return
  }
  window.location.hash = 'login_error=admin_forbidden&request_id=req_8f2a61c0'
  window.location.reload()
}
