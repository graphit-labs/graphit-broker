// @vitest-environment node
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { users } from '@/mocks/fixtures'

const page = readFileSync(fileURLToPath(new URL('../../../crates/broker-presence/assets/admin/index.html', import.meta.url)), 'utf8')

describe('the embedded admin page', () => {
  it('ships no mock server, mock worker or fixture data', () => {
    for (const marker of ['msw', 'mockServiceWorker', 'Mock server', 'mock-captcha', 'csrf-mock-token', ...users.map((u) => u.username)]) {
      expect(page, marker).not.toContain(marker)
    }
  })

  it('is one self-contained file with no external fonts or stylesheets', () => {
    expect(page).not.toMatch(/<link[^>]+rel="stylesheet"/)
    expect(page).not.toMatch(/<script[^>]+src=/)
    expect(page).not.toContain('fonts.googleapis')
    expect(page).toMatch(/font\/woff2|data:font/)
  })
})
