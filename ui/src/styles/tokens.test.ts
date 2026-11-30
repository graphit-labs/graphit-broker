// @vitest-environment node
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

const css = readFileSync(fileURLToPath(new URL('./index.css', import.meta.url)), 'utf8')

function block(selector: string): Record<string, string> {
  const start = css.indexOf(`${selector} {`)
  const body = css.slice(start, css.indexOf('\n}', start))
  return Object.fromEntries([...body.matchAll(/--([\w-]+):\s*(#[0-9a-fA-F]{6})/g)].map((m) => [m[1], m[2]]))
}

function luminance(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((i) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4
  })
  return 0.2126 * r + 0.7152 * g + 0.0722 * b
}

function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x)
  return (hi + 0.05) / (lo + 0.05)
}

// Text pairs need 4.5:1 (WCAG AA, normal text); control boundaries need 3:1 (WCAG 1.4.11).
const TEXT: Array<[string, string]> = [
  ['fg', 'bg'],
  ['fg', 'surface'],
  ['fg-muted', 'bg'],
  ['fg-muted', 'surface'],
  ['fg-muted', 'surface-2'],
  ['fg-subtle', 'surface'],
  ['fg-subtle', 'bg'],
  ['fg-subtle', 'surface-2'],
  ['accent', 'surface'],
  ['accent', 'bg'],
  ['accent-fg', 'accent'],
  ['accent-fg', 'accent-hover'],
  ['accent-soft-fg', 'accent-soft'],
  ['danger-fg', 'danger'],
  ['success', 'surface'],
  ['success', 'success-soft'],
  ['warning', 'surface'],
  ['warning', 'warning-soft'],
  ['danger', 'surface'],
  ['danger', 'danger-soft'],
  ['info', 'surface'],
  ['info', 'info-soft'],
  ['code-line', 'code-bg'],
  ['syn-comment', 'code-bg'],
  ['syn-comment', 'code-highlight'],
  ['syn-keyword', 'code-bg'],
  ['syn-string', 'code-bg'],
  ['syn-number', 'code-bg'],
  ['syn-function', 'code-bg'],
  ['syn-type', 'code-bg'],
]
const BOUNDARY: Array<[string, string]> = [
  ['border-input', 'surface'],
  ['border-input', 'bg'],
  ['ring', 'surface'],
  ['ring', 'bg'],
]

describe.each([
  ['light', block(':root')],
  ['dark', block('.dark')],
])('%s theme tokens', (_name, tokens) => {
  it.each(TEXT)('%s on %s meets 4.5:1', (fg, bg) => {
    expect(contrast(tokens[fg], tokens[bg])).toBeGreaterThanOrEqual(4.5)
  })
  it.each(BOUNDARY)('%s against %s meets 3:1', (fg, bg) => {
    expect(contrast(tokens[fg], tokens[bg])).toBeGreaterThanOrEqual(3)
  })
})
