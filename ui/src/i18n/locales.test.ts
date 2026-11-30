import { describe, expect, it } from 'vitest'
import en from './locales/en.json'
import ptBR from './locales/pt-BR.json'

function keys(value: unknown, prefix = ''): string[] {
  if (typeof value !== 'object' || value === null) return [prefix]
  return Object.entries(value).flatMap(([k, v]) => keys(v, prefix ? `${prefix}.${k}` : k))
}

describe('locales', () => {
  it('English and Brazilian Portuguese have the same keys', () => {
    const a = keys(en).sort()
    const b = keys(ptBR).sort()
    expect(b.filter((k) => !a.includes(k))).toEqual([])
    expect(a.filter((k) => !b.includes(k))).toEqual([])
  })

  it('has no empty strings', () => {
    const empty = (v: unknown, p = ''): string[] =>
      typeof v === 'string' ? (v.trim() ? [] : [p]) : Object.entries(v as object).flatMap(([k, x]) => empty(x, `${p}.${k}`))
    expect([...empty(en), ...empty(ptBR)]).toEqual([])
  })
})
