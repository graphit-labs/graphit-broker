import type { TFunction } from 'i18next'
import { ApiError } from '@/api/client'

/** Turns an API error into a sentence for people: known codes get written text, others the server message. */
export function errorMessage(error: unknown, t: TFunction): string {
  if (error instanceof ApiError) {
    const key = `errors.${error.code}`
    const text = t(key, { defaultValue: '' })
    if (text) return text
    return error.message
  }
  if (error instanceof TypeError) return t('errors.network')
  return t('errors.unknown')
}
