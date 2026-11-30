import type { TFunction } from 'i18next'
import { ApiError } from '@/api/client'

/** Turns an API error into a sentence for people: known codes get written text, others the server message. */
export function errorMessage(error: unknown, t: TFunction): string {
  if (error instanceof ApiError) {
    const key = `errors.${error.code}`
    const text = t(key, { defaultValue: '' })
    if (text) return text
    // No error body (a proxy or a crash): say so in words, not as a status code.
    if (error.code.startsWith('http_')) return t(error.status >= 500 ? 'errors.server' : 'errors.unknown')
    return error.message
  }
  if (error instanceof TypeError) return t('errors.network')
  return t('errors.unknown')
}

/**
 * The Broker's refusal of one form field (`{error:{field,reason}}`), in words, or null when the
 * error is about something else. Unknown reasons fall back to the server's message.
 */
export function fieldError(error: unknown, field: string, t: TFunction): string | null {
  if (!(error instanceof ApiError) || error.field !== field) return null
  return t(`fieldErrors.${error.reason}`, { defaultValue: error.message })
}

/** Whether an error names a form field, so the form shows it there instead of in a banner. */
export const isFieldError = (error: unknown): boolean => error instanceof ApiError && !!error.field
