import type { z } from 'zod'

/**
 * Admin API error envelope: `{error:{code,message,field?,reason?}}` (crates/broker-presence/src/admin.rs).
 * `field` and `reason` say which form field the Broker refused, and why.
 */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message?: string,
    readonly body?: unknown,
    readonly field?: string,
    readonly reason?: string,
  ) {
    super(message ?? code.replaceAll('_', ' '))
    this.name = 'ApiError'
  }
}

// Cookie sessions must echo the session's CSRF token on every write (admin.rs:307-315).
let csrfToken = ''
export function setCsrfToken(token: string) {
  csrfToken = token
}

async function parse<T>(response: Response, schema: z.ZodType<T>): Promise<T> {
  const text = await response.text()
  let body: unknown = undefined
  if (text) {
    try {
      body = JSON.parse(text)
    } catch {
      throw new ApiError(response.status, 'invalid_response')
    }
  }
  if (!response.ok) {
    const error = (body as { error?: { code?: string; message?: string; field?: string; reason?: string } } | undefined)?.error
    throw new ApiError(response.status, error?.code ?? `http_${response.status}`, error?.message, body, error?.field, error?.reason)
  }
  const result = schema.safeParse(body)
  if (!result.success) {
    console.error('Unexpected response shape', response.url, result.error.issues)
    throw new ApiError(response.status, 'invalid_response')
  }
  return result.data
}

export async function get<T>(path: string, schema: z.ZodType<T>, signal?: AbortSignal): Promise<T> {
  const response = await fetch(path, { headers: { Accept: 'application/json' }, signal, credentials: 'same-origin' })
  return parse(response, schema)
}

/** JSON write. `csrf: false` only for the sign-in steps, which run before a session exists. */
export async function send<T>(
  method: 'POST' | 'PUT' | 'DELETE',
  path: string,
  body: unknown,
  schema: z.ZodType<T>,
  { csrf = true }: { csrf?: boolean } = {},
): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  if (csrf && csrfToken) headers['X-CSRF-Token'] = csrfToken
  const response = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: 'same-origin',
  })
  return parse(response, schema)
}
