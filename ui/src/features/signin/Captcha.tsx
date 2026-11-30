import { useEffect, useRef } from 'react'
import type { Captcha as CaptchaChallenge } from '@/api/schemas'
import { useTheme } from '@/lib/theme'

type Widget = {
  render: (el: HTMLElement, options: Record<string, unknown>) => string | number
  reset: (id?: string | number) => void
  remove?: (id: string | number) => void
}
declare global {
  interface Window {
    turnstile?: Widget
    grecaptcha?: Widget & { ready?: (cb: () => void) => void }
  }
}

const SCRIPTS = {
  turnstile: 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit',
  recaptcha: 'https://www.google.com/recaptcha/api.js?render=explicit',
}
const loading: Partial<Record<CaptchaChallenge['provider'], Promise<void>>> = {}

/** Loads the provider's script once; the page's CSP allows exactly these hosts when CAPTCHA is on. */
function load(provider: CaptchaChallenge['provider']): Promise<void> {
  loading[provider] ??= new Promise<void>((resolve, reject) => {
    const script = document.createElement('script')
    script.src = SCRIPTS[provider]
    script.async = true
    script.defer = true
    script.onload = () => resolve()
    script.onerror = () => {
      delete loading[provider]
      reject(new Error('captcha script'))
    }
    document.head.appendChild(script)
  })
  return loading[provider]!
}

const api = (provider: CaptchaChallenge['provider']) => (provider === 'turnstile' ? window.turnstile : window.grecaptcha)

/**
 * The real Turnstile or reCAPTCHA widget. Calls `onToken` with a token, or `null` when it
 * expires or fails; `onError` when the provider can't be loaded.
 */
export function CaptchaWidget({
  challenge,
  onToken,
  onError,
  resetKey,
}: {
  challenge: CaptchaChallenge
  onToken: (token: string | null) => void
  onError: () => void
  /** Changes after each submit, so a used token is never sent twice. */
  resetKey: number
}) {
  const box = useRef<HTMLDivElement>(null)
  const widget = useRef<string | number | null>(null)
  const { resolved } = useTheme()
  const callbacks = useRef({ onToken, onError })
  useEffect(() => {
    callbacks.current = { onToken, onError }
  })

  useEffect(() => {
    let cancelled = false
    const element = box.current
    const { provider, site_key, action } = challenge
    load(provider)
      .then(() => {
        const lib = api(provider)
        if (cancelled || !element || !lib) return
        const render = () => {
          widget.current = lib.render(element, {
            sitekey: site_key,
            theme: resolved,
            ...(action ? { action } : {}),
            callback: (token: string) => callbacks.current.onToken(token),
            'expired-callback': () => callbacks.current.onToken(null),
            'error-callback': () => {
              callbacks.current.onToken(null)
              callbacks.current.onError()
            },
          })
        }
        if (provider === 'recaptcha' && window.grecaptcha?.ready) window.grecaptcha.ready(render)
        else render()
      })
      .catch(() => !cancelled && callbacks.current.onError())
    return () => {
      cancelled = true
      const lib = api(provider)
      if (widget.current !== null && lib) {
        try {
          if (lib.remove) lib.remove(widget.current)
          else lib.reset(widget.current)
        } catch {
          // The provider already dropped the widget.
        }
      }
      widget.current = null
      element?.replaceChildren()
    }
  }, [challenge, resolved])

  useEffect(() => {
    if (resetKey === 0 || widget.current === null) return
    try {
      api(challenge.provider)?.reset(widget.current)
    } catch {
      // Nothing to reset.
    }
    callbacks.current.onToken(null)
  }, [resetKey, challenge.provider])

  return <div ref={box} className="min-h-16" />
}
