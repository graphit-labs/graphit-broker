import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useTranslation } from 'react-i18next'
import { AlertTriangle, ArrowRight, Check, KeyRound, ShieldCheck } from 'lucide-react'
import { ApiError, send } from '@/api/client'
import { loginOptionsQuery } from '@/api/queries'
import { captchaRequired, loginStep, type Captcha, type LoginStep } from '@/api/schemas'
import { Logo } from '@/components/shell/Logo'
import { LanguageMenu, ThemeMenu } from '@/components/shell/Preferences'
import { Button } from '@/components/ui/button'
import { CopyButton } from '@/components/ui/copy-button'
import { Input } from '@/components/ui/input'
import { Field } from '@/components/ui/label'
import { Separator } from '@/components/ui/separator'
import { Skeleton } from '@/components/ui/skeleton'
import { ErrorState } from '@/components/ui/states'
import { Checkbox } from '@/components/ui/switch'
import { errorMessage } from '@/lib/errors'
import { cn } from '@/lib/utils'
import { simulateOidc } from '@/mocks/control'
import { CaptchaWidget } from './Captcha'

type Step =
  | { kind: 'password' }
  | { kind: 'password-change'; token: string }
  | { kind: 'mfa'; token: string }
  | { kind: 'mfa-enrollment'; token: string; secret: string; qr: string }
  | { kind: 'recovery'; codes: string[] }

type Flow = 'unknown' | 'mfa' | 'enrol'

const OIDC_ERRORS = ['invalid_state', 'invalid_identity', 'oidc_error', 'admin_forbidden']

/** Reads and clears `#login_error=…&request_id=…`, which the Broker adds after a failed SSO sign-in. */
function takeLoginError(): { code: string; reference?: string } | null {
  if (typeof window === 'undefined' || !window.location.hash.includes('login_error=')) return null
  const params = new URLSearchParams(window.location.hash.slice(1))
  const code = params.get('login_error') ?? ''
  const reference = params.get('request_id') ?? undefined
  window.history.replaceState(null, '', window.location.pathname + window.location.search)
  return { code, reference: reference && /^[A-Za-z0-9_-]{1,128}$/.test(reference) ? reference : undefined }
}

/**
 * Sign-in: identity-provider buttons and a local username/password form, then the extra
 * steps the Broker asks for (new password, authenticator code or set-up, recovery codes).
 */
export function SignInPage() {
  const { t } = useTranslation()
  const client = useQueryClient()
  const options = useQuery(loginOptionsQuery)
  const [step, setStep] = useState<Step>({ kind: 'password' })
  const [flow, setFlow] = useState<Flow>('unknown')
  const [ssoError] = useState(takeLoginError)

  const finish = () => void client.invalidateQueries({ queryKey: ['session'] })

  /** Moves to whatever the server answered: another step, recovery codes, or done (204). */
  const advance = (result: LoginStep) => {
    if (!result) return finish()
    switch (result.status) {
      case 'password-change':
        setFlow('enrol')
        return setStep({ kind: 'password-change', token: result.challenge_token })
      case 'mfa':
        setFlow((f) => (f === 'unknown' ? 'mfa' : f))
        return setStep({ kind: 'mfa', token: result.challenge_token })
      case 'mfa-enrollment':
        setFlow('enrol')
        return setStep({ kind: 'mfa-enrollment', token: result.challenge_token, secret: result.secret, qr: result.qr_code_data_url })
      case 'complete':
        return setStep({ kind: 'recovery', codes: result.recovery_codes })
    }
  }

  const steps: Array<{ kind: Step['kind']; label: string }> =
    flow === 'enrol'
      ? [
          { kind: 'password', label: t('signin.steps.password') },
          { kind: 'password-change', label: t('signin.steps.newPassword') },
          { kind: 'mfa-enrollment', label: t('signin.steps.authenticator') },
          { kind: 'recovery', label: t('signin.steps.recovery') },
        ]
      : flow === 'mfa'
        ? [
            { kind: 'password', label: t('signin.steps.password') },
            { kind: 'mfa', label: t('signin.steps.code') },
          ]
        : []

  return (
    <div className="relative flex h-dvh flex-col overflow-y-auto bg-bg">
      <div className="flex justify-end gap-0.5 p-2">
        <ThemeMenu />
        <LanguageMenu />
      </div>
      <main className="flex flex-1 items-start justify-center px-4 pb-12 pt-4 sm:items-center sm:pt-0">
        <div className="w-full max-w-sm">
          <div className="mb-6 flex flex-col items-center gap-3 text-center">
            <Logo className="size-10" />
            <div>
              <h1 className="text-xl font-semibold tracking-tight">{t('signin.title')}</h1>
              <p className="mt-1 text-fg-muted">{t('signin.subtitle')}</p>
            </div>
          </div>

          {steps.length > 0 && <Stepper steps={steps} current={step.kind} />}

          <div className="rounded-xl border bg-surface p-5 shadow-sm sm:p-6">
            {step.kind === 'password' && (
              <>
                {ssoError && (
                  <div role="alert" className="mb-4 flex gap-2.5 rounded-lg bg-danger-soft p-3 text-sm">
                    <AlertTriangle aria-hidden className="mt-0.5 size-4 shrink-0 text-danger" />
                    <div>
                      <p className="font-medium">{t(`signin.sso.${OIDC_ERRORS.includes(ssoError.code) ? ssoError.code : 'unknown'}`)}</p>
                      {ssoError.reference && (
                        <p className="mt-0.5 text-fg-muted">
                          {t('signin.reference')} <span className="font-mono">{ssoError.reference}</span>
                        </p>
                      )}
                    </div>
                  </div>
                )}
                {options.isPending ? (
                  <div className="grid gap-3" role="status" aria-label={t('common.loading')}>
                    <Skeleton className="h-10" />
                    <Skeleton className="h-10" />
                    <Skeleton className="h-24" />
                  </div>
                ) : options.isError ? (
                  <ErrorState compact message={errorMessage(options.error, t)} onRetry={() => void options.refetch()} />
                ) : (
                  <>
                    {options.data.oidc_providers.length > 0 && (
                      <div className="grid gap-2">
                        {options.data.oidc_providers.map((provider) => (
                          <Button
                            key={provider.id}
                            size="lg"
                            variant="secondary"
                            className="w-full justify-center"
                            onClick={() =>
                              import.meta.env.DEV && import.meta.env.MODE !== 'broker'
                                ? simulateOidc(provider.id)
                                : window.location.assign(`/admin/auth/login?provider=${encodeURIComponent(provider.id)}`)
                            }
                          >
                            <ShieldCheck />
                            {t('signin.continueWith', { name: provider.name })}
                          </Button>
                        ))}
                      </div>
                    )}
                    {options.data.oidc_providers.length > 0 && options.data.local && (
                      <div className="my-5 flex items-center gap-3 text-sm text-fg-muted">
                        <Separator className="flex-1" />
                        {t('signin.or')}
                        <Separator className="flex-1" />
                      </div>
                    )}
                    {options.data.local && <PasswordForm onStep={advance} initialCaptcha={options.data.captcha} />}
                  </>
                )}
              </>
            )}
            {step.kind === 'password-change' && <NewPasswordForm token={step.token} onStep={advance} />}
            {step.kind === 'mfa' && <CodeForm token={step.token} onStep={advance} />}
            {step.kind === 'mfa-enrollment' && <EnrolForm token={step.token} secret={step.secret} qr={step.qr} onStep={advance} />}
            {step.kind === 'recovery' && <RecoveryCodes codes={step.codes} onDone={finish} />}
          </div>
          {step.kind !== 'password' && step.kind !== 'recovery' && (
            <div className="mt-4 text-center">
              <Button
                variant="link"
                size="sm"
                onClick={() => {
                  setStep({ kind: 'password' })
                  setFlow('unknown')
                }}
              >
                {t('signin.startOver')}
              </Button>
            </div>
          )}
        </div>
      </main>
    </div>
  )
}

function Stepper({ steps, current }: { steps: Array<{ kind: string; label: string }>; current: string }) {
  const { t } = useTranslation()
  const index = steps.findIndex((s) => s.kind === current)
  return (
    <ol aria-label={t('signin.progress')} className="mb-4 flex items-center gap-2">
      {steps.map((s, i) => (
        <li key={s.kind} aria-current={i === index ? 'step' : undefined} className="flex min-w-0 flex-1 flex-col gap-1.5">
          <span className={cn('h-1 rounded-full', i <= index ? 'bg-accent' : 'bg-surface-3')} />
          <span className={cn('text-xs leading-tight text-balance', i === index ? 'font-medium text-fg' : 'text-fg-muted')}>
            {i < index && <Check aria-hidden className="mr-0.5 inline size-3 text-success" />}
            {s.label}
          </span>
        </li>
      ))}
    </ol>
  )
}

/** Error text for a failed step, placed next to the field it concerns. */
function stepError(error: unknown, t: (key: string, o?: Record<string, unknown>) => string): string {
  if (error instanceof ApiError) {
    if (error.code === 'local_login_failed' && error.status === 401) return t('signin.errors.credentials')
    if (error.code === 'local_login_step_failed' && error.status === 401) return t('signin.errors.code')
    if (error.code === 'local_login_step_failed') return t('signin.errors.newPassword')
    if (error.code === 'authentication_rate_limited') return t('signin.errors.rateLimited')
    if (error.code === 'authentication_unavailable' || error.code === 'administration_unavailable') return t('signin.errors.unavailable')
  }
  return t('signin.errors.generic')
}

function useStep(onStep: (result: LoginStep) => void) {
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const run = async (path: string, body: unknown) => {
    setPending(true)
    setError(null)
    try {
      onStep(await send('POST', path, body, loginStep, { csrf: false }))
    } catch (err) {
      setError(err)
    } finally {
      setPending(false)
    }
  }
  return { pending, error, run, setError }
}

function PasswordForm({ onStep, initialCaptcha }: { onStep: (result: LoginStep) => void; initialCaptcha?: Captcha }) {
  const { t } = useTranslation()
  const id = useId()
  const { pending, error, run } = useStep(onStep)
  // The Broker asks for a CAPTCHA up front (login options) or after failures (`captcha_required`).
  const [challenge, setChallenge] = useState<Captcha | undefined>(initialCaptcha)
  const [token, setToken] = useState<string | null>(null)
  const [captchaFailed, setCaptchaFailed] = useState(false)
  const [attempt, setAttempt] = useState(0)
  const password = useRef<HTMLInputElement>(null)
  const required = error instanceof ApiError && error.code === 'captcha_required' ? captchaRequired.safeParse(error.body).data?.captcha : undefined
  if (required && required.site_key !== challenge?.site_key) setChallenge(required)
  const message = error && !required ? stepError(error, t) : null

  useEffect(() => {
    if (message) password.current?.focus()
  }, [message])

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    void run('/admin/auth/local', {
      username: String(data.get('username') ?? '').trim(),
      password: String(data.get('password') ?? ''),
      ...(challenge && token ? { captcha_token: token } : {}),
    })
    // A CAPTCHA token works once; the widget issues a new one for the next try.
    if (challenge) setAttempt((n) => n + 1)
  }

  return (
    <form onSubmit={submit} className="grid gap-4" aria-label={t('signin.localForm')}>
      <Field id={`${id}-user`} label={t('signin.username')}>
        <Input id={`${id}-user`} name="username" autoComplete="username" autoCapitalize="none" spellCheck={false} required />
      </Field>
      <Field id={`${id}-pass`} label={t('signin.password')} error={message}>
        <Input
          ref={password}
          id={`${id}-pass`}
          name="password"
          type="password"
          autoComplete="current-password"
          required
          aria-invalid={!!message || undefined}
          aria-describedby={message ? `${id}-pass-error` : undefined}
        />
      </Field>
      {challenge && (
        <div role="group" aria-labelledby={`${id}-captcha`} className="grid gap-2">
          <p id={`${id}-captcha`} className="text-sm font-medium">
            {t('signin.captcha.title')}
          </p>
          {required && <p className="text-sm text-fg-muted">{t('signin.captcha.again')}</p>}
          {import.meta.env.DEV && import.meta.env.MODE !== 'broker' ? (
            <label className="flex items-center gap-2 rounded-lg border border-dashed border-border-strong p-3 text-sm">
              <Checkbox checked={!!token} onCheckedChange={(checked) => setToken(checked ? 'mock-captcha-token' : null)} />
              {t('mock.captcha')}
            </label>
          ) : (
            <CaptchaWidget challenge={challenge} resetKey={attempt} onToken={setToken} onError={() => setCaptchaFailed(true)} />
          )}
          {captchaFailed && (
            <p role="alert" className="text-sm text-danger">
              {t('signin.captcha.failed')}
            </p>
          )}
        </div>
      )}
      <Button type="submit" variant="primary" size="lg" className="w-full" disabled={pending || (!!challenge && !token)}>
        <KeyRound />
        {pending ? t('signin.signingIn') : t('signin.signIn')}
      </Button>
    </form>
  )
}

function NewPasswordForm({ token, onStep }: { token: string; onStep: (result: LoginStep) => void }) {
  const { t } = useTranslation()
  const id = useId()
  const { pending, error, run } = useStep(onStep)
  const [mismatch, setMismatch] = useState(false)
  const message = mismatch ? t('signin.errors.mismatch') : error ? stepError(error, t) : null

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    const next = String(data.get('new') ?? '')
    if (next !== String(data.get('confirm') ?? '')) return setMismatch(true)
    setMismatch(false)
    void run('/admin/auth/local/continue', { challenge_token: token, new_password: next })
  }

  return (
    <StepForm title={t('signin.newPassword.title')} body={t('signin.newPassword.body')} onSubmit={submit} pending={pending} submitLabel={t('signin.continue')}>
      <input type="text" name="username" autoComplete="username" hidden readOnly />
      <Field id={`${id}-new`} label={t('signin.newPassword.label')} hint={t('signin.newPassword.hint')}>
        <Input id={`${id}-new`} name="new" type="password" autoComplete="new-password" minLength={15} required aria-describedby={`${id}-new-hint`} />
      </Field>
      <Field id={`${id}-confirm`} label={t('signin.newPassword.confirm')} error={message}>
        <Input
          id={`${id}-confirm`}
          name="confirm"
          type="password"
          autoComplete="new-password"
          minLength={15}
          required
          aria-invalid={!!message || undefined}
          aria-describedby={message ? `${id}-confirm-error` : undefined}
        />
      </Field>
    </StepForm>
  )
}

function CodeInput({ id, error }: { id: string; error: string | null }) {
  const { t } = useTranslation()
  return (
    <Field id={id} label={t('signin.code.label')} error={error} hint={t('signin.code.hint')}>
      <Input
        id={id}
        name="code"
        inputMode="numeric"
        autoComplete="one-time-code"
        pattern="[0-9]{6}"
        maxLength={6}
        required
        autoFocus
        className="font-mono tracking-[0.3em]"
        aria-invalid={!!error || undefined}
        aria-describedby={error ? `${id}-error` : `${id}-hint`}
      />
    </Field>
  )
}

function CodeForm({ token, onStep }: { token: string; onStep: (result: LoginStep) => void }) {
  const { t } = useTranslation()
  const id = useId()
  const { pending, error, run } = useStep(onStep)
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    void run('/admin/auth/local/continue', { challenge_token: token, code: String(new FormData(event.currentTarget).get('code') ?? '').trim() })
  }
  return (
    <StepForm title={t('signin.code.title')} body={t('signin.code.body')} onSubmit={submit} pending={pending} submitLabel={t('signin.verify')}>
      <CodeInput id={`${id}-code`} error={error ? stepError(error, t) : null} />
    </StepForm>
  )
}

function EnrolForm({ token, secret, qr, onStep }: { token: string; secret: string; qr: string; onStep: (result: LoginStep) => void }) {
  const { t } = useTranslation()
  const id = useId()
  const { pending, error, run } = useStep(onStep)
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    void run('/admin/auth/local/continue', { challenge_token: token, code: String(new FormData(event.currentTarget).get('code') ?? '').trim() })
  }
  return (
    <StepForm title={t('signin.enrol.title')} body={t('signin.enrol.body')} onSubmit={submit} pending={pending} submitLabel={t('signin.verify')}>
      <div className="flex flex-col items-center gap-3">
        <img src={qr} alt={t('signin.enrol.qrAlt')} width={168} height={168} className="rounded-lg border bg-white p-2" />
        <div className="w-full">
          <p className="text-sm text-fg-muted">{t('signin.enrol.manual')}</p>
          <div className="mt-1 flex items-center gap-1 rounded-md bg-surface-2 px-2 py-1">
            <code className="min-w-0 flex-1 break-all text-sm">{secret}</code>
            <CopyButton value={secret} label={t('signin.enrol.copySecret')} />
          </div>
        </div>
      </div>
      <CodeInput id={`${id}-code`} error={error ? stepError(error, t) : null} />
    </StepForm>
  )
}

function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  const { t } = useTranslation()
  const [saved, setSaved] = useState(false)
  return (
    <div className="grid gap-4">
      <div>
        <h2 className="text-md font-semibold">{t('signin.recovery.title')}</h2>
        <p className="mt-1 text-sm text-fg-muted">{t('signin.recovery.body')}</p>
      </div>
      <ul aria-label={t('signin.recovery.title')} className="grid gap-1.5 rounded-lg bg-surface-2 p-3">
        {codes.map((code) => (
          <li key={code} className="text-center font-mono text-sm tabular [overflow-wrap:anywhere]">
            {code}
          </li>
        ))}
      </ul>
      <CopyButton value={codes.join('\n')} label={t('signin.recovery.copy')} showLabel variant="secondary" className="justify-self-start" />
      <label className="flex items-start gap-2.5 text-sm">
        <Checkbox checked={saved} onCheckedChange={(v) => setSaved(v === true)} className="mt-0.5" />
        {t('signin.recovery.confirm')}
      </label>
      <Button variant="primary" size="lg" disabled={!saved} onClick={onDone}>
        {t('signin.recovery.done')}
        <ArrowRight />
      </Button>
    </div>
  )
}

function StepForm({
  title,
  body,
  children,
  onSubmit,
  pending,
  submitLabel,
}: {
  title: string
  body: string
  children: ReactNode
  onSubmit: (event: FormEvent<HTMLFormElement>) => void
  pending: boolean
  submitLabel: string
}) {
  return (
    <form onSubmit={onSubmit} className="grid gap-4">
      <div>
        <h2 className="text-md font-semibold">{title}</h2>
        <p className="mt-1 text-sm text-fg-muted">{body}</p>
      </div>
      {children}
      <Button type="submit" variant="primary" size="lg" className="w-full" disabled={pending}>
        {submitLabel}
      </Button>
    </form>
  )
}
