/** Badge tone for each repository status. */
export const STATUS_TONE = {
  awaiting_probe: 'neutral',
  awaiting_confirmation: 'warning',
  active: 'success',
  disabled: 'neutral',
  deleting: 'danger',
} as const

/** Badge tone for each webhook state. */
export const WEBHOOK_TONE = {
  active: 'success',
  failed: 'danger',
  manual: 'neutral',
} as const
