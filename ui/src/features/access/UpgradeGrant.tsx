import { useTranslation } from 'react-i18next'
import { Minus, Plus } from 'lucide-react'
import { useSaveGrant } from '@/api/queries'
import type { GrantRule } from '@/api/schemas'
import { ConfirmDialog } from '@/components/ui/confirm-dialog'
import { useToast } from '@/components/ui/toast'
import { nearestPreset } from '@/lib/access'
import { errorMessage } from '@/lib/errors'
import { useAudienceLabel } from './audience'

/**
 * One-click move of a hand-made (or old-preset) grant to the nearest current preset.
 * Shows exactly what is added and removed before anything is saved.
 */
export function UpgradeGrant({ rule, onClose }: { rule: GrantRule | null; onClose: () => void }) {
  const { t } = useTranslation()
  const save = useSaveGrant()
  const toast = useToast()
  const audience = useAudienceLabel()
  const upgrade = rule ? nearestPreset(rule) : null
  const presetName = upgrade ? t(`presets.${upgrade.preset}.name`) : ''

  const lines = upgrade
    ? [
        ...upgrade.added.map((c) => ({ sign: '+' as const, text: c })),
        ...upgrade.addedOps.map((o) => ({ sign: '+' as const, text: t('upgrade.op', { op: t(`ops.${o}`) }) })),
        ...upgrade.removed.map((c) => ({ sign: '-' as const, text: c })),
        ...upgrade.removedOps.map((o) => ({ sign: '-' as const, text: t('upgrade.op', { op: t(`ops.${o}`) }) })),
      ]
    : []

  return (
    <ConfirmDialog
      open={!!rule}
      onOpenChange={(open) => !open && onClose()}
      tone="primary"
      title={t('upgrade.title', { preset: presetName })}
      confirmLabel={t('upgrade.confirm', { preset: presetName })}
      pending={save.isPending}
      onConfirm={() => {
        if (!rule || !upgrade) return
        save.mutate(
          { rule: { ...rule, capabilities: upgrade.capabilities, s3_operations: upgrade.s3_operations }, create: false },
          {
            onSuccess: () => {
              toast({ title: t('upgrade.done'), description: rule.name })
              onClose()
            },
            onError: (error) => toast({ tone: 'danger', title: t('editor.refused'), description: errorMessage(error, t) }),
          },
        )
      }}
      impact={
        rule &&
        upgrade && (
          <div className="grid gap-3">
            <p>{t('upgrade.body', { name: rule.name, preset: presetName })}</p>
            <p className="text-sm">{t('upgrade.audience', { who: audience(rule) })}</p>
            {lines.length === 0 ? (
              <p>{t('upgrade.noChange')}</p>
            ) : (
              <ul aria-label={t('upgrade.changes')} className="grid max-h-56 gap-1 overflow-y-auto rounded-md bg-surface-2 p-3 text-sm">
                {lines.map((line) => (
                  <li key={`${line.sign}${line.text}`} className="flex items-center gap-2">
                    {line.sign === '+' ? (
                      <Plus aria-label={t('upgrade.added')} className="size-3.5 shrink-0 text-success" />
                    ) : (
                      <Minus aria-label={t('upgrade.removed')} className="size-3.5 shrink-0 text-danger" />
                    )}
                    <span className="font-mono">{line.text}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )
      }
    />
  )
}
