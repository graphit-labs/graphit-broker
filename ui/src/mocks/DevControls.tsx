import { useTranslation } from 'react-i18next'
import { FlaskConical } from 'lucide-react'
import {
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
} from '@/components/ui/dropdown-menu'
import { Segmented, SegmentedItem } from '@/components/ui/segmented'
import { Separator } from '@/components/ui/separator'
import { MOCK_SCENARIOS, mockScenario, mockUser, setMock } from './control'

/* Dev-only switches for the mock Broker. Only referenced behind `import.meta.env.DEV`. */

export function MockMenu() {
  const { t } = useTranslation()
  return (
    <>
      <DropdownMenuSeparator />
      <DropdownMenuSub>
        <DropdownMenuSubTrigger>
          <FlaskConical />
          {t('mock.title')}
        </DropdownMenuSubTrigger>
        <DropdownMenuSubContent className="w-56">
          <DropdownMenuLabel>{t('mock.user')}</DropdownMenuLabel>
          <DropdownMenuRadioGroup value={mockUser()} onValueChange={(v) => setMock('user', v)}>
            <DropdownMenuRadioItem value="ana.souza">{t('mock.admin')}</DropdownMenuRadioItem>
            <DropdownMenuRadioItem value="bruno.lima">{t('mock.plainUser')}</DropdownMenuRadioItem>
          </DropdownMenuRadioGroup>
          <DropdownMenuSeparator />
          <DropdownMenuLabel>{t('mock.data')}</DropdownMenuLabel>
          <DropdownMenuRadioGroup value={mockScenario()} onValueChange={(v) => setMock('scenario', v)}>
            {MOCK_SCENARIOS.map((scenario) => (
              <DropdownMenuRadioItem key={scenario} value={scenario}>
                {t(`mock.scenarios.${scenario}`)}
              </DropdownMenuRadioItem>
            ))}
          </DropdownMenuRadioGroup>
        </DropdownMenuSubContent>
      </DropdownMenuSub>
    </>
  )
}

export function MockSwitches() {
  const { t } = useTranslation()
  return (
    <>
      <Separator />
      <div className="grid gap-2">
        <span className="text-sm font-medium text-fg-muted">{t('mock.title')}</span>
        <Segmented aria-label={t('mock.user')} value={mockUser()} onValueChange={(v) => setMock('user', v)} className="w-full">
          <SegmentedItem value="ana.souza" className="flex-1 justify-center">{t('mock.admin')}</SegmentedItem>
          <SegmentedItem value="bruno.lima" className="flex-1 justify-center">{t('mock.plainUser')}</SegmentedItem>
        </Segmented>
        <Segmented aria-label={t('mock.data')} value={mockScenario()} onValueChange={(v) => setMock('scenario', v)} className="w-full">
          {MOCK_SCENARIOS.map((s) => (
            <SegmentedItem key={s} value={s} className="flex-1 justify-center px-1 text-xs">
              {t(`mock.scenarios.${s}`)}
            </SegmentedItem>
          ))}
        </Segmented>
      </div>
    </>
  )
}
