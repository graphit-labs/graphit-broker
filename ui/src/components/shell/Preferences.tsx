import { useTranslation } from 'react-i18next'
import { Languages, Monitor, Moon, Sun } from 'lucide-react'
import { useTheme, type ThemePreference } from '@/lib/theme'
import { LANGUAGES } from '@/i18n'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Segmented, SegmentedItem } from '@/components/ui/segmented'
import { Tooltip } from '@/components/ui/tooltip'

const THEME_ICON = { light: Sun, dark: Moon, system: Monitor }
const THEMES: ThemePreference[] = ['light', 'dark', 'system']

export function ThemeMenu() {
  const { t } = useTranslation()
  const { preference, resolved, setPreference } = useTheme()
  const Icon = resolved === 'dark' ? Moon : Sun
  return (
    <DropdownMenu>
      <Tooltip content={t('prefs.theme')}>
        <DropdownMenuTrigger asChild>
          <Button variant="ghost" size="icon" aria-label={t('prefs.themeCurrent', { theme: t(`prefs.themes.${preference}`) })}>
            <Icon />
          </Button>
        </DropdownMenuTrigger>
      </Tooltip>
      <DropdownMenuContent>
        <DropdownMenuLabel>{t('prefs.theme')}</DropdownMenuLabel>
        <DropdownMenuRadioGroup value={preference} onValueChange={(v) => setPreference(v as ThemePreference)}>
          {THEMES.map((theme) => {
            const ItemIcon = THEME_ICON[theme]
            return (
              <DropdownMenuRadioItem key={theme} value={theme}>
                <ItemIcon />
                {t(`prefs.themes.${theme}`)}
              </DropdownMenuRadioItem>
            )
          })}
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

export function LanguageMenu() {
  const { t, i18n } = useTranslation()
  return (
    <DropdownMenu>
      <Tooltip content={t('prefs.language')}>
        <DropdownMenuTrigger asChild>
          <Button variant="ghost" size="icon" aria-label={t('prefs.language')}>
            <Languages />
          </Button>
        </DropdownMenuTrigger>
      </Tooltip>
      <DropdownMenuContent>
        <DropdownMenuLabel>{t('prefs.language')}</DropdownMenuLabel>
        <DropdownMenuRadioGroup value={i18n.resolvedLanguage} onValueChange={(lng) => void i18n.changeLanguage(lng)}>
          {LANGUAGES.map((language) => (
            <DropdownMenuRadioItem key={language.code} value={language.code} lang={language.code}>
              {language.label}
            </DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

/** Inline theme + language controls for the phone "More" sheet. */
export function InlinePreferences() {
  const { t, i18n } = useTranslation()
  const { preference, setPreference } = useTheme()
  return (
    <div className="grid gap-4">
      <div className="grid gap-2">
        <span id="pref-theme" className="text-sm font-medium text-fg-muted">
          {t('prefs.theme')}
        </span>
        <Segmented aria-labelledby="pref-theme" value={preference} onValueChange={(v) => setPreference(v as ThemePreference)} className="w-full">
          {THEMES.map((theme) => {
            const Icon = THEME_ICON[theme]
            return (
              <SegmentedItem key={theme} value={theme} className="flex-1 justify-center">
                <Icon />
                {t(`prefs.themes.${theme}`)}
              </SegmentedItem>
            )
          })}
        </Segmented>
      </div>
      <div className="grid gap-2">
        <span id="pref-lang" className="text-sm font-medium text-fg-muted">
          {t('prefs.language')}
        </span>
        <Segmented aria-labelledby="pref-lang" value={i18n.resolvedLanguage ?? 'en'} onValueChange={(lng) => void i18n.changeLanguage(lng)} className="w-full">
          {LANGUAGES.map((language) => (
            <SegmentedItem key={language.code} value={language.code} lang={language.code} className="flex-1 justify-center">
              {language.code === 'en' ? 'English' : 'Português'}
            </SegmentedItem>
          ))}
        </Segmented>
      </div>
    </div>
  )
}
