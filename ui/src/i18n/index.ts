import i18n from 'i18next'
import LanguageDetector from 'i18next-browser-languagedetector'
import { initReactI18next } from 'react-i18next'
import en from './locales/en.json'
import ptBR from './locales/pt-BR.json'

export const LANGUAGES = [
  { code: 'en', label: 'English' },
  { code: 'pt-BR', label: 'Português (Brasil)' },
] as const
export type Language = (typeof LANGUAGES)[number]['code']

void i18n
  .use(LanguageDetector)
  .use(initReactI18next)
  .init({
    resources: { en: { translation: en }, 'pt-BR': { translation: ptBR } },
    supportedLngs: ['en', 'pt-BR'],
    fallbackLng: 'en',
    // Any Portuguese browser locale (pt, pt-PT, pt-BR) gets the Brazilian text.
    detection: {
      order: ['localStorage', 'navigator'],
      lookupLocalStorage: 'broker.lang',
      caches: ['localStorage'],
      convertDetectedLanguage: (lng: string) => (lng.toLowerCase().startsWith('pt') ? 'pt-BR' : lng.split('-')[0]),
    },
    interpolation: { escapeValue: false },
    // Keys such as "rights.storage:read" contain colons; they are not namespaces.
    nsSeparator: false,
    returnNull: false,
  })

const syncLang = (lng: string) => {
  if (typeof document !== 'undefined') document.documentElement.lang = lng
}
syncLang(i18n.resolvedLanguage ?? 'en')
i18n.on('languageChanged', syncLang)

export default i18n
