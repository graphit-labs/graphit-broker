import type { i18n as I18n } from 'i18next'

/** Labels of the dev-only mock controls; registered only in dev and tests, never shipped. */
const STRINGS = {
  en: { captcha: "I'm not a robot (mock CAPTCHA)", title: 'Mock server', user: 'Signed in as', admin: 'Ana (admin)', plainUser: 'Bruno (member)', data: 'Data', scenarios: { normal: 'Normal', empty: 'Empty', error: 'Errors' } },
  'pt-BR': { captcha: 'Não sou um robô (CAPTCHA simulado)', title: 'Servidor simulado', user: 'Conectado como', admin: 'Ana (admin)', plainUser: 'Bruno (membro)', data: 'Dados', scenarios: { normal: 'Normal', empty: 'Vazio', error: 'Erros' } },
}

export function registerMockStrings(i18n: I18n) {
  for (const [lng, mock] of Object.entries(STRINGS)) i18n.addResourceBundle(lng, 'translation', { mock }, true, true)
}
