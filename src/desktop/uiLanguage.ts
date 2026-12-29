import { invoke, isTauri } from '@tauri-apps/api/core'
import { getLocale, subscribe } from '../i18n/translate.ts'

/** Tells the desktop side which language the page shows, now and on every change (src-tauri/src/ui_text.rs). */
export function followUiLanguage(): void {
  if (!isTauri()) return
  const report = () => {
    invoke('set_ui_language', { locale: getLocale() })
      .catch(() => console.error('[KagiHub] the desktop did not accept the language'))
  }
  report()
  subscribe(report)
}
