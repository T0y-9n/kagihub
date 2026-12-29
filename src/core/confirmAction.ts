import { invoke, isTauri } from '@tauri-apps/api/core'
import { t } from '../i18n/index.ts'

/**
 * Asks the person OK / Cancel and resolves only once they answer.
 *
 * In the desktop app window.confirm is not a real confirm: tauri-plugin-dialog 2.7 replaces it with an
 * async function that calls a `confirm` command the plugin does not have, so it returns a Promise
 * (truthy) at once and no dialog ever opens. From 2026-11-18 to 2026-12-04 every `!window.confirm(...)`
 * guard in the app therefore let the action through. This calls the plugin's `message` command the way
 * its own `confirm` helper does (buttons OkCancel, answer "Ok"). Anything other than a clear OK -
 * including a failed call - counts as No, so a broken dialog never approves.
 */
export async function confirmAction(message: string): Promise<boolean> {
  if (!isTauri()) return window.confirm(message)
  try {
    const answer = await invoke<string>('plugin:dialog|message', { message, title: t('鍵ハブ'), kind: 'warning', buttons: 'OkCancel' })
    return answer === 'Ok'
  } catch {
    return false
  }
}
