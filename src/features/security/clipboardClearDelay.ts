/**
 * How long a copied secret stays on the clipboard (KeePass / KeePassXC "Clear clipboard after",
 * 1Password and Bitwarden "Clear clipboard"). The choice lives in the encrypted settings of the
 * personal document, never in localStorage, and is read once the vault is unlocked.
 * 'never' only switches off the timed clear: locking the vault still empties the clipboard.
 */
import type { VaultSettings } from '../../core'
import { t } from '../../i18n/translate'

export type ClipboardClearSeconds = 10 | 20 | 30 | 60 | 90 | 'never'

export const CLIPBOARD_CLEAR_CHOICES: readonly ClipboardClearSeconds[] = [10, 20, 30, 60, 90, 'never']
export const DEFAULT_CLIPBOARD_CLEAR: ClipboardClearSeconds = 30
export const CLIPBOARD_CLEAR_SETTING = 'clipboardClearSeconds'

export function clipboardClearLabel(choice: ClipboardClearSeconds): string {
  return choice === 'never' ? t('消さない') : t('{choice}秒', { choice })
}

/** The tail of a copy notice: what happens to the copy with the current choice. */
export function clipboardClearPhrase(choice: ClipboardClearSeconds): string {
  return choice === 'never' ? t('ロックするまで残します') : t('{choice}秒後に消します', { choice })
}

/** The stored choice, or the default when nothing (or something unknown) is stored. */
export function clipboardClearFromSettings(settings: VaultSettings | undefined): ClipboardClearSeconds {
  const value = settings?.[CLIPBOARD_CLEAR_SETTING]
  return CLIPBOARD_CLEAR_CHOICES.find(choice => choice === value) ?? DEFAULT_CLIPBOARD_CLEAR
}

export function clipboardClearSettings(choice: ClipboardClearSeconds): VaultSettings {
  return { [CLIPBOARD_CLEAR_SETTING]: choice }
}
