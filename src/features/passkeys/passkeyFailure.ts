import { t } from '../../i18n/translate'
import type { NativePasskeyRequest } from './nativePasskey'

/**
 * Why Key-Vault did not answer a passkey request. Windows and the browser only learn "cancelled", so
 * without this the person and the next investigation cannot tell a refused save from a wrong key.
 */
export const PASSKEY_FAILURES = [
  'expired', 'origin', 'excluded', 'no-passkey', 'incomplete', 'busy', 'changed', 'verify', 'sign', 'save', 'answer', 'dismissed',
] as const
export type PasskeyFailure = typeof PASSKEY_FAILURES[number]

export interface PasskeyFailureRecord { at: string; type: NativePasskeyRequest['type']; reason: PasskeyFailure }

const STORAGE_KEY = 'key-vault:passkey-failures'
const KEPT = 20

export function passkeyFailureMessage(reason: PasskeyFailure): string {
  switch (reason) {
    case 'expired': return t('パスキーの確認の時間が切れました。サイトでもう一度お試しください。')
    case 'origin': return t('パスキーの要求元がサイトと合わないため、使いませんでした。')
    case 'excluded': return t('このサイトのパスキーは、もう金庫にあります。')
    case 'no-passkey': return t('このサイトで使えるパスキーが金庫に見つかりません。')
    case 'incomplete': return t('このパスキーの登録に欠けている欄があります。サイトで作り直してください。')
    case 'busy': return t('金庫の保存中だったため、パスキーを使えませんでした。もう一度お試しください。')
    case 'changed': return t('確認の途中で金庫が更新されたため、パスキーを使えませんでした。もう一度お試しください。')
    case 'verify': return t('このサイトは本人確認を求めています。確かめられなかったため、パスキーを使いませんでした。サイトでもう一度お試しください。')
    case 'sign': return t('パスキーの署名を作れませんでした。')
    case 'save': return t('パスキーの記録を金庫に保存できませんでした。施錠して解錠し直してから、もう一度お試しください。')
    case 'answer': return t('パスキーの返事をブラウザへ渡せませんでした。サイトでもう一度お試しください。')
    case 'dismissed': return t('パスキーを使わずに閉じました。')
  }
}

/** The stored list with one more record. A list that cannot be read is started over. */
export function appendPasskeyFailure(stored: string | null, record: PasskeyFailureRecord): string {
  let kept: unknown
  try { kept = JSON.parse(stored ?? '[]') } catch { kept = [] }
  return JSON.stringify([...(Array.isArray(kept) ? kept : []), record].slice(-KEPT))
}

/** Kept outside the vault because a refused save is one of the reasons. No site, account or key is written. */
export function notePasskeyFailure(type: NativePasskeyRequest['type'], reason: PasskeyFailure): void {
  try {
    localStorage.setItem(STORAGE_KEY, appendPasskeyFailure(localStorage.getItem(STORAGE_KEY), { at: new Date().toISOString(), type, reason }))
  } catch { /* A full or blocked storage must not stop the answer to Windows. */ }
}
