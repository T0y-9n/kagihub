import { invoke, isTauri } from '@tauri-apps/api/core'
import { itemFieldValue } from '../vault/itemKinds'
import type { VaultEntry } from '../vault/types'
import { t, tKey } from '../../i18n/translate.ts'

// KagiHub as a Windows 11 passkey provider. The Rust side is passkey_provider_setup.rs.

export type WindowsProviderState = 'missing' | 'not_registered' | 'disabled' | 'enabled' | 'error' | 'unavailable'

export interface WindowsProviderStatus {
  state: WindowsProviderState
  developer_mode: boolean
  message: string
}

/** What Windows keeps in its list of Key-Vault passkeys. No private key, no counter. */
export interface WindowsProviderCredential {
  credential_id: string
  rp_id: string
  rp_name: string
  user_id: string
  user_name: string
  user_display_name: string
}

const UNAVAILABLE: WindowsProviderStatus = { state: 'unavailable', developer_mode: false, message: tKey('デスクトップ版だけで使えます。') }

/** Imported passkeys may carry standard base64; Windows is given base64url without padding. */
export function toBase64Url(value: string): string {
  return value.trim().replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export function providerCredentials(entries: readonly VaultEntry[]): WindowsProviderCredential[] {
  const seen = new Set<string>()
  return entries.filter(entry => entry.kind === 'passkey').flatMap(entry => {
    const credentialId = toBase64Url(itemFieldValue(entry, 'passkey-credential-id'))
    const userId = toBase64Url(itemFieldValue(entry, 'passkey-user-handle'))
    const rpId = itemFieldValue(entry, 'passkey-rp-id').trim()
    if (!credentialId || !userId || !rpId || !/^[A-Za-z0-9_-]+$/.test(credentialId + userId) || seen.has(credentialId)) return []
    seen.add(credentialId)
    const userName = itemFieldValue(entry, 'passkey-username').trim()
    return [{
      credential_id: credentialId,
      rp_id: rpId,
      rp_name: entry.title.trim() || rpId,
      user_id: userId,
      user_name: userName,
      user_display_name: userName,
    }]
  }).sort((a, b) => a.credential_id.localeCompare(b.credential_id))
}

/** Same list, same key: lets the app skip a sync when nothing Windows sees has changed. */
export function providerCredentialsKey(credentials: readonly WindowsProviderCredential[]): string {
  return JSON.stringify(credentials)
}

const ERROR_TEXT: Record<string, string> = {
  PASSKEY_PROVIDER_NEEDS_DEVELOPER_MODE: tKey('まだ署名の無い版なので、Windows の 設定 > システム > 開発者向け の「開発者モード」を オン にしてから試してください。'),
  PASSKEY_PROVIDER_MISSING: tKey('この版には Windows のパスキー提供元が入っていません。'),
}

export function providerErrorText(code: unknown): string {
  const text = typeof code === 'string' ? code : ''
  const known = ERROR_TEXT[text.split(' ')[0] ?? '']
  if (known) return t(known)
  if (text.startsWith('PASSKEY_PROVIDER_PACKAGE')) return t('Windows が登録を断りました。{value}', { value: text.slice('PASSKEY_PROVIDER_PACKAGE'.length).trim() })
  return t('Windows のパスキー提供元を切り替えられませんでした（{value}）。', { value: text || t('理由不明') })
}

export async function windowsProviderStatus(): Promise<WindowsProviderStatus> {
  if (!isTauri()) return { ...UNAVAILABLE, message: t(UNAVAILABLE.message) }
  return invoke<WindowsProviderStatus>('passkey_provider_status')
}

export async function setWindowsProvider(enabled: boolean): Promise<WindowsProviderStatus> {
  if (!isTauri()) return { ...UNAVAILABLE, message: t(UNAVAILABLE.message) }
  return invoke<WindowsProviderStatus>('passkey_provider_set', { enabled })
}

export async function syncWindowsProvider(credentials: readonly WindowsProviderCredential[]): Promise<number> {
  if (!isTauri()) return 0
  return invoke<number>('passkey_provider_sync', { credentials })
}
