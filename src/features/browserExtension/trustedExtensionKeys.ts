import { isIdentityUuid } from '../../core/identityUuid'
import type { VaultSettings } from '../../core/types'
import { isToken, type StoredDesktopSigningKey } from '../../../extension/desktop-trust.js'

export type TrustedExtensionKeys = Record<string, string>

// Approvals given before both screens showed a number (`desktopExtensionTrust:`) are not read: nobody could tell
// whose key was approved, so every extension connects once more.
function settingKey(installationId: string): string {
  return `desktopExtensionPairing:${installationId}`
}

function signingSettingKey(installationId: string): string {
  return `desktopExtensionSigningKey:${installationId}`
}

/** The key this installation signs its answers to the extension with. A synced copy on another PC is not used there. */
export function readDesktopSigningKey(settings: VaultSettings, installationId: string): StoredDesktopSigningKey | null {
  const value = settings[signingSettingKey(installationId)] as Partial<StoredDesktopSigningKey> | undefined
  return value && isToken(value.publicKey) && typeof value.pkcs8 === 'string' ? { publicKey: value.publicKey, pkcs8: value.pkcs8 } : null
}

export function desktopSigningKeySettings(installationId: string, key: StoredDesktopSigningKey): VaultSettings {
  return { [signingSettingKey(installationId)]: { publicKey: key.publicKey, pkcs8: key.pkcs8 } }
}

export function readTrustedExtensionKeys(settings: VaultSettings, installationId: string): TrustedExtensionKeys {
  const value = settings[settingKey(installationId)]
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {}
  return Object.fromEntries(Object.entries(value).filter(([id, fingerprint]) =>
    isIdentityUuid(id) && typeof fingerprint === 'string' && /^[0-9a-f]{64}$/u.test(fingerprint),
  ))
}

export function trustedExtensionKeysSettings(installationId: string, trusted: TrustedExtensionKeys): VaultSettings {
  return { [settingKey(installationId)]: trusted }
}
