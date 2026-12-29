import { verifyVaultExportCredential } from '../export/vaultExport'
import { exportableForMember, parseShareState } from '../sharing/itemShares'
import { itemFieldValue } from '../vault/itemKinds'
import type { VaultEntry } from '../vault/types'
import { exportOpenSshPrivateKey, importOpenSshPrivateKey } from './opensshKey'
import { t } from '../../i18n/translate.ts'

/** The key type this app can sign with; every other type is stored as given. */
export function isSigningKeyType(keyType: string): boolean {
  return keyType === 'ssh-ed25519'
}

export interface VerifiedSshKeyExportInput {
  entry: VaultEntry
  passphrase: string
  keyFile: unknown
  envelope: Parameters<typeof verifyVaultExportCredential>[2]
  userId: string
}

/**
 * Re-checks the unlock credentials, then returns the selected SSH key: an Ed25519 key as unencrypted
 * OpenSSH text, any other type exactly as it was stored. Throws VaultExportAuthenticationError on wrong credentials and
 * refuses keys that were shared with this member.
 */
export async function createVerifiedSshKeyExport(input: VerifiedSshKeyExportInput): Promise<string> {
  const document = await verifyVaultExportCredential(input.passphrase, input.keyFile, input.envelope, input.userId)
  // Same rule as the vault export: an item shared with this member stays out of their exports.
  if (exportableForMember([input.entry], parseShareState(document.settings), input.userId).length === 0) {
    throw new Error(t('共有でもらった鍵は書き出せません。'))
  }
  const stored = itemFieldValue(input.entry, 'ssh-private-key')
  // Only Ed25519 is re-encoded on import. The others are kept as given, possibly still locked by their own
  // passphrase, so they go back out untouched; refusing them would leave no way to get the key out again.
  if (!isSigningKeyType(itemFieldValue(input.entry, 'ssh-key-type'))) {
    if (!stored) throw new Error(t('この項目には秘密鍵が入っていません。'))
    return stored
  }
  const material = await importOpenSshPrivateKey(stored, '')
  return exportOpenSshPrivateKey(material)
}
