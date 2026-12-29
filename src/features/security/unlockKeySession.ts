import { clearVaultSession, type VaultSession } from '../../storage/vaultPersistence'

/** Clears every superseded in-memory DEK holder after the local key rotation is already committed. */
export function adoptChangedUnlockKeySession(
  active: VaultSession,
  current: VaultSession | null,
  replacement: VaultSession,
): VaultSession | null {
  if (!current) {
    for (const session of new Set([active, replacement])) clearVaultSession(session)
    return null
  }
  for (const session of new Set([active, current])) {
    if (session !== replacement) clearVaultSession(session)
  }
  return replacement
}
