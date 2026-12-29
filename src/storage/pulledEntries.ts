import type { VaultEntry } from '../features/vault/types'
import type { VaultSession } from './vaultPersistence'

interface Pulled { session: VaultSession; entries?: VaultEntry[]; replacedSpaces?: readonly VaultEntry['space'][] }

/**
 * The open vault after a synchronization. Both halves are taken over together: the new session with the
 * items from before it reads as "the other device's items were deleted here" in the next save.
 */
export function withPulledEntries(entries: VaultEntry[], pulled: Pulled): { session: VaultSession; entries: VaultEntry[] } {
  if (!pulled.entries) return { session: pulled.session, entries }
  const updated = new Set(pulled.replacedSpaces ?? pulled.entries.map((entry) => entry.space))
  return { session: pulled.session, entries: [...entries.filter((entry) => !updated.has(entry.space)), ...pulled.entries] }
}
