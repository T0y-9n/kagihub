import type { VaultEntry } from './types'

/**
 * Travel mode: while on, only folders marked "Safe for travel" (and what sits under them) stay on this
 * device's screens and integrations. The on/off choice is per device (localStorage), never synced; the
 * folder mark itself lives in the encrypted document. Nothing is removed from the encrypted store.
 */
export const TRAVEL_MODE_STORAGE_KEY = 'key-vault:travel-mode'

export function readTravelMode(): boolean {
  try { return localStorage.getItem(TRAVEL_MODE_STORAGE_KEY) === 'on' } catch { return false }
}

export function saveTravelMode(on: boolean): void {
  if (on) localStorage.setItem(TRAVEL_MODE_STORAGE_KEY, 'on')
  else localStorage.removeItem(TRAVEL_MODE_STORAGE_KEY)
}

/**
 * The single source that every list, search, quick access window, Auto-Type, extension, passkey and
 * audit consumer receives. Off returns the same array. On keeps marked folders, everything below them,
 * and the bare folders above a marked folder so the tree still reaches it.
 */
export function travelVisibleEntries(entries: VaultEntry[], on: boolean): VaultEntry[] {
  if (!on) return entries
  const byKey = new Map(entries.map(entry => [`${entry.space}:${entry.id}`, entry]))
  const parentOf = (entry: VaultEntry) => entry.parentId ? byKey.get(`${entry.space}:${entry.parentId}`) : undefined
  const marked = (entry: VaultEntry) => entry.kind === 'group' && entry.travelSafe === true
  const kept = new Set<string>()
  for (const entry of entries) {
    // Walk up, guarding against a broken (cyclic) parent chain.
    const seen = new Set<VaultEntry>()
    for (let current: VaultEntry | undefined = entry; current && !seen.has(current); current = parentOf(current)) {
      seen.add(current)
      if (marked(current)) { kept.add(`${entry.space}:${entry.id}`); break }
    }
  }
  // Folders on the way down to a marked folder stay, without their other contents.
  for (const entry of entries) {
    if (!marked(entry)) continue
    const seen = new Set<VaultEntry>()
    for (let current = parentOf(entry); current && !seen.has(current); current = parentOf(current)) {
      seen.add(current)
      kept.add(`${current.space}:${current.id}`)
    }
  }
  return entries.filter(entry => kept.has(`${entry.space}:${entry.id}`))
}

/**
 * Tools that read or rewrite the whole vault would show or carry the hidden items, so they stay closed
 * while travel mode is on.
 */
const WHOLE_VAULT_DIALOGS = new Set([
  'export', 'import', 'keepass-import', 'organize', 'categories', 'space-migration', 'tag-manager', 'use-only-share', 'app-deliveries',
])

export function travelModeAllowsDialog(dialog: string | null, on: boolean): boolean {
  return !on || dialog === null || !WHOLE_VAULT_DIALOGS.has(dialog)
}
