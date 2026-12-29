import type { SpaceKind, VaultEntry } from './types'

/**
 * Returns the array with every item in `from` moved to `to`. Order and other items are unchanged.
 *
 * Only moving a whole space is allowed, because moving part of one would leave items without their parent.
 * Moving everything keeps the `parentId` relationships intact.
 * This is a migration for data imported into the wrong place; once migrated, it can be deleted with its
 * caller.
 */
export function moveAllEntries(entries: VaultEntry[], from: SpaceKind, to: SpaceKind): VaultEntry[] {
  if (from === to) return entries
  return entries.map((entry) => (entry.space === from ? { ...entry, space: to } : entry))
}
