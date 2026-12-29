import type { VaultEntry } from './types'

export class TreeValidationError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'TreeValidationError'
  }
}

function entryMap(entries: readonly VaultEntry[]): Map<string, VaultEntry> {
  const map = new Map<string, VaultEntry>()
  for (const entry of entries) {
    if (map.has(entry.id)) throw new TreeValidationError(`Duplicate entry id: ${entry.id}`)
    map.set(entry.id, entry)
  }
  return map
}

export function validateEntryTree(entries: readonly VaultEntry[]): void {
  const map = entryMap(entries)
  for (const entry of entries) {
    if (entry.parentId === entry.id) throw new TreeValidationError(`Entry cannot be its own parent: ${entry.id}`)
    if (entry.parentId !== null && !map.has(entry.parentId)) {
      throw new TreeValidationError(`Missing parent ${entry.parentId} for entry ${entry.id}`)
    }

    const visited = new Set<string>([entry.id])
    let parentId = entry.parentId
    while (parentId !== null) {
      if (visited.has(parentId)) throw new TreeValidationError(`Cycle detected at entry ${parentId}`)
      visited.add(parentId)
      parentId = map.get(parentId)?.parentId ?? null
    }
  }
}

export function moveEntry(
  entries: readonly VaultEntry[],
  entryId: string,
  newParentId: string | null,
  update?: Pick<VaultEntry, 'updatedAt' | 'updatedByDeviceId'>,
): VaultEntry[] {
  const map = entryMap(entries)
  const entry = map.get(entryId)
  if (!entry) throw new TreeValidationError(`Entry not found: ${entryId}`)
  if (newParentId !== null && !map.has(newParentId)) throw new TreeValidationError(`Parent not found: ${newParentId}`)
  if (entryId === newParentId) throw new TreeValidationError('Entry cannot be its own parent')

  let ancestorId = newParentId
  while (ancestorId !== null) {
    if (ancestorId === entryId) throw new TreeValidationError('Move would create a cycle')
    ancestorId = map.get(ancestorId)?.parentId ?? null
  }

  const moved = entries.map((candidate) =>
    candidate.id === entryId
      ? {
          ...candidate,
          parentId: newParentId,
          revision: candidate.revision + 1,
          ...(update ?? {}),
        }
      : candidate,
  )
  validateEntryTree(moved)
  return moved
}

export function getEntryAncestors(entries: readonly VaultEntry[], entryId: string): VaultEntry[] {
  const map = entryMap(entries)
  const entry = map.get(entryId)
  if (!entry) throw new TreeValidationError(`Entry not found: ${entryId}`)
  const result: VaultEntry[] = [entry]
  const visited = new Set<string>([entryId])
  let parentId = entry.parentId
  while (parentId !== null) {
    if (visited.has(parentId)) throw new TreeValidationError('Cycle detected while building path')
    const parent = map.get(parentId)
    if (!parent) throw new TreeValidationError(`Missing parent: ${parentId}`)
    visited.add(parentId)
    result.push(parent)
    parentId = parent.parentId
  }
  return result.reverse()
}

export function getEntryPath(entries: readonly VaultEntry[], entryId: string, separator = ' / '): string {
  return getEntryAncestors(entries, entryId).map((entry) => entry.title).join(separator)
}
