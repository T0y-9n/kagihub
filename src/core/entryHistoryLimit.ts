import { MAX_ENTRY_HISTORY_PER_ITEM, type VaultEntryVersion, type VaultSettings } from './types'

/**
 * How many earlier versions each item keeps (KeePass "HistoryMaxItems"). The choice lives in the
 * encrypted space document's settings so it syncs with the space; `null` keeps every version.
 */
export type EntryHistoryLimit = number | null

export const ENTRY_HISTORY_LIMIT_SETTING = 'entryHistoryLimit'
/** A vault that never chose keeps the fixed cap it always had. */
export const DEFAULT_ENTRY_HISTORY_LIMIT: EntryHistoryLimit = MAX_ENTRY_HISTORY_PER_ITEM
export const ENTRY_HISTORY_LIMIT_CHOICES: readonly EntryHistoryLimit[] = [5, 10, MAX_ENTRY_HISTORY_PER_ITEM, 30, 100, null]
/** Upper bound accepted from storage or another device, so a corrupt value cannot mean "keep forever". */
const MAX_STORED_LIMIT = 10_000

interface StoredEntryHistoryLimit {
  maxItems: EntryHistoryLimit
  updatedAt: string
}

function validLimit(value: unknown): value is EntryHistoryLimit {
  return value === null || (typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= MAX_STORED_LIMIT)
}

function storedLimit(settings: VaultSettings | undefined): StoredEntryHistoryLimit | null {
  const raw = settings?.[ENTRY_HISTORY_LIMIT_SETTING]
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return null
  const { maxItems, updatedAt } = raw as Record<string, unknown>
  if (typeof updatedAt !== 'string' || Number.isNaN(Date.parse(updatedAt)) || !validLimit(maxItems)) return null
  return { maxItems, updatedAt }
}

/** The limit this space applies; anything unreadable falls back to the default rather than to "unlimited". */
export function readEntryHistoryLimit(settings?: VaultSettings): EntryHistoryLimit {
  const stored = storedLimit(settings)
  return stored ? stored.maxItems : DEFAULT_ENTRY_HISTORY_LIMIT
}

/** Settings fragment recording a new choice; the instant lets two devices agree on the later one. */
export function entryHistoryLimitSettings(maxItems: EntryHistoryLimit, at: string): VaultSettings {
  if (!validLimit(maxItems)) throw new RangeError('History limit must be a positive whole number or unlimited')
  return { [ENTRY_HISTORY_LIMIT_SETTING]: { maxItems, updatedAt: at } }
}

/** Sync rule for the setting: the more recent choice wins regardless of which device is local. */
export function mergeEntryHistoryLimitSettings(local: VaultSettings, remote: VaultSettings): VaultSettings {
  const localLimit = storedLimit(local)
  const remoteLimit = storedLimit(remote)
  const chosen = !localLimit ? remoteLimit : !remoteLimit ? localLimit
    : remoteLimit.updatedAt > localLimit.updatedAt ? remoteLimit : localLimit
  return chosen ? { [ENTRY_HISTORY_LIMIT_SETTING]: { ...chosen } } : {}
}

/** Newest first: higher revision, then later instant, then id for a stable order. */
export function compareEntryVersionsNewestFirst(left: VaultEntryVersion, right: VaultEntryVersion): number {
  return right.revision - left.revision || right.updatedAt.localeCompare(left.updatedAt) || left.id.localeCompare(right.id)
}

/**
 * Group versions by item, order each group newest first and keep at most `capFor(entryId)` of it
 * (`null` keeps the whole group). Items keep the order in which they first appear.
 */
export function keepNewestEntryVersions(
  versions: readonly VaultEntryVersion[], capFor: (entryId: string) => EntryHistoryLimit,
): VaultEntryVersion[] {
  const byEntry = new Map<string, VaultEntryVersion[]>()
  for (const version of versions) byEntry.set(version.entryId, [...(byEntry.get(version.entryId) ?? []), version])
  return [...byEntry.entries()].flatMap(([entryId, items]) => {
    const sorted = [...items].sort(compareEntryVersionsNewestFirst)
    const cap = capFor(entryId)
    return cap === null ? sorted : sorted.slice(0, cap)
  })
}

/** Every item trimmed to the same limit (the "trim now" action and its count). */
export function trimEntryVersions(versions: readonly VaultEntryVersion[], limit: EntryHistoryLimit): VaultEntryVersion[] {
  return keepNewestEntryVersions(versions, () => limit)
}
