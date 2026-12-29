import type { VaultSettings } from '../../core'
import type { VaultEntry } from './types'
import { t } from '../../i18n/translate'

/**
 * "Recently used" (1Password Recently used / KeePass last access time).
 *
 * The last use of each item is kept as an `id -> ISO instant` map in the personal space's encrypted
 * settings, not on the item: writing it on the item would bump the item on every copy and add sync
 * conflicts, and in a shared space it would tell other members when this person used the item.
 * The map never goes to localStorage. It holds no secret, only item ids and instants.
 */
export type RecentUseMap = ReadonlyMap<string, string>

export const RECENT_USE_LIMIT = 500
export const RECENT_USE_SETTING = 'recentUse'

function instant(value: unknown): number {
  return typeof value === 'string' ? Date.parse(value) : Number.NaN
}

/** Keep the newest `RECENT_USE_LIMIT` uses, newest first. */
function capped(pairs: Iterable<[string, string]>): Map<string, string> {
  const sorted = [...pairs].sort((left, right) => instant(right[1]) - instant(left[1]))
  return new Map(sorted.slice(0, RECENT_USE_LIMIT))
}

/** Read the map from settings, dropping malformed instants, capped at the limit. */
export function recentUseFromSettings(settings: VaultSettings | undefined): Map<string, string> {
  const raw = settings?.[RECENT_USE_SETTING]
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return new Map()
  const pairs: [string, string][] = []
  for (const [id, value] of Object.entries(raw as Record<string, unknown>)) {
    if (id && Number.isFinite(instant(value))) pairs.push([id, value as string])
  }
  return capped(pairs)
}

/** The settings patch that replaces the whole map (passed to saveLocalVault as personal settings). */
export function recentUseSettings(map: RecentUseMap): VaultSettings {
  return { [RECENT_USE_SETTING]: Object.fromEntries(capped(map)) }
}

/** Record one use; an older instant than the one already kept is ignored. */
export function recordRecentUse(map: RecentUseMap, id: string, at: string): Map<string, string> {
  const next = new Map(map)
  const kept = instant(next.get(id))
  if (!(Number.isFinite(kept) && kept >= instant(at))) next.set(id, at)
  return capped(next)
}

/** Merge two maps, keeping the later use of each item. */
export function mergeRecentUse(left: RecentUseMap, right: RecentUseMap): Map<string, string> {
  let merged = new Map(left)
  for (const [id, at] of right) merged = recordRecentUse(merged, id, at)
  return capped(merged)
}

/** The later of the item's own `lastUsedAt` (from older saves and password capture) and the personal map. */
export function entryLastUsedAt(entry: Pick<VaultEntry, 'id' | 'lastUsedAt'>, map?: RecentUseMap): string | undefined {
  const fromMap = map?.get(entry.id)
  const own = entry.lastUsedAt
  if (!fromMap) return own
  if (!own) return fromMap
  return instant(own) > instant(fromMap) ? own : fromMap
}

/** "Today" or "N days ago"; a future instant (clock skew between devices) reads as today. */
export function lastUsedLabel(at: string, now: Date = new Date()): string {
  const days = Math.floor((now.getTime() - instant(at)) / 86_400_000)
  return days >= 1 ? t('{days}日前', { days }) : t('今日')
}
