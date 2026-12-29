import type { VaultSettings } from '../../core'
import { t } from '../../i18n/translate'

/**
 * Saved searches (1Password / KeePassXC "Saved searches"): a named search-box query.
 *
 * Stored in the personal space's encrypted settings, so the list belongs to the user alone even
 * though the query may match shared items. The query grammar (searchQuery.ts) has no term that
 * looks inside password or other secret values, so a saved query never needs secret-stripping.
 */
export interface SavedSearch {
  id: string
  name: string
  query: string
}

export const SAVED_SEARCH_LIMIT = 20
export const SAVED_SEARCHES_SETTING = 'savedSearches'

function record(value: unknown): SavedSearch | null {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return null
  const item = value as Record<string, unknown>
  if (typeof item.id !== 'string' || !item.id || typeof item.query !== 'string') return null
  const query = item.query.trim()
  if (!query) return null
  const name = typeof item.name === 'string' && item.name.trim() ? item.name.trim() : query
  return { id: item.id, name, query }
}

/**
 * Read the list, dropping malformed records and repeated ids. Two devices may have saved more than the limit
 * together, and the next save stores what was read, so a longer list is read whole; only adding is limited.
 */
export function savedSearchesFromSettings(settings: VaultSettings | undefined): SavedSearch[] {
  const raw = settings?.[SAVED_SEARCHES_SETTING]
  if (!Array.isArray(raw)) return []
  const seen = new Set<string>()
  const result: SavedSearch[] = []
  for (const value of raw) {
    const item = record(value)
    if (!item || seen.has(item.id)) continue
    seen.add(item.id)
    result.push(item)
  }
  return result
}

/** The settings patch that replaces the whole list (passed to saveLocalVault as personal settings). */
export function savedSearchesSettings(list: readonly SavedSearch[]): VaultSettings {
  return { [SAVED_SEARCHES_SETTING]: list.map(item => ({ ...item })) }
}

export function addSavedSearch(list: readonly SavedSearch[], name: string, query: string, id: string = crypto.randomUUID()): SavedSearch[] {
  const trimmedQuery = query.trim()
  if (!trimmedQuery) throw new Error(t('検索の語が空なので保存できません。'))
  if (list.length >= SAVED_SEARCH_LIMIT) throw new Error(t('保存できる検索は {SAVED_SEARCH_LIMIT} 件までです。', { SAVED_SEARCH_LIMIT }))
  return [...list, { id, name: name.trim() || trimmedQuery, query: trimmedQuery }]
}

export function renameSavedSearch(list: readonly SavedSearch[], id: string, name: string): SavedSearch[] {
  const trimmed = name.trim()
  if (!trimmed) throw new Error(t('名前が空です。'))
  return list.map(item => item.id === id ? { ...item, name: trimmed } : item)
}

export function removeSavedSearch(list: readonly SavedSearch[], id: string): SavedSearch[] {
  return list.filter(item => item.id !== id)
}

/** Swap one search with its neighbour; at either end the list is returned unchanged. */
export function moveSavedSearch(list: readonly SavedSearch[], id: string, direction: -1 | 1): SavedSearch[] {
  const index = list.findIndex(item => item.id === id)
  const target = index + direction
  if (index < 0 || target < 0 || target >= list.length) return [...list]
  const next = [...list]
  ;[next[index], next[target]] = [next[target]!, next[index]!]
  return next
}
