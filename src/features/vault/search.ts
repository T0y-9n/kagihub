import { entryMatchesSearchQuery } from './entrySearch'
import type { VaultEntry } from './types'

export function entryMatchesSearch(
  entry: VaultEntry,
  allEntries: readonly VaultEntry[],
  query: string,
  fields: 'all' | 'title-url' = 'all',
): boolean {
  return entryMatchesSearchQuery(entry, query, allEntries, fields === 'title-url' ? 'quick' : 'full')
}
