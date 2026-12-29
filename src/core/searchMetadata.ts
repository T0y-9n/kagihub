import type { EntrySearchTerms, VaultEntry } from './types'
import type { SearchMetadata } from '../../shared/search-contract'
import { normalizeUrl } from './url'
export type { SearchCandidate, SearchCandidateResult, SearchMatchReason, SearchMetadata } from '../../shared/search-contract'

export function copyEntrySearchTerms(entry: EntrySearchTerms, previous?: EntrySearchTerms): EntrySearchTerms {
  const aliases = entry.searchAliases ?? previous?.searchAliases
  const purpose = entry.searchPurpose ?? previous?.searchPurpose
  return {
    ...(Array.isArray(aliases) ? { searchAliases: aliases.filter(alias => typeof alias === 'string') } : {}),
    ...(typeof purpose === 'string' ? { searchPurpose: purpose } : {}),
  }
}

export function projectSearchMetadata(entry: Pick<VaultEntry, 'kind' | 'title' | 'urls' | keyof EntrySearchTerms>): SearchMetadata | null {
  if (entry.kind !== 'login' || typeof entry.title !== 'string') return null
  const hosts = new Set<string>()
  for (const rule of entry.urls) {
    try {
      hosts.add(new URL(normalizeUrl(rule.url)).hostname)
    } catch {
      // Invalid, non-web and credential-bearing URLs contribute no search terms.
    }
  }
  const { searchAliases, searchPurpose } = copyEntrySearchTerms(entry)
  return { title: entry.title, aliases: searchAliases ?? [], purpose: searchPurpose ?? '', hosts: [...hosts] }
}
