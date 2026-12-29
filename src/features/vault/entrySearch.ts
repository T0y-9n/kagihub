import { entryColorMatches } from './entryColor'
import { nearestExpiryDays } from './dateExpiry'
import { itemSearchText, kindLabel } from './itemKinds'
import { normalizeSearchValue, parseSearchQuery, type SearchQueryTerm } from './searchQuery'
import { getIndexedEntryPath, type VaultEntry } from './types'

export type EntrySearchScope = 'full' | 'quick'

const USER_FIELD_PURPOSES = new Set(['username', 'email', 'account-id', 'server-username', 'passkey-username'])

function includes(values: readonly string[], term: string): boolean {
  return values.some(value => normalizeSearchValue(value).includes(term))
}

function noteValues(entry: VaultEntry): string[] {
  return [entry.description, ...(entry.kind === 'note'
    ? entry.fields.filter(field => field.purpose === 'note-body' && !field.sensitive).map(field => field.value)
    : [])]
}

function userValues(entry: VaultEntry): string[] {
  return entry.fields.filter(field => !field.sensitive && USER_FIELD_PURPOSES.has(field.purpose)).map(field => field.value)
}

// Expiry terms count the nearest of the general expiry and every readable card, identity or license
// expiry field (`dateExpiry.ts`). A field whose date cannot be read never matches either term.
function matchesState(entry: VaultEntry, term: SearchQueryTerm, now: Date): boolean {
  if (term.field === 'expiring') {
    // Already expired items are left to `is:expired`, so the two terms do not overlap.
    const days = nearestExpiryDays(entry, now)
    return days !== null && days >= 0 && days <= Number(term.value)
  }
  if (term.field === 'is' && term.value === 'expired') {
    const days = nearestExpiryDays(entry, now)
    return days !== null && days < 0
  }
  if (term.field === 'is') return term.value === 'favorite' ? entry.favorite : Boolean(entry.archived)
  if (term.field !== 'has') return false
  if (term.value === 'totp') return entry.fields.some(field => field.purpose === 'otp-secret' && field.value !== '')
  if (term.value === 'attachment') return Boolean(entry.attachments?.length)
  if (term.value === 'passkey') return entry.kind === 'passkey'
  return entry.kind === 'ssh-key'
}

function matchesTerm(entry: VaultEntry, pathFor: (id: string) => string, term: SearchQueryTerm, scope: EntrySearchScope, now: Date): boolean {
  if (term.field === 'is' || term.field === 'has' || term.field === 'expiring') return matchesState(entry, term, now)
  // Colors match whole names only: a partial `color:` value must not pick up a different color.
  if (term.field === 'color') return entryColorMatches(entry.color, term.value)
  const values = term.field === 'title' ? [entry.title]
    : term.field === 'url' ? [entry.url, ...(entry.urlRules ?? []).map(rule => rule.url)]
      : term.field === 'tag' ? entry.tags
        : term.field === 'note' ? noteValues(entry)
          : term.field === 'user' ? userValues(entry)
            : term.field === 'kind' ? [entry.kind, kindLabel(entry.kind)]
              : term.field === 'space' ? [entry.space, entry.space === 'shared' ? /* i18n-data */ '共有' : /* i18n-data */ '個人']
                : scope === 'quick' ? [entry.title, entry.url]
                  : [entry.title, entry.description, entry.url, entry.ownerLabel, entry.environment, entry.tags.join(' '),
                    pathFor(entry.id), itemSearchText(entry)]
  return includes(values, term.value)
}

function createEntrySearchMatcher(terms: readonly SearchQueryTerm[], allEntries: readonly VaultEntry[], scope: EntrySearchScope, now: Date): (entry: VaultEntry) => boolean {
  if (scope === 'quick' && terms.some(term => term.field !== 'any' && term.field !== 'title' && term.field !== 'url')) return () => false

  let byId: Map<string, VaultEntry> | undefined
  const pathFor = (id: string) => {
    byId ??= new Map(allEntries.map(entry => [entry.id, entry]))
    return getIndexedEntryPath(byId, id).map(entry => entry.title).join(' / ')
  }

  return entry => terms.every(term => {
    const matched = matchesTerm(entry, pathFor, term, scope, now)
    return term.excluded ? !matched : matched
  })
}

/** `now` is the clock the expiry terms count days from; tests pass a fixed day. */
export function entryMatchesSearchQuery(entry: VaultEntry, query: string, allEntries: readonly VaultEntry[], scope: EntrySearchScope = 'full', now: Date = new Date()): boolean {
  return createEntrySearchMatcher(parseSearchQuery(query), allEntries, scope, now)(entry)
}

export function filterEntriesBySearch(entries: readonly VaultEntry[], query: string | readonly SearchQueryTerm[], allEntries: readonly VaultEntry[], scope: EntrySearchScope = 'full', now: Date = new Date()): VaultEntry[] {
  const terms = typeof query === 'string' ? parseSearchQuery(query) : query
  return entries.filter(createEntrySearchMatcher(terms, allEntries, scope, now))
}
