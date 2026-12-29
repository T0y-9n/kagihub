export type SearchQueryField = 'any' | 'title' | 'url' | 'tag' | 'note' | 'user' | 'kind' | 'space' | 'color' | 'is' | 'has' | 'expiring'

export interface SearchQueryTerm {
  excluded: boolean
  field: SearchQueryField
  value: string
}

const VALUE_FIELDS = new Set<SearchQueryField>(['title', 'url', 'tag', 'note', 'user', 'kind', 'space', 'color'])
const STATE_VALUES = new Set(['favorite', 'archived', 'expired'])
/** Japanese spellings of `is:` values, mapped onto the English ones. */
// i18n-data: words a person may type in either language.
const STATE_ALIASES: Readonly<Record<string, string>> = { '期限切れ': 'expired' }
/** Days ahead that `is:expiring` looks when no count is given (`expiring:N` changes it). */
export const DEFAULT_EXPIRING_DAYS = 14
// i18n-data: words a person may type in either language.
const EXPIRING_FIELDS = new Set(['expiring', '期限間近'])
// i18n-data: words a person may type in either language.
const EXPIRING_STATES = new Set(['expiring', '期限間近'])
const PRESENCE_VALUES = new Set(['totp', 'attachment', 'passkey', 'ssh'])

export function normalizeSearchValue(value: string): string {
  return value.normalize('NFKC').toLocaleLowerCase('ja')
}

function words(query: string): Array<{ excluded: boolean; value: string }> {
  const normalized = query.normalize('NFKC')
  const result: Array<{ excluded: boolean; value: string }> = []
  let index = 0
  while (index < normalized.length) {
    while (/\s/u.test(normalized[index] ?? '')) index += 1
    if (index >= normalized.length) break
    let excluded = false
    if (normalized[index] === '-') { excluded = true; index += 1 }
    let value = ''
    let quoted = false
    while (index < normalized.length) {
      const character = normalized[index]!
      if (character === '"') { quoted = !quoted; index += 1; continue }
      if (!quoted && /\s/u.test(character)) break
      value += character
      index += 1
    }
    const term = normalizeSearchValue(value).trim()
    if (term) result.push({ excluded, value: term })
  }
  return result
}

export function parseSearchQuery(query: string): SearchQueryTerm[] {
  return words(query).map(({ excluded, value }) => {
    const separator = value.indexOf(':')
    if (separator <= 0 || separator === value.length - 1) return { excluded, field: 'any', value }
    const field = value.slice(0, separator) as SearchQueryField
    const fieldValue = value.slice(separator + 1)
    if (VALUE_FIELDS.has(field)) return { excluded, field, value: fieldValue }
    if (field === 'is' && EXPIRING_STATES.has(fieldValue)) return { excluded, field: 'expiring', value: String(DEFAULT_EXPIRING_DAYS) }
    const state = STATE_ALIASES[fieldValue] ?? fieldValue
    if (field === 'is' && STATE_VALUES.has(state)) return { excluded, field, value: state }
    // `expiring:N` takes a whole number of days (0 = today only); anything else stays an ordinary word.
    if (EXPIRING_FIELDS.has(field) && /^\d{1,4}$/u.test(fieldValue)) return { excluded, field: 'expiring', value: String(Number(fieldValue)) }
    if (field === 'has' && PRESENCE_VALUES.has(fieldValue)) return { excluded, field, value: fieldValue }
    return { excluded, field: 'any', value }
  })
}
