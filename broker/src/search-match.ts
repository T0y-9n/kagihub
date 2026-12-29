import type { SearchMatchReason, SearchMetadata } from '../../shared/search-contract.js'

// Matches a free-text query against the non-secret search metadata of one entry.
// The query is split into words; every word must hit at least one field, so more words narrow the result.
// A word hits a field when, after folding width, case, katakana and separators, it is contained in the
// field (2 points when equal, 1 when contained), or, for a word of four or more characters, when it is one
// edit (insert, delete, replace or swap of neighbours) away from a word of the field (0.5 points).
// A match is only a candidate: none of the result states authorizes delivering a secret.

const FIELD_ORDER: readonly SearchMatchReason[] = ['title', 'alias', 'purpose', 'host']
const SEPARATORS = /[\s\-_.・/]+/gu
const MIN_FUZZY_LENGTH = 4

/** Width (NFKC), case and katakana folded to hiragana, so "ＧＭＡＩＬ" = "gmail" and "サーバー" = "さーばー". */
function fold(text: string): string {
  return text.normalize('NFKC').toLowerCase().replace(/[ァ-ヶ]/gu, ch => String.fromCharCode(ch.charCodeAt(0) - 0x60))
}

function compact(text: string): string {
  return fold(text).replace(SEPARATORS, '')
}

function tokens(text: string): string[] {
  return fold(text).split(SEPARATORS).filter(Boolean)
}

/** A host-like word (with a dot or a colon) is reduced to its hostname, without a leading "www.". */
function hostOf(word: string): string {
  if (!word.includes('.') && !word.includes(':')) return word
  try {
    const url = new URL(word.includes('://') ? word : `https://${word}`)
    if (['https:', 'http:'].includes(url.protocol) && !url.username && !url.password) return url.hostname.replace(/^www\./u, '')
  } catch { /* A free-text word can contain punctuation. */ }
  return word
}

/** True when a and b differ by at most one insert, delete, replace, or swap of neighbouring characters. */
function withinOneEdit(a: string, b: string): boolean {
  if (a === b) return true
  const x = Array.from(a)
  const y = Array.from(b)
  if (Math.abs(x.length - y.length) > 1) return false
  let i = 0
  while (i < x.length && i < y.length && x[i] === y[i]) i += 1
  const rest = (from: number, to: number) => x.slice(from).join('') === y.slice(to).join('')
  if (x.length === y.length) {
    if (rest(i + 1, i + 1)) return true
    return x[i] === y[i + 1] && x[i + 1] === y[i] && rest(i + 2, i + 2)
  }
  return x.length > y.length ? rest(i + 1, i) : rest(i, i + 1)
}

function wordScore(word: string, values: readonly string[], reason: SearchMatchReason): number {
  const needle = reason === 'host' ? compact(hostOf(word)) : compact(word)
  if (!needle) return 0
  const fields = values.map(value => reason === 'host' ? value.replace(/^www\./iu, '') : value)
  let best = 0
  for (const value of fields) {
    const whole = compact(value)
    if (whole === needle) return 2
    if (whole.includes(needle)) best = 1
  }
  if (best || Array.from(needle).length < MIN_FUZZY_LENGTH) return best
  return fields.some(value => tokens(value).some(token => withinOneEdit(needle, token))) ? 0.5 : 0
}

export function scoreSearchMetadata(query: string, metadata: SearchMetadata): { reasons: SearchMatchReason[]; score: number } | null {
  const words = fold(query).trim().split(/\s+/u).filter(Boolean)
  if (words.length === 0) return null
  const fields: Record<SearchMatchReason, readonly string[]> = {
    title: [metadata.title], alias: metadata.aliases, purpose: [metadata.purpose], host: metadata.hosts,
  }
  const hit = new Set<SearchMatchReason>()
  let score = 0
  for (const word of words) {
    let wordHit = false
    for (const reason of FIELD_ORDER) {
      const points = wordScore(word, fields[reason], reason)
      if (points > 0) { hit.add(reason); score += points; wordHit = true }
    }
    if (!wordHit) return null
  }
  return { reasons: FIELD_ORDER.filter(reason => hit.has(reason)), score }
}
