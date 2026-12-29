import type { SpaceKind, VaultEntry } from '../vault/types'
import { entryField } from '../vault/types'
import { resolveUsableEntryReferences } from '../vault/fieldReferences'
import { completePath, indexBySpace } from './passwordSecurity'

// Leak check against the Have I Been Pwned "Pwned Passwords" range API (k-anonymity).
// Only the first 5 hex characters of a password's SHA-1 leave the device. The service answers with every
// leaked hash suffix under that prefix, and the match is made here. The password, its full hash and the
// entry names never leave the device, and nothing here logs them.
export const BREACH_RANGE_ENDPOINT = 'https://api.pwnedpasswords.com/range/'

export interface BreachRow {
  space: SpaceKind
  id: string
  path: string
  /** How many times the password appears in the leaked data. */
  count: number
}

export interface BreachReport {
  checkedAt: string
  /** Logins with a password that were checked. */
  checked: number
  breached: BreachRow[]
  /** Logins that could not be checked because their range request failed. */
  failed: number
}

export async function passwordHashParts(password: string): Promise<{ prefix: string; suffix: string }> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-1', new TextEncoder().encode(password)))
  const hex = Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('').toUpperCase()
  return { prefix: hex.slice(0, 5), suffix: hex.slice(5) }
}

/** Reads "SUFFIX:COUNT" lines. Padding lines (count 0, sent because of Add-Padding) are dropped. */
export function parseRangeResponse(text: string): Map<string, number> {
  const counts = new Map<string, number>()
  for (const line of text.split(/\r?\n/u)) {
    const [suffix, count] = line.trim().split(':')
    const value = Number(count)
    if (suffix && /^[0-9A-F]{35}$/u.test(suffix) && Number.isSafeInteger(value) && value > 0) counts.set(suffix, value)
  }
  return counts
}

/** Runs `work` over every value with at most `limit` running at once; the answers keep the order of the values. */
export async function mapWithLimit<Value, Answer>(values: readonly Value[], limit: number, work: (value: Value) => Promise<Answer>): Promise<Answer[]> {
  const answers = new Array<Answer>(values.length)
  let next = 0
  const lane = async () => { while (next < values.length) { const index = next++; answers[index] = await work(values[index]!) } }
  await Promise.all(Array.from({ length: Math.min(limit, values.length) }, lane))
  return answers
}

/** A large vault must not open hundreds of connections at once: refused ones would count as unchecked. */
const PARALLEL_RANGES = 6

/** How long to wait before each new try when the service says it is busy. */
const BUSY_PAUSES_MS: readonly number[] = [500, 1500]

/** Asks for one range. Only "too many requests" (429) and "unavailable" (503) are asked again. */
export async function fetchRange(prefix: string, endpoint = BREACH_RANGE_ENDPOINT, pauses = BUSY_PAUSES_MS): Promise<Map<string, number>> {
  for (let attempt = 0; ; attempt += 1) {
    // Add-Padding makes every answer a similar size, so the response length does not hint at the prefix.
    const response = await fetch(endpoint + prefix, {
      headers: { 'Add-Padding': 'true' }, cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer',
    })
    if (response.ok) return parseRangeResponse(await response.text())
    const pause = response.status === 429 || response.status === 503 ? pauses[attempt] : undefined
    if (pause === undefined) throw new Error(`range ${response.status}`)
    await new Promise(resolve => setTimeout(resolve, pause))
  }
}

export async function checkPasswordBreaches(entries: readonly VaultEntry[]): Promise<BreachReport> {
  entries = resolveUsableEntryReferences(entries)
  const logins = entries.filter(entry => !entry.archived && entry.kind === 'login' && !entry.signInWith && entryField(entry, 'password'))
  // One hash per distinct password, and one request per distinct prefix.
  const parts = new Map<string, { prefix: string; suffix: string }>()
  for (const login of logins) {
    const password = entryField(login, 'password')
    if (!parts.has(password)) parts.set(password, await passwordHashParts(password))
  }
  const prefixes = [...new Set([...parts.values()].map(part => part.prefix))]
  const answers = await mapWithLimit(prefixes, PARALLEL_RANGES, prefix => fetchRange(prefix).catch(() => null))
  const ranges = new Map(prefixes.map((prefix, index) => [prefix, answers[index]!]))
  const index = indexBySpace(entries)
  const breached: BreachRow[] = []
  let failed = 0
  for (const login of logins) {
    const { prefix, suffix } = parts.get(entryField(login, 'password'))!
    const range = ranges.get(prefix)
    if (!range) { failed += 1; continue }
    const count = range.get(suffix)
    if (count) breached.push({ space: login.space, id: login.id, path: completePath(index, login), count })
  }
  return { checkedAt: new Date().toISOString(), checked: logins.length - failed, breached, failed }
}
