import type { SpaceKind, VaultEntry } from '../vault/types'
import { entryField } from '../vault/types'
import { resolveUsableEntryReferences } from '../vault/fieldReferences'
import { completePath, indexBySpace } from './passwordSecurity'
import { isAuditIgnored } from './securityAudit'

/** The largest edit distance that still counts as similar, whatever the length. */
const MAX_DISTANCE = 3
/** The share of the shorter value that may differ (KeePass-like "one or two characters apart"). */
const DISTANCE_RATIO = 0.2
/** Cores shorter than this (for example "ab" of "ab12") say too little to call two values similar. */
const MIN_CORE_LENGTH = 4

export interface SimilarPasswordMember {
  space: SpaceKind
  id: string
  title: string
  path: string
}

/** Logins whose passwords differ only a little. Holds names and paths only, never a password. */
export interface SimilarPasswordGroup {
  entries: SimilarPasswordMember[]
}

/** Shared entries first (others depend on them), then by path in plain code-point order. */
function byMember(a: SimilarPasswordMember, b: SimilarPasswordMember): number {
  if (a.space !== b.space) return a.space === 'shared' ? -1 : 1
  return a.path < b.path ? -1 : a.path > b.path ? 1 : 0
}

/** Case-folded value without the digits and symbols at either end ("Summer2024!" -> "summer"). */
function passwordCore(password: string): string {
  return password.toLocaleLowerCase('en-US').replace(/^[^\p{L}]+|[^\p{L}]+$/gu, '')
}

function allowedDistance(a: string, b: string): number {
  return Math.min(MAX_DISTANCE, Math.floor(Math.min(a.length, b.length) * DISTANCE_RATIO))
}

/**
 * Levenshtein distance restricted to the band |i - j| <= limit. Returns limit + 1 as soon as every cell
 * of a row is past the limit, so unrelated values stop after a few rows. The two row buffers are reused
 * across calls (a 2000-login vault makes about two million comparisons).
 */
let rows: [Int32Array, Int32Array] = [new Int32Array(64), new Int32Array(64)]
function withinDistance(a: string, b: string, limit: number): boolean {
  if (Math.abs(a.length - b.length) > limit) return false
  const big = limit + 1
  if (rows[0].length < b.length + 2) rows = [new Int32Array(b.length + 2), new Int32Array(b.length + 2)]
  let [previous, current] = rows
  // Only the band and the one cell on each side of it are ever read, so only those are written.
  for (let j = 0; j <= Math.min(b.length, limit + 1); j += 1) previous[j] = j <= limit ? j : big
  for (let i = 1; i <= a.length; i += 1) {
    const from = Math.max(1, i - limit)
    const to = Math.min(b.length, i + limit)
    current[from - 1] = from === 1 && i <= limit ? i : big
    if (to < b.length) current[to + 1] = big
    let rowMin = current[from - 1]
    const ca = a.charCodeAt(i - 1)
    for (let j = from; j <= to; j += 1) {
      const diagonal = previous[j - 1] + (ca === b.charCodeAt(j - 1) ? 0 : 1)
      const up = previous[j] + 1
      const left = current[j - 1] + 1
      let value = diagonal < up ? diagonal : up
      if (left < value) value = left
      if (value > big) value = big
      current[j] = value
      if (value < rowMin) rowMin = value
    }
    if (rowMin > limit) return false
    const swap = previous; previous = current; current = swap
  }
  return previous[b.length] <= limit
}

/** Whether two different passwords look alike. Identical values are reuse, not similarity. */
export function areSimilarPasswords(a: string, b: string): boolean {
  if (!a || !b || a === b) return false
  const coreA = passwordCore(a)
  if (coreA.length >= MIN_CORE_LENGTH && coreA === passwordCore(b)) return true
  const limit = allowedDistance(a, b)
  return limit > 0 && withinDistance(a.toLocaleLowerCase('en-US'), b.toLocaleLowerCase('en-US'), limit)
}

/**
 * Groups the logins whose passwords are similar (not identical) to another login's password.
 * Entries the user took out of this audit ('similar') are dropped before comparing.
 * Distinct values are compared once each; values are sorted by length so pairs more than three
 * characters apart in length are never compared, and identical cores meet through one map.
 */
export function findSimilarPasswordGroups(entries: readonly VaultEntry[]): SimilarPasswordGroup[] {
  const resolved = resolveUsableEntryReferences(entries)
  const logins = resolved.filter(entry => !entry.archived && entry.kind === 'login' && !entry.signInWith && !isAuditIgnored(entry, 'similar'))
  const byValue = new Map<string, VaultEntry[]>()
  for (const login of logins) {
    const password = entryField(login, 'password')
    if (!password) continue
    const list = byValue.get(password)
    if (list) list.push(login)
    else byValue.set(password, [login])
  }
  const values = [...byValue.keys()].sort((a, b) => a.length - b.length)
  const parent = values.map((_, index) => index)
  const root = (index: number): number => {
    while (parent[index] !== index) index = parent[index] = parent[parent[index]]
    return index
  }
  const join = (a: number, b: number) => { parent[root(a)] = root(b) }

  const byCore = new Map<string, number>()
  values.forEach((value, index) => {
    const core = passwordCore(value)
    if (core.length < MIN_CORE_LENGTH) return
    const seen = byCore.get(core)
    if (seen === undefined) byCore.set(core, index)
    else join(index, seen)
  })
  const folded = values.map(value => value.toLocaleLowerCase('en-US'))
  for (let i = 0; i < values.length; i += 1) {
    for (let j = i + 1; j < values.length && values[j].length - values[i].length <= MAX_DISTANCE; j += 1) {
      if (root(i) === root(j)) continue
      const limit = allowedDistance(values[i], values[j])
      if (limit > 0 && withinDistance(folded[i], folded[j], limit)) join(i, j)
    }
  }

  const members = new Map<number, VaultEntry[]>()
  values.forEach((value, index) => {
    const key = root(index)
    members.set(key, [...(members.get(key) ?? []), ...byValue.get(value)!])
  })
  const index = indexBySpace(resolved)
  const groups: SimilarPasswordGroup[] = []
  for (const group of members.values()) {
    // A single value (even shared by several logins) is reuse, which the reuse audit reports.
    if (new Set(group.map(entry => entryField(entry, 'password'))).size < 2) continue
    groups.push({ entries: group
      .map(entry => ({ space: entry.space, id: entry.id, title: entry.title, path: completePath(index, entry) }))
      .sort(byMember) })
  }
  return groups.sort((a, b) => byMember(a.entries[0], b.entries[0]))
}
