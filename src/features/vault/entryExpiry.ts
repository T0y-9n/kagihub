import { completePath, indexBySpace } from '../security/passwordSecurity'
import type { SpaceKind, VaultEntry } from './types'

const DAY_MS = 86_400_000

export type EntryExpiryState = 'expired' | 'within-7' | 'within-30' | 'later'
export type ExpiryPreset = '30-days' | '90-days' | 'one-year'

export interface EntryExpiry {
  expiresAt: string
  daysLeft: number
  state: EntryExpiryState
}

export interface EntryExpiryRow extends EntryExpiry {
  space: SpaceKind
  id: string
  path: string
}

function formatDay(year: number, month: number, day: number): string {
  return `${year}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`
}

/** Calendar day (YYYY-MM-DD) of an instant in the local time zone, or undefined when unreadable. */
export function localDayOfInstant(instant: string): string | undefined {
  const date = new Date(instant)
  if (Number.isNaN(date.getTime())) return undefined
  return formatDay(date.getFullYear(), date.getMonth() + 1, date.getDate())
}

function parseIsoDay(value: string): { year: number; month: number; day: number } | null {
  const match = /^(\d{4})-(\d{2})-(\d{2})(?:T.*)?$/u.exec(value)
  if (!match) return null
  const year = Number(match[1]), month = Number(match[2]), day = Number(match[3])
  const parsed = new Date(Date.UTC(year, month - 1, day))
  return parsed.getUTCFullYear() === year && parsed.getUTCMonth() === month - 1 && parsed.getUTCDate() === day
    ? { year, month, day } : null
}

export function entryExpiry(entry: Pick<VaultEntry, 'expiresAt'>, today: Date = new Date()): EntryExpiry | null {
  const expiry = entry.expiresAt ? parseIsoDay(entry.expiresAt) : null
  if (!expiry) return null
  const todayUtc = Date.UTC(today.getFullYear(), today.getMonth(), today.getDate())
  const daysLeft = Math.round((Date.UTC(expiry.year, expiry.month - 1, expiry.day) - todayUtc) / DAY_MS)
  const state: EntryExpiryState = daysLeft < 0 ? 'expired' : daysLeft <= 7 ? 'within-7' : daysLeft <= 30 ? 'within-30' : 'later'
  return { expiresAt: formatDay(expiry.year, expiry.month, expiry.day), daysLeft, state }
}

export function buildEntryExpiryAudit(entries: readonly VaultEntry[], today: Date = new Date()): EntryExpiryRow[] {
  const index = indexBySpace(entries)
  for (const entry of entries) if (!entry.archived) index[entry.space].set(entry.id, entry)
  const rows: EntryExpiryRow[] = []
  for (const entry of entries) {
    if (entry.archived) continue
    const expiry = entryExpiry(entry, today)
    if (!expiry || expiry.state === 'later') continue
    rows.push({ ...expiry, space: entry.space, id: entry.id, path: completePath(index, entry) })
  }
  return rows.sort((left, right) => left.daysLeft - right.daysLeft)
}

export function expiryPresetDate(today: Date, preset: ExpiryPreset): string {
  if (preset === 'one-year') {
    const year = today.getFullYear() + 1, month = today.getMonth()
    const lastDay = new Date(year, month + 1, 0).getDate()
    return formatDay(year, month + 1, Math.min(today.getDate(), lastDay))
  }
  const result = new Date(today.getFullYear(), today.getMonth(), today.getDate() + (preset === '30-days' ? 30 : 90))
  return formatDay(result.getFullYear(), result.getMonth() + 1, result.getDate())
}
