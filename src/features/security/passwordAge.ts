import type { SpaceKind, VaultEntry } from '../vault/types'
import { entryField } from '../vault/types'
import { completePath, indexBySpace } from './passwordSecurity'
import { getFormatLocale, t } from '../../i18n/translate'

// The update deadline of a password, set by default.
// It counts from the day the password value last changed. Entries written before that day was recorded
// count from their last update instead, and the screen says so.

export const DEFAULT_PASSWORD_MAX_AGE_DAYS = 90
/** The deadlines offered on an entry. 0 = no deadline. */
export const PASSWORD_MAX_AGE_CHOICES = [30, 90, 180, 365, 0] as const
/** "Due soon" starts this many days before the deadline. */
export const PASSWORD_DUE_SOON_DAYS = 14

const DAY = 86_400_000

export interface PasswordAge {
  /** The day counted from: the recorded change day, or updatedAt when none was recorded. */
  changedAt: string
  /** false = the change day was never recorded and updatedAt stands in for it. */
  recorded: boolean
  maxAgeDays: number
  /** 'none' = the entry chose no deadline. */
  state: 'ok' | 'soon' | 'expired' | 'none'
  /** Whole days until the deadline; negative once it has passed. Absent when there is no deadline. */
  daysLeft?: number
}

/** null for groups and for logins without a password: there is nothing to update. */
export function passwordAge(entry: VaultEntry, now: Date = new Date()): PasswordAge | null {
  if (entry.kind !== 'login' || entry.signInWith || !entryField(entry, 'password')) return null
  const recorded = Boolean(entry.passwordChangedAt)
  const changedAt = entry.passwordChangedAt || entry.updatedAt
  const maxAgeDays = entry.passwordMaxAgeDays ?? DEFAULT_PASSWORD_MAX_AGE_DAYS
  if (maxAgeDays === 0) return { changedAt, recorded, maxAgeDays, state: 'none' }
  const changed = Date.parse(changedAt)
  // Without a readable day there is nothing to count from: no deadline is claimed either way.
  if (!Number.isFinite(changed)) return null
  const daysLeft = maxAgeDays - Math.floor((now.getTime() - changed) / DAY)
  const state = daysLeft < 0 ? 'expired' : daysLeft <= PASSWORD_DUE_SOON_DAYS ? 'soon' : 'ok'
  return { changedAt, recorded, maxAgeDays, state, daysLeft }
}

export interface PasswordAgeRow {
  space: SpaceKind
  id: string
  path: string
  changedAt: string
  recorded: boolean
  /** Days past the deadline. */
  daysOver: number
}

/** The expired passwords, the longest overdue first. */
export function buildPasswordAgeAudit(entries: readonly VaultEntry[], now: Date = new Date()): PasswordAgeRow[] {
  const index = indexBySpace(entries)
  const rows: PasswordAgeRow[] = []
  for (const entry of entries) {
    const age = passwordAge(entry, now)
    if (age?.state !== 'expired') continue
    rows.push({ space: entry.space, id: entry.id, path: completePath(index, entry), changedAt: age.changedAt,
      recorded: age.recorded, daysOver: -age.daysLeft! })
  }
  return rows.sort((a, b) => b.daysOver - a.daysOver)
}

export function formatDay(iso: string): string {
  const time = Date.parse(iso)
  return Number.isFinite(time) ? new Date(time).toLocaleDateString(getFormatLocale()) : t('不明')
}
