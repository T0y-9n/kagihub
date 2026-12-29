/**
 * Every expiry date an item carries, in one shape: its general `expiresAt` and each card, identity
 * or license expiry field (1Password's Watchtower "Expiring items"). The security screen, the search
 * terms `is:expired` / `is:expiring` and the list mark all read from here.
 *
 * A field whose date cannot be read is reported apart and never judged, so a typo is not shown as
 * expired; it is not dropped silently either.
 */
import { completePath, indexBySpace } from '../security/passwordSecurity'
import { entryExpiry } from './entryExpiry'
import { daysUntil, type ExpiryFieldPurpose, formatCalendarDay, readExpiryDay } from './expiryDay'
import { DEFAULT_EXPIRY_NOTICE_DAYS } from './itemKinds'
import type { SpaceKind, VaultEntry } from './types'
import { tKey } from '../../i18n/translate'

export type ExpirySource = 'entry' | ExpiryFieldPurpose

/** Says which date a row counts. */
export const EXPIRY_SOURCE_LABELS: Readonly<Record<ExpirySource, string>> = {
  entry: tKey('項目の有効期限'),
  'card-expiry': tKey('カードの有効期限'),
  'id-expiry': tKey('身分証・資格の有効期限'),
  'license-expiry': tKey('ライセンスの期限'),
  'certificate-expiry': tKey('電子証明書の有効期限'),
}

const FIELD_PURPOSES = new Set<string>(['card-expiry', 'id-expiry', 'license-expiry', 'certificate-expiry'])
/** The general expiry is flagged this many days ahead, as the item expiry list always did. */
const GENERAL_NOTICE_DAYS = 30

export interface DateExpiry {
  source: ExpirySource
  label: string
  /** The last valid day, YYYY-MM-DD. */
  expiresOn: string
  /** Calendar days from today to that day; negative once it has passed. */
  daysLeft: number
  state: 'expired' | 'soon' | 'ok'
}

export interface UnreadableExpiry {
  source: ExpiryFieldPurpose
  label: string
  raw: string
}

function noticeDays(entry: Pick<VaultEntry, 'fields'>): number {
  const chosen = Number(entry.fields.find(field => field.purpose === 'expiry-notice-days')?.value)
  return Number.isInteger(chosen) && chosen > 0 ? chosen : DEFAULT_EXPIRY_NOTICE_DAYS
}

function stateOf(daysLeft: number, notice: number): DateExpiry['state'] {
  return daysLeft < 0 ? 'expired' : daysLeft <= notice ? 'soon' : 'ok'
}

/** The general expiry and every non-empty expiry field of one item, counted from `now`. */
export function dateExpiries(entry: Pick<VaultEntry, 'expiresAt' | 'fields'>, now: Date = new Date()):
  { readable: DateExpiry[]; unreadable: UnreadableExpiry[] } {
  const readable: DateExpiry[] = []
  const unreadable: UnreadableExpiry[] = []
  const general = entryExpiry(entry, now)
  if (general) readable.push({ source: 'entry', label: EXPIRY_SOURCE_LABELS.entry, expiresOn: general.expiresAt,
    daysLeft: general.daysLeft, state: stateOf(general.daysLeft, GENERAL_NOTICE_DAYS) })
  const notice = noticeDays(entry)
  for (const field of entry.fields) {
    if (!FIELD_PURPOSES.has(field.purpose) || field.value.trim() === '') continue
    const source = field.purpose as ExpiryFieldPurpose
    const day = readExpiryDay(source, field.value)
    if (!day) {
      unreadable.push({ source, label: EXPIRY_SOURCE_LABELS[source], raw: field.value.trim() })
      continue
    }
    const daysLeft = daysUntil(day, now)
    readable.push({ source, label: EXPIRY_SOURCE_LABELS[source], expiresOn: formatCalendarDay(day), daysLeft, state: stateOf(daysLeft, notice) })
  }
  return { readable, unreadable }
}

/** Days to the nearest readable expiry of an item, or null when it has none. */
export function nearestExpiryDays(entry: Pick<VaultEntry, 'expiresAt' | 'fields'>, now: Date = new Date()): number | null {
  const days = dateExpiries(entry, now).readable.map(expiry => expiry.daysLeft)
  return days.length ? Math.min(...days) : null
}

/** The most urgent expiry that is expired or within its notice, for the list mark. */
export function mostUrgentExpiry(entry: Pick<VaultEntry, 'expiresAt' | 'fields'>, now: Date = new Date()): DateExpiry | null {
  const flagged = dateExpiries(entry, now).readable.filter(expiry => expiry.state !== 'ok')
  return flagged.sort((a, b) => a.daysLeft - b.daysLeft)[0] ?? null
}

export interface DateExpiryRow extends DateExpiry {
  space: SpaceKind
  id: string
  path: string
}

export interface UnreadableExpiryRow extends UnreadableExpiry {
  space: SpaceKind
  id: string
  path: string
}

/** Expired and soon-to-expire dates of all items, the most urgent first, and the dates that could not be read. */
export function buildDateExpiryAudit(entries: readonly VaultEntry[], now: Date = new Date()):
  { rows: DateExpiryRow[]; unreadable: UnreadableExpiryRow[] } {
  // The shared index holds folders and logins only; the other items are added so a path ends in their own name.
  const index = indexBySpace(entries)
  for (const entry of entries) if (!entry.archived) index[entry.space].set(entry.id, entry)
  const rows: DateExpiryRow[] = []
  const unreadable: UnreadableExpiryRow[] = []
  for (const entry of entries) {
    if (entry.archived) continue
    const found = dateExpiries(entry, now)
    if (!found.readable.some(expiry => expiry.state !== 'ok') && !found.unreadable.length) continue
    const place = { space: entry.space, id: entry.id, path: completePath(index, entry) }
    for (const expiry of found.readable) if (expiry.state !== 'ok') rows.push({ ...expiry, ...place })
    for (const expiry of found.unreadable) unreadable.push({ ...place, ...expiry })
  }
  return { rows: rows.sort((a, b) => a.daysLeft - b.daysLeft), unreadable }
}
