import { collectEntryTags } from '../vault/entryTags'
import { resolveUsableEntryReferences } from '../vault/fieldReferences'
import { entryField, type EntryKind, type SpaceKind, type VaultEntry } from '../vault/types'
import { buildPasswordAgeAudit, passwordAge } from './passwordAge'
import { buildPasswordAudit } from './passwordSecurity'
import { buildUnsecuredSiteAudit } from './unsecuredSites'

// Vault statistics (like KeePassXC's Database Reports > Statistics).
// Only counts: no password value and no length distribution leaves this module. The weak / reused / expired / http
// judgements are the existing audits, called as they are, so the numbers agree with the lists in the same window.

const DAY = 86_400_000
const YEAR_DAYS = 365

export interface VaultSpaceStatistics {
  /** Live items, folders left out. */
  entries: number
  /** Live items by kind (folders left out). Kinds with no item are absent. */
  kinds: Partial<Record<EntryKind, number>>
  folders: number
  tags: number
  /** Attached files, their total size in bytes, and the items holding at least one. */
  attachments: number
  attachmentBytes: number
  attachmentEntries: number
  /** Logins (not "sign in with") whose password is not empty. */
  passwords: number
  /** Mean password length in characters, one decimal. null when there is no password. */
  averagePasswordLength: number | null
  weak: number
  reused: number
  expired: number
  http: number
  oldestPasswordChangedAt: string | null
  oldestPasswordDays: number | null
  unchangedOverYear: number
  totp: number
  passkeys: number
  archived: number
  /** Items in the recently-deleted store; null until it has been read. */
  trash: number | null
}

export interface VaultStatistics {
  personal: VaultSpaceStatistics
  shared: VaultSpaceStatistics
  total: VaultSpaceStatistics
}

/** The counts the list search can show as they are: the same search finds exactly the counted live items. */
export const STATISTIC_SEARCH = {
  folders: 'kind:group',
  attachmentEntries: 'has:attachment',
  totp: 'has:totp',
  passkeys: 'has:passkey',
} as const satisfies Partial<Record<keyof VaultSpaceStatistics, string>>

export const kindSearchQuery = (kind: EntryKind) => `kind:${kind}`

const hasTotp = (entry: VaultEntry) => entry.fields.some(field => field.purpose === 'otp-secret' && field.value !== '')
const isPasswordLogin = (entry: VaultEntry) => entry.kind === 'login' && !entry.signInWith

function countSpace(
  entries: readonly VaultEntry[],
  audits: { weak: Set<string>; reused: Set<string>; expired: Set<string>; http: Set<string> },
  now: Date,
  trash: number | null,
): VaultSpaceStatistics & { lengthSum: number } {
  const live = entries.filter(entry => !entry.archived)
  const items = live.filter(entry => entry.kind !== 'group')
  const kinds: Partial<Record<EntryKind, number>> = {}
  for (const entry of items) kinds[entry.kind] = (kinds[entry.kind] ?? 0) + 1
  const key = (entry: VaultEntry) => `${entry.space}/${entry.id}`

  // Reference fields ({REF:...}) are measured by the value they point to, as the password audit reads them.
  const resolved = new Map(resolveUsableEntryReferences(entries).map(entry => [key(entry), entry]))
  let passwords = 0, lengthSum = 0, unchangedOverYear = 0
  let oldest: { at: string; time: number } | null = null
  for (const entry of live) {
    if (!isPasswordLogin(entry)) continue
    const value = entryField(resolved.get(key(entry)) ?? entry, 'password')
    if (!value) continue
    passwords += 1
    lengthSum += Array.from(value).length
    const age = passwordAge(entry, now)
    const time = age ? Date.parse(age.changedAt) : NaN
    if (!age || !Number.isFinite(time)) continue
    if (!oldest || time < oldest.time) oldest = { at: age.changedAt, time }
    if (Math.floor((now.getTime() - time) / DAY) >= YEAR_DAYS) unchangedOverYear += 1
  }

  const attachments = live.flatMap(entry => entry.attachments ?? [])
  const inAudit = (set: Set<string>) => live.filter(entry => set.has(key(entry))).length
  return {
    entries: items.length,
    kinds,
    folders: live.length - items.length,
    tags: collectEntryTags(live).length,
    attachments: attachments.length,
    attachmentBytes: attachments.reduce((sum, file) => sum + file.size, 0),
    attachmentEntries: live.filter(entry => entry.attachments?.length).length,
    passwords,
    averagePasswordLength: passwords ? Math.round(lengthSum / passwords * 10) / 10 : null,
    weak: inAudit(audits.weak),
    reused: inAudit(audits.reused),
    expired: inAudit(audits.expired),
    http: inAudit(audits.http),
    oldestPasswordChangedAt: oldest?.at ?? null,
    oldestPasswordDays: oldest ? Math.floor((now.getTime() - oldest.time) / DAY) : null,
    unchangedOverYear,
    totp: live.filter(hasTotp).length,
    passkeys: live.filter(entry => entry.kind === 'passkey').length,
    archived: entries.filter(entry => entry.archived && entry.kind !== 'group').length,
    trash,
    lengthSum,
  }
}

export function buildVaultStatistics(
  entries: readonly VaultEntry[],
  { now = new Date(), deleted = null }: { now?: Date; deleted?: Record<SpaceKind, number> | null } = {},
): VaultStatistics {
  const key = (row: { space: SpaceKind; id: string }) => `${row.space}/${row.id}`
  // The existing audits, over the whole vault: a password reused across the two spaces counts in both.
  const passwordRows = buildPasswordAudit(entries)
  const audits = {
    weak: new Set(passwordRows.filter(row => row.strength === 'weak').map(key)),
    reused: new Set(passwordRows.filter(row => row.reuseCount > 0).map(key)),
    expired: new Set(buildPasswordAgeAudit(entries.filter(entry => !entry.archived), now).map(key)),
    http: new Set(buildUnsecuredSiteAudit(entries).map(key)),
  }
  const { lengthSum: personalLength, ...personal } = countSpace(entries.filter(entry => entry.space === 'personal'), audits, now, deleted?.personal ?? null)
  const { lengthSum: sharedLength, ...shared } = countSpace(entries.filter(entry => entry.space === 'shared'), audits, now, deleted?.shared ?? null)

  const kinds: Partial<Record<EntryKind, number>> = { ...personal.kinds }
  for (const [kind, count] of Object.entries(shared.kinds) as [EntryKind, number][]) kinds[kind] = (kinds[kind] ?? 0) + count
  const passwords = personal.passwords + shared.passwords
  const oldest = [personal, shared].filter(space => space.oldestPasswordDays !== null)
    .sort((a, b) => b.oldestPasswordDays! - a.oldestPasswordDays!)[0]
  const sum = (field: 'entries' | 'folders' | 'attachments' | 'attachmentBytes' | 'attachmentEntries' | 'weak' | 'reused'
    | 'expired' | 'http' | 'unchangedOverYear' | 'totp' | 'passkeys' | 'archived') => personal[field] + shared[field]
  const total: VaultSpaceStatistics = {
    entries: sum('entries'),
    kinds,
    folders: sum('folders'),
    // A tag of the same name in both spaces is one tag.
    tags: collectEntryTags(entries.filter(entry => !entry.archived)).length,
    attachments: sum('attachments'),
    attachmentBytes: sum('attachmentBytes'),
    attachmentEntries: sum('attachmentEntries'),
    passwords,
    averagePasswordLength: passwords ? Math.round((personalLength + sharedLength) / passwords * 10) / 10 : null,
    weak: sum('weak'),
    reused: sum('reused'),
    expired: sum('expired'),
    http: sum('http'),
    oldestPasswordChangedAt: oldest?.oldestPasswordChangedAt ?? null,
    oldestPasswordDays: oldest?.oldestPasswordDays ?? null,
    unchangedOverYear: sum('unchangedOverYear'),
    totp: sum('totp'),
    passkeys: sum('passkeys'),
    archived: sum('archived'),
    trash: personal.trash === null || shared.trash === null ? null : personal.trash + shared.trash,
  }
  return { personal, shared, total }
}
