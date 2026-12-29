import { expect, it } from 'vitest'
import { documentFor, viewEntriesFromDocument } from '../../storage/vaultPersistence'
import { filterEntriesBySearch } from '../vault/entrySearch'
import type { EntryKind, SpaceKind, VaultEntry } from '../vault/types'
import { buildVaultStatistics, kindSearchQuery, STATISTIC_SEARCH } from './vaultStatistics'

const DAY = 86_400_000
// The save stamps updatedAt with the real clock, so the days are counted from the real now.
const now = new Date()
const daysAgo = (days: number) => new Date(now.getTime() - days * DAY).toISOString()

// Values are made fresh on every run; only their lengths are fixed (UUID = 36 characters).
const strongValue = crypto.randomUUID() + 'Aa!'
const weakValue = crypto.randomUUID().slice(0, 7)
const sharedValue = crypto.randomUUID() + 'Bb?'

function entry(space: SpaceKind, id: string, kind: EntryKind, extra: Partial<VaultEntry> = {}): VaultEntry {
  return { space, id, parentId: null, kind, title: `項目${id}`, description: '', environment: 'local', ownerLabel: '',
    url: '', fields: [], tags: [], favorite: false, updatedAt: daysAgo(5), ...extra }
}

function login(space: SpaceKind, id: string, value: string, extra: Partial<VaultEntry> = {}): VaultEntry {
  return entry(space, id, 'login', {
    fields: [{ id: `pw-${id}`, label: 'パスワード', purpose: 'password', value, sensitive: true, autofill: true }], ...extra })
}

/** The entries as the app holds them after a save and a reopen (document round trip, both spaces). */
function reopened(entries: VaultEntry[]): VaultEntry[] {
  return (['personal', 'shared'] as const).flatMap(space => viewEntriesFromDocument(
    documentFor(space, entries.filter(item => item.space === space), crypto.randomUUID()), space))
}

const attachment = (name: string, size: number) => ({ id: crypto.randomUUID(), name, type: 'application/octet-stream', size,
  sha256: crypto.randomUUID().replace(/-/gu, '').padEnd(64, '0'), addedAt: daysAgo(3) })

const entries = reopened([
  entry('personal', 'folder', 'group'),
  login('personal', 'strong', strongValue, {
    parentId: 'folder', tags: ['仕事', 'bank'], url: 'https://example.com', passwordChangedAt: daysAgo(400),
    attachments: [attachment('a.txt', 100), attachment('b.txt', 200)],
    fields: [
      { id: 'pw-strong', label: 'パスワード', purpose: 'password', value: strongValue, sensitive: true, autofill: true },
      { id: 'otp-strong', label: 'TOTP', purpose: 'otp-secret', value: `otpauth://totp/x?secret=${crypto.randomUUID().replace(/[^A-Z2-7]/giu, '').toUpperCase()}`, sensitive: true, autofill: true },
    ],
  }),
  login('personal', 'weak', weakValue, { tags: ['仕事'], url: 'http://example.com', passwordChangedAt: daysAgo(10) }),
  login('personal', 'reuse-p', sharedValue, { passwordChangedAt: daysAgo(5) }),
  entry('personal', 'memo', 'note'),
  entry('personal', 'pk', 'passkey'),
  login('personal', 'old', crypto.randomUUID() + 'Cc#', { archived: true }),
  login('shared', 'reuse-s', sharedValue, { passwordChangedAt: daysAgo(5) }),
  // A second one-time code, on a kind other than login, so the TOTP count differs from the attachment count.
  entry('shared', 'card', 'card', { fields: [{ id: 'otp-card', label: 'TOTP', purpose: 'otp-secret',
    value: `otpauth://totp/y?secret=${crypto.randomUUID().replace(/[^A-Z2-7]/giu, '').toUpperCase()}`, sensitive: true, autofill: true }] }),
  entry('shared', 'social', 'login', { signInWith: { provider: 'google' } }),
])

it('counts each space and the whole vault from the existing audits', () => {
  const stats = buildVaultStatistics(entries, { now, deleted: { personal: 3, shared: 0 } })
  expect(stats.personal).toEqual({
    entries: 5, kinds: { login: 3, note: 1, passkey: 1 }, folders: 1, tags: 2,
    attachments: 2, attachmentBytes: 300, attachmentEntries: 1,
    passwords: 3, averagePasswordLength: 28.3, weak: 1, reused: 1, expired: 1, http: 1,
    oldestPasswordChangedAt: daysAgo(400), oldestPasswordDays: 400, unchangedOverYear: 1,
    totp: 1, passkeys: 1, archived: 1, trash: 3,
  })
  expect(stats.shared).toEqual({
    entries: 3, kinds: { login: 2, card: 1 }, folders: 0, tags: 0,
    attachments: 0, attachmentBytes: 0, attachmentEntries: 0,
    passwords: 1, averagePasswordLength: 39, weak: 0, reused: 1, expired: 0, http: 0,
    oldestPasswordChangedAt: daysAgo(5), oldestPasswordDays: 5, unchangedOverYear: 0,
    totp: 1, passkeys: 0, archived: 0, trash: 0,
  })
  expect(stats.total).toEqual({
    entries: 8, kinds: { login: 5, note: 1, passkey: 1, card: 1 }, folders: 1, tags: 2,
    attachments: 2, attachmentBytes: 300, attachmentEntries: 1,
    passwords: 4, averagePasswordLength: 31, weak: 1, reused: 2, expired: 1, http: 1,
    oldestPasswordChangedAt: daysAgo(400), oldestPasswordDays: 400, unchangedOverYear: 1,
    totp: 2, passkeys: 1, archived: 1, trash: 3,
  })
  expect(JSON.stringify(stats)).not.toContain(strongValue)
  expect(JSON.stringify(stats)).not.toContain(weakValue)
})

it('leaves the trash unknown and the averages empty when there is nothing to count', () => {
  const stats = buildVaultStatistics([entry('shared', 'memo', 'note')], { now })
  expect(stats.shared.trash).toBeNull()
  expect(stats.total.trash).toBeNull()
  expect(stats.personal.averagePasswordLength).toBeNull()
  expect(stats.personal.oldestPasswordChangedAt).toBeNull()
  expect(stats.personal.oldestPasswordDays).toBeNull()
})

it('gives each pressable count a search that finds exactly the counted items of that space', () => {
  const stats = buildVaultStatistics(entries, { now })
  for (const space of ['personal', 'shared'] as const) {
    // The list searches the live items of the space it shows, as App.tsx does.
    const live = entries.filter(item => item.space === space && !item.archived)
    for (const [key, query] of Object.entries(STATISTIC_SEARCH)) {
      expect(filterEntriesBySearch(live, query!, live).length, `${space} ${key}`).toBe(stats[space][key as keyof typeof STATISTIC_SEARCH])
    }
    for (const [kind, count] of Object.entries(stats[space].kinds)) {
      expect(filterEntriesBySearch(live, kindSearchQuery(kind as EntryKind), live).length, `${space} ${kind}`).toBe(count)
    }
  }
})
