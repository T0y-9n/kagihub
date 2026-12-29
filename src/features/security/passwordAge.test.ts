import { describe, expect, it } from 'vitest'
import { draftToEntry } from '../vault/entryDraft'
import type { EntryDraft, VaultEntry } from '../vault/types'
import { buildPasswordAgeAudit, DEFAULT_PASSWORD_MAX_AGE_DAYS, passwordAge } from './passwordAge'
import { findEntrySecurityIssues } from './passwordSecurity'

// A user wants every password to carry an update deadline by default, so that an old password
// is flagged before it is forgotten. The deadline counts from the day the password value last changed.
const NOW = new Date('2026-11-30T10:00:00.000Z')
const daysAgo = (days: number) => new Date(NOW.getTime() - days * 86_400_000).toISOString()

const login = (id: string, extra: Partial<VaultEntry> = {}): VaultEntry => ({
  id, parentId: null, kind: 'login', title: id, description: '', environment: 'cloud', ownerLabel: '', url: 'https://example.test/',
  fields: [{ id: `${id}-p`, label: 'パスワード', purpose: 'password', value: `${id}-Strong-Passphrase-42!`, sensitive: true, autofill: true }],
  tags: [], favorite: false, updatedAt: daysAgo(1), space: 'shared', ...extra,
})

describe('password update deadline', () => {
  it('uses 90 days when the entry does not choose its own deadline', () => {
    expect(DEFAULT_PASSWORD_MAX_AGE_DAYS).toBe(90)
    expect(passwordAge(login('a', { passwordChangedAt: daysAgo(100) }), NOW)).toMatchObject({ state: 'expired', maxAgeDays: 90, recorded: true })
    expect(passwordAge(login('a', { passwordChangedAt: daysAgo(80) }), NOW)).toMatchObject({ state: 'soon', daysLeft: 10 })
    expect(passwordAge(login('a', { passwordChangedAt: daysAgo(10) }), NOW)).toMatchObject({ state: 'ok', daysLeft: 80 })
  })

  it('follows a deadline chosen on the entry, and 0 means no deadline', () => {
    expect(passwordAge(login('a', { passwordChangedAt: daysAgo(100), passwordMaxAgeDays: 365 }), NOW)).toMatchObject({ state: 'ok', maxAgeDays: 365 })
    expect(passwordAge(login('a', { passwordChangedAt: daysAgo(40), passwordMaxAgeDays: 30 }), NOW)).toMatchObject({ state: 'expired' })
    expect(passwordAge(login('a', { passwordChangedAt: daysAgo(4000), passwordMaxAgeDays: 0 }), NOW)).toMatchObject({ state: 'none' })
  })

  it('counts from the last update when the change day was never recorded, and says so', () => {
    expect(passwordAge(login('a', { updatedAt: daysAgo(120) }), NOW)).toMatchObject({ state: 'expired', recorded: false, changedAt: daysAgo(120) })
  })

  it('has no deadline for groups and for logins without a password', () => {
    expect(passwordAge({ ...login('g'), kind: 'group', fields: [] }, NOW)).toBeNull()
    expect(passwordAge({ ...login('a'), fields: [] }, NOW)).toBeNull()
  })

  it('lists the expired passwords, the oldest first, for the security screen', () => {
    const rows = buildPasswordAgeAudit([
      login('fresh', { passwordChangedAt: daysAgo(5) }),
      login('old', { passwordChangedAt: daysAgo(200) }),
      login('older', { passwordChangedAt: daysAgo(300) }),
      login('kept', { passwordChangedAt: daysAgo(300), passwordMaxAgeDays: 0 }),
    ], NOW)
    expect(rows.map(row => [row.id, row.path, row.daysOver])).toEqual([['older', '共有 / older', 210], ['old', '共有 / old', 110]])
  })

  it('shows the deadline on the entry itself', () => {
    const expired = login('a', { passwordChangedAt: daysAgo(100) })
    const soon = login('b', { passwordChangedAt: daysAgo(80) })
    expect(findEntrySecurityIssues(expired, [expired], NOW).find(f => f.code === 'password-expired')).toMatchObject({ level: 'danger' })
    expect(findEntrySecurityIssues(soon, [soon], NOW).find(f => f.code === 'password-due-soon')).toMatchObject({ level: 'warning' })
    const fresh = login('c', { passwordChangedAt: daysAgo(3) })
    expect(findEntrySecurityIssues(fresh, [fresh], NOW).some(f => f.code === 'password-expired' || f.code === 'password-due-soon')).toBe(false)
  })
})

describe('the day a password changed', () => {
  const draft = (password: string, title = 'site'): EntryDraft => ({ kind: 'login', title, url: 'https://example.test/', username: 'user', password,
    parentId: null, description: '', environment: 'cloud', ownerLabel: '', tags: '', favorite: false, space: 'shared' })

  it('is written when a login is created with a password', () => {
    expect(draftToEntry(draft('First-Strong-Passphrase-1')).passwordChangedAt).toMatch(/^\d{4}-\d\d-\d\dT/u)
  })

  it('stays when only the title changes, and moves when the password changes', () => {
    const before = { ...draftToEntry(draft('First-Strong-Passphrase-1')), passwordChangedAt: daysAgo(50), passwordMaxAgeDays: 180 }
    const renamed = draftToEntry({ ...draft('First-Strong-Passphrase-1', 'renamed'), id: before.id }, before)
    expect(renamed.passwordChangedAt).toBe(daysAgo(50))
    expect(renamed.passwordMaxAgeDays).toBe(180)
    const changed = draftToEntry({ ...draft('Second-Strong-Passphrase-2'), id: before.id }, before)
    expect(Date.parse(changed.passwordChangedAt!)).toBeGreaterThan(Date.parse(daysAgo(1)))
    expect(changed.passwordMaxAgeDays).toBe(180)
  })
})
