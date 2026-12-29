import { describe, expect, it } from 'vitest'
import { duplicateEntry } from './entryDuplicate'
import type { VaultEntry } from './types'

// Duplicating an entry (KeePass "Duplicate Entry", 1Password "Duplicate"). A second account on the same site starts
// from the first one; the secrets are left empty so the copy never reuses a password.
function source(): VaultEntry {
  const secret = crypto.randomUUID()
  return {
    id: 'source-id', parentId: 'folder-1', kind: 'login', title: '通販サイト', icon: 'cart',
    passwordChangedAt: '2026-11-01T00:00:00.000Z', passwordMaxAgeDays: 30, lastUsedAt: '2026-11-30T00:00:00.000Z',
    description: '事務所の購入用', environment: 'cloud', ownerLabel: '総務', url: 'https://shop.example/login',
    urlRules: [{ id: 'rule-1', url: 'https://shop.example/login', mode: 'exact' }],
    autoTypeRules: [{ id: 'auto-1', urlRuleId: 'rule-1', sequence: '{USERNAME}{TAB}{PASSWORD}{ENTER}', enabled: true }],
    idpOrigins: ['https://accounts.example'], searchAliases: ['買い物'],
    fields: [
      { id: 'f-user', label: 'ログインID', purpose: 'username', value: 'office-buyer', sensitive: false, autofill: true },
      { id: 'f-pass', label: 'パスワード', purpose: 'password', value: secret, sensitive: true, autofill: true },
      { id: 'f-otp', label: 'ワンタイムコード (TOTP)', purpose: 'otp-secret', value: 'otpauth://totp/Shop?secret=JBSWY3DPEHPK3PXP', sensitive: true, autofill: true },
      { id: 'f-tenant', label: '会員番号', purpose: 'account-id', value: 'M-1024', sensitive: false, autofill: false },
      { id: 'f-pin', label: '暗証番号', purpose: 'secret', value: secret.slice(0, 4), sensitive: true, autofill: false },
    ],
    siteRotation: { id: 'rotation-1', origin: 'https://shop.example' } as VaultEntry['siteRotation'],
    tags: ['購入'], favorite: true, updatedAt: '2026-11-01T00:00:00.000Z', space: 'shared',
  }
}

describe('duplicating an entry', () => {
  it('copies what describes the account and leaves every secret empty', () => {
    const original = source()
    const copy = duplicateEntry(original, new Date('2026-12-01T00:30:00.000Z'))
    expect(copy.id).not.toBe(original.id)
    expect(copy.title).toBe('通販サイト（コピー）')
    expect([copy.parentId, copy.space, copy.kind, copy.url, copy.icon]).toEqual(['folder-1', 'shared', 'login', 'https://shop.example/login', 'cart'])
    expect([copy.description, copy.environment, copy.ownerLabel, copy.tags, copy.searchAliases, copy.idpOrigins])
      .toEqual(['事務所の購入用', 'cloud', '総務', ['購入'], ['買い物'], ['https://accounts.example']])
    expect(copy.fields.map((field) => [field.label, field.value])).toEqual([
      ['ログインID', 'office-buyer'], ['パスワード', ''], ['会員番号', 'M-1024'], ['暗証番号', ''],
    ])
    expect(copy.updatedAt).toBe('2026-12-01T00:30:00.000Z')
  })

  it('gives every field and rule a new id and keeps the Auto-Type rule pointing at its URL rule', () => {
    const original = source()
    const copy = duplicateEntry(original)
    const oldIds = new Set([...original.fields.map((field) => field.id), 'rule-1', 'auto-1'])
    for (const id of [...copy.fields.map((field) => field.id), copy.urlRules![0].id, copy.autoTypeRules![0].id]) expect(oldIds.has(id)).toBe(false)
    expect(copy.autoTypeRules![0].urlRuleId).toBe(copy.urlRules![0].id)
    expect(copy.autoTypeRules![0].sequence).toBe('{USERNAME}{TAB}{PASSWORD}{ENTER}')
  })

  it('copies a desktop-only Auto-Type rule without inventing a URL rule', () => {
    const original = source()
    original.urlRules = []
    original.autoTypeRules = [{ id: 'desktop-rule', windowTitle: '*会計*', sequence: '{USERNAME}', enabled: true }]
    const copy = duplicateEntry(original)
    expect(copy.autoTypeRules).toHaveLength(1)
    expect(copy.autoTypeRules![0]).toMatchObject({ windowTitle: '*会計*', sequence: '{USERNAME}', enabled: true })
    expect(copy.autoTypeRules![0]).not.toHaveProperty('urlRuleId')
  })

  it('does not carry over what belongs to the original account', () => {
    const original: VaultEntry = { ...source(), auditIgnore: { kinds: ['weak'], at: '2026-12-02T07:00:00.000Z' } }
    const copy = duplicateEntry(original)
    expect(copy.siteRotation).toBeUndefined()
    expect(copy.passwordChangedAt).toBeUndefined()
    expect(copy.lastUsedAt).toBeUndefined()
    expect(copy.favorite).toBe(false)
    expect(copy.auditIgnore).toBeUndefined()
  })

  it('refuses to duplicate a group', () => {
    expect(() => duplicateEntry({ ...source(), kind: 'group', fields: [] })).toThrow()
  })
})

describe('duplicating an archived item', () => {
  it('creates an active copy dated now', () => {
    const copy = duplicateEntry({ ...source(), archived: true, createdAt: '2020-01-01T00:00:00.000Z' }, new Date('2026-12-05T00:00:00.000Z'))
    expect(copy.createdAt).toBe('2026-12-05T00:00:00.000Z')
    expect(copy.archived).toBeUndefined()
  })
})
