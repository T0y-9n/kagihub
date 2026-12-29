import { describe, expect, it } from 'vitest'
import { draftToEntry, planEntrySave } from './entryDraft'
import type { EntryDraft, VaultEntry } from './types'

function draft(): EntryDraft {
  return {
    kind: 'login', title: 'Portal', url: 'https://portal.example/login', username: 'user', password: 'password',
    description: '', environment: 'cloud', ownerLabel: '', tags: '', favorite: false, parentId: null, space: 'shared',
    urlRules: [{ id: 'url-a', url: 'https://portal.example/login', mode: 'exact' }],
    autoTypeRule: { id: 'macro-a', urlRuleId: 'url-a', sequence: '{USERNAME}{TAB}{PASSWORD}', enabled: true },
  }
}

describe('draftToEntry TOTP and IdP persistence', () => {
  it('saves, changes, and clears the optional item expiry', () => {
    const saved = draftToEntry({ ...draft(), expiresAt: '2027-04-05' })
    expect(saved.expiresAt).toBe('2027-04-05')
    expect(draftToEntry({ ...draft(), expiresAt: '2027-07-04' }, saved).expiresAt).toBe('2027-07-04')
    expect(draftToEntry({ ...draft(), expiresAt: '' }, saved)).not.toHaveProperty('expiresAt')
  })

  it('keeps an archived item archived when its details are edited', () => {
    const previous = { ...draftToEntry(draft()), archived: true }
    expect(draftToEntry({ ...draft(), title: '更新後' }, previous).archived).toBe(true)
  })

  it('keeps audit exclusions when the same item is edited', () => {
    const previous: VaultEntry = { ...draftToEntry(draft()), auditIgnore: { kinds: ['weak'], at: '2026-12-02T07:00:00.000Z' } }
    expect(draftToEntry({ ...draft(), title: '更新後' }, previous).auditIgnore).toEqual(previous.auditIgnore)
  })

  it('同じIDを別の金庫に残して選択中の項目だけ編集する', () => {
    const shared = draftToEntry(draft())
    const personal = { ...shared, space: 'personal' as const, title: '個人用' }
    const edit = { ...draft(), id: shared.id, title: '更新後' }
    const plan = planEntrySave([personal, shared], edit, 'shared')
    expect(plan.status).toBe('ready')
    if (plan.status !== 'ready') throw new Error('編集を受け付けませんでした')
    expect(plan.entries[0]).toBe(personal)
    expect(plan.entries[1]?.title).toBe('更新後')
    expect(planEntrySave([personal], edit, 'shared').status).toBe('missing')
    expect(planEntrySave([personal, shared], { ...edit, space: 'personal' }, 'shared').status).toBe('conflict')
  })
  it('stores the canonical TOTP URI as one otp-secret field and keeps IdP origins', () => {
    const entry = draftToEntry({ ...draft(), totp: 'otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', idpOrigins: ['https://accounts.google.com'] })
    expect(entry.fields.map((field) => field.purpose)).toEqual(['username', 'password', 'otp-secret'])
    expect(entry.fields[2]).toMatchObject({ value: 'otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', sensitive: true, autofill: true })
    expect(entry.idpOrigins).toEqual(['https://accounts.google.com'])
    const edited = draftToEntry({ ...draft(), username: 'changed' }, entry as VaultEntry)
    expect(edited.fields[2]?.id).toBe(entry.fields[2]?.id)
    expect(edited.fields[2]?.value).toBe('otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ')
    expect(edited.idpOrigins).toEqual(['https://accounts.google.com'])
    const cleared = draftToEntry({ ...draft(), totp: '', idpOrigins: [] }, entry as VaultEntry)
    expect(cleared.fields).toHaveLength(2)
    expect(cleared.idpOrigins).toEqual([])
  })
})

describe('draftToEntry Auto-Type persistence', () => {
  it('copies the validated rule and its URL rule into the view entry', () => {
    const entry = draftToEntry(draft())
    expect(entry.urlRules).toEqual([{ id: 'url-a', url: 'https://portal.example/login', mode: 'exact' }])
    expect(entry.autoTypeRules).toEqual([
      { id: 'macro-a', urlRuleId: 'url-a', sequence: '{USERNAME}{TAB}{PASSWORD}', enabled: true },
    ])
  })

  it('does not add an empty Auto-Type collection to a new entry without a macro', () => {
    const plain = draft()
    delete plain.autoTypeRule
    expect(draftToEntry(plain).autoTypeRules).toBeUndefined()
  })

  it('uses an explicit empty array when an existing rule is cleared', () => {
    const previous = draftToEntry(draft())
    const cleared = draft()
    delete cleared.autoTypeRule
    const entry = draftToEntry(cleared, previous as VaultEntry)
    expect(entry.autoTypeRules).toEqual([])
    expect(entry.urlRules).toEqual(previous.urlRules)
  })

  it('edits only the first rule without silently deleting other scoped rules', () => {
    const previous = draftToEntry(draft())
    previous.autoTypeRules!.push({
      id: 'macro-b', urlRuleId: 'url-b', sequence: '{PASSWORD}', enabled: true,
    })
    const changed = draft()
    changed.autoTypeRule = { ...changed.autoTypeRule!, sequence: '{USERNAME}' }
    const entry = draftToEntry(changed, previous)
    expect(entry.autoTypeRules).toEqual([
      expect.objectContaining({ id: 'macro-a', sequence: '{USERNAME}' }),
      expect.objectContaining({ id: 'macro-b', sequence: '{PASSWORD}' }),
    ])
  })

  it('removes URL and Auto-Type rules when a login becomes a group', () => {
    const previous = draftToEntry(draft())
    const group = { ...draft(), kind: 'group' as const }
    const entry = draftToEntry(group, previous)
    expect(entry.url).toBe('')
    expect(entry.urlRules).toEqual([])
    expect(entry.autoTypeRules).toEqual([])
  })
})

describe('draftToEntry additional credential fields', () => {
  it('stores user-added mail settings without changing their ids or sensitivity', () => {
    const entry = draftToEntry({
      ...draft(),
      additionalFields: [
        { id: 'imap-host', label: 'IMAPサーバー', purpose: 'text', value: 'imap.example.test', sensitive: false, autofill: false },
        { id: 'smtp-secret', label: 'SMTPパスワード', purpose: 'secret', value: 'secret', sensitive: true, autofill: false },
      ],
    })
    expect(entry.fields.slice(2)).toEqual([
      expect.objectContaining({ id: 'imap-host', label: 'IMAPサーバー', value: 'imap.example.test', sensitive: false }),
      expect.objectContaining({ id: 'smtp-secret', label: 'SMTPパスワード', value: 'secret', sensitive: true }),
    ])
  })

  it('preserves existing custom fields when an older caller does not send additionalFields', () => {
    const previous = draftToEntry({
      ...draft(),
      additionalFields: [
        { id: 'tenant', label: '組織', purpose: 'tenant', value: 'Example', sensitive: false, autofill: false },
      ],
    })
    const edited = draftToEntry({ ...draft(), username: 'changed' }, previous)
    expect(edited.fields.find((field) => field.id === 'tenant')).toMatchObject({ label: '組織', value: 'Example' })
  })

  it('removes custom fields only when the editor explicitly sends an empty list', () => {
    const previous = draftToEntry({
      ...draft(),
      additionalFields: [
        { id: 'tenant', label: '組織', purpose: 'tenant', value: 'Example', sensitive: false, autofill: false },
      ],
    })
    expect(draftToEntry({ ...draft(), additionalFields: [] }, previous).fields).toHaveLength(2)
  })
})

describe('tags as typed', () => {
  it('also splits at the separators a Japanese keyboard types', () => {
    expect(draftToEntry({ ...draft(), tags: '仕事、銀行，家計, mail' }).tags).toEqual(['仕事', '銀行', '家計', 'mail'])
  })
})
