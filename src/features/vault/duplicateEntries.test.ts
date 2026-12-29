import { describe, expect, it } from 'vitest'
import {
  canMergeDuplicateGroup,
  duplicateMergeConfirmation,
  findDuplicateEntryGroups,
  planDuplicateEntryMerge,
} from './duplicateEntries'
import { documentFor, viewEntriesFromDocument } from '../../storage/vaultPersistence'
import { entryField, type CredentialField, type VaultEntry } from './types'

function login(id: string, space: VaultEntry['space'], url: string, username: string, secret: string): VaultEntry {
  const fields: CredentialField[] = [
    { id: `${id}-user`, label: 'ID', purpose: 'username', value: username, sensitive: false, autofill: true },
    { id: `${id}-secret`, label: '秘密', purpose: 'password', value: secret, sensitive: true, autofill: true },
  ]
  return {
    id, parentId: null, kind: 'login', title: `項目${id}`, description: '', environment: 'other', ownerLabel: '',
    url, fields, tags: [], favorite: false, updatedAt: `2026-12-02T0${id.length}:00:00.000Z`, space,
  }
}

describe('findDuplicateEntryGroups', () => {
  it('同じ空間のwwwと大文字小文字を寄せ、空のIDとグループを除き、別空間を分ける', () => {
    const sharedSecret = crypto.randomUUID()
    const personalA = login('a', 'personal', 'https://www.Example.test/login', 'operator', sharedSecret)
    const personalB = login('bb', 'personal', 'https://EXAMPLE.test/admin', 'operator', sharedSecret)
    const personalC = login('ccc', 'personal', 'https://example.test/', 'operator', crypto.randomUUID())
    const sharedA = login('dddd', 'shared', 'https://example.test/a', 'operator', sharedSecret)
    const sharedB = login('eeeee', 'shared', 'https://www.example.test/b', 'operator', sharedSecret)
    const emptyUsername = login('ffffff', 'personal', 'https://example.test/empty', '  ', sharedSecret)
    const group = { ...login('ggggggg', 'personal', 'https://example.test/group', 'operator', sharedSecret), kind: 'group' as const }

    const groups = findDuplicateEntryGroups([personalA, personalB, personalC, sharedA, sharedB, emptyUsername, group])

    expect(groups).toHaveLength(2)
    expect(groups.map((candidate) => [candidate.space, candidate.host, candidate.entries.map((entry) => entry.id), candidate.passwordsMatch]))
      .toEqual([
        ['personal', 'example.test', ['a', 'bb', 'ccc'], false],
        ['shared', 'example.test', ['dddd', 'eeeee'], true],
      ])
  })

  it('IDの前後の空白が違う項目は、別のIDとして組にしない', () => {
    const secret = crypto.randomUUID()
    const plain = login('plain', 'personal', 'https://example.test/a', 'operator', secret)
    const spaced = login('spaced', 'personal', 'https://example.test/b', ' operator ', secret)

    expect(findDuplicateEntryGroups([plain, spaced])).toEqual([])
  })
})

describe('planDuplicateEntryMerge', () => {
  it('残す項目の値の欄を変えず、消す項目だけのタグとURLを寄せて既存削除計画で消す', () => {
    const secret = crypto.randomUUID()
    const keeper = {
      ...login('keep', 'personal', 'https://example.test/login', 'operator', secret),
      tags: ['主'],
      urlRules: [{ id: 'keep-rule', url: 'https://example.test/login', mode: 'exact' as const }],
    }
    const first = {
      ...login('first', 'personal', 'https://www.example.test/admin', 'operator', crypto.randomUUID()),
      tags: ['追加', '主'],
      urlRules: [{ id: 'first-rule', url: 'https://example.test/help', mode: 'path-prefix' as const, iosServiceIdentifier: 'service.example' }],
    }
    const second = { ...login('second', 'personal', 'https://example.test/account', 'operator', crypto.randomUUID()), tags: ['別'] }
    const unrelated = login('other', 'personal', 'https://other.test/', 'operator', secret)
    const group = findDuplicateEntryGroups([keeper, first, second, unrelated])[0]!

    const plan = planDuplicateEntryMerge([keeper, first, second, unrelated], group, keeper.id)

    expect(plan.status).toBe('ready')
    if (plan.status !== 'ready') return
    expect(plan.deletedCount).toBe(2)
    expect(plan.addedTags).toBe(2)
    expect(plan.addedUrls).toBe(3)
    expect(plan.entries.map((entry) => entry.id)).toEqual(['keep', 'other'])
    const merged = plan.entries[0]!
    expect(merged.fields).toEqual(keeper.fields)
    expect(merged.tags).toEqual(['主', '追加', '別'])
    expect(merged.url).toBe(keeper.url)
    expect(merged.urlRules?.map((rule) => [rule.url, rule.mode])).toEqual([
      ['https://example.test/login', 'exact'],
      ['https://www.example.test/admin', 'exact'],
      ['https://example.test/help', 'path-prefix'],
      ['https://example.test/account', 'exact'],
    ])
    expect(merged.urlRules?.find((rule) => rule.url === 'https://example.test/help'))
      .toMatchObject({ iosServiceIdentifier: 'service.example' })
  })

  it('画面を開いた後に組の中身が変わった時は、見ていない項目を消さない', () => {
    const secret = crypto.randomUUID()
    const keeper = login('keep', 'personal', 'https://example.test/a', 'operator', secret)
    const removed = login('remove', 'personal', 'https://example.test/b', 'operator', secret)
    const shown = findDuplicateEntryGroups([keeper, removed])[0]!
    const changedUsername = {
      ...removed,
      fields: removed.fields.map((field) => field.purpose === 'username' ? { ...field, value: 'other-operator' } : field),
    }
    const newlyAdded = login('new', 'personal', 'https://www.example.test/c', 'operator', secret)

    expect(planDuplicateEntryMerge([keeper, changedUsername], shown, keeper.id)).toEqual({ status: 'missing' })
    expect(planDuplicateEntryMerge([keeper, removed, newlyAdded], shown, keeper.id)).toEqual({ status: 'missing' })
  })

  it('消す項目の主URLに設定済みの規則がある時は、完全一致に弱めず付随属性も寄せる', () => {
    const secret = crypto.randomUUID()
    const keeper = login('keep', 'personal', 'https://example.test/a', 'operator', secret)
    const removed = {
      ...login('remove', 'personal', 'https://example.test/team', 'operator', secret),
      urlRules: [{
        id: 'removed-main', url: 'https://example.test/team', mode: 'path-prefix' as const,
        iosServiceIdentifier: 'service.example', androidPackageName: 'example.package',
      }],
    }
    const group = findDuplicateEntryGroups([keeper, removed])[0]!

    const plan = planDuplicateEntryMerge([keeper, removed], group, keeper.id)

    expect(plan.status).toBe('ready')
    if (plan.status !== 'ready') return
    expect(plan.addedUrls).toBe(1)
    expect(plan.entries[0]?.urlRules?.find((rule) => rule.url === removed.url)).toMatchObject({
      mode: 'path-prefix', iosServiceIdentifier: 'service.example', androidPackageName: 'example.package',
    })
  })

  it('共有金庫は編集権限がある人だけがまとめられ、個人金庫は役割に左右されない', () => {
    const secret = crypto.randomUUID()
    const personal = findDuplicateEntryGroups([
      login('pa', 'personal', 'https://example.test/a', 'operator', secret),
      login('pb', 'personal', 'https://example.test/b', 'operator', secret),
    ])[0]!
    const shared = findDuplicateEntryGroups([
      login('sa', 'shared', 'https://example.test/a', 'operator', secret),
      login('sb', 'shared', 'https://example.test/b', 'operator', secret),
    ])[0]!

    expect(canMergeDuplicateGroup(personal, false)).toBe(true)
    expect(canMergeDuplicateGroup(shared, false)).toBe(false)
    expect(canMergeDuplicateGroup(shared, true)).toBe(true)
  })

  it('確認文に削除数と寄せる中身を出し、捨てる物があるとは言わない', () => {
    const value = crypto.randomUUID()
    const keeper = login('keep', 'personal', 'https://example.test/a', 'operator', value)
    const removed = {
      ...login('remove', 'personal', 'https://example.test/b', 'operator', value),
      attachments: [{
        id: 'attachment', name: 'recovery.txt', type: 'text/plain', size: 4,
        sha256: 'abcd', addedAt: '2026-12-02T00:00:00.000Z',
      }],
      autoTypeRules: [{ id: 'auto-type', windowTitle: 'Example*', sequence: '{USERNAME}', enabled: true }],
    }
    const group = findDuplicateEntryGroups([keeper, removed])[0]!
    const plan = planDuplicateEntryMerge([keeper, removed], group, keeper.id)

    expect(plan.status).toBe('ready')
    if (plan.status !== 'ready') return
    const message = duplicateMergeConfirmation(keeper.title, plan)
    expect(message).toContain('1件を削除')
    expect(message).toContain('添付1件')
    expect(message).toContain('Auto-Type1件')
    expect(message).not.toContain('移しません')
    expect(message).not.toContain('消えます')
    expect(message).not.toContain('パスワードが違う')
  })

  it('パスワードが違う組では、消す項目のパスワードを残す項目の履歴に残すことを確認文で先に知らせる', () => {
    const keeper = login('keep', 'personal', 'https://example.test/a', 'operator', crypto.randomUUID())
    const removed = login('remove', 'personal', 'https://example.test/b', 'operator', crypto.randomUUID())
    const group = findDuplicateEntryGroups([keeper, removed])[0]!
    const plan = planDuplicateEntryMerge([keeper, removed], group, keeper.id)

    expect(plan.status).toBe('ready')
    if (plan.status !== 'ready') return
    const message = duplicateMergeConfirmation(keeper.title, plan)
    // The warning must come first: it is the one fact that can lock a person out of a site.
    expect(message.split('\n')[0]).toContain('パスワードが違う項目が1件あります')
    expect(message).toContain('「項目keep」の履歴')
    expect(message).not.toContain('移りません')
    for (const field of [...keeper.fields, ...removed.fields]) expect(message).not.toContain(field.value)
  })

  it('消す項目だけが持つメモ・ワンタイム・任意の欄・添付・Auto-Typeを残す項目へ足す', () => {
    const value = crypto.randomUUID()
    const otpUri = `otpauth://totp/x?k=${crypto.randomUUID()}`
    const extraValue = crypto.randomUUID()
    const keeper = login('keep', 'personal', 'https://example.test/a', 'operator', value)
    const base = login('remove', 'personal', 'https://example.test/b', 'operator', value)
    const removed: VaultEntry = {
      ...base,
      description: '回復用の手順は紙にある',
      fields: [
        ...base.fields,
        { id: 'remove-otp', label: 'ワンタイム', purpose: 'otp-secret', value: otpUri, sensitive: true, autofill: false },
        { id: 'remove-extra', label: '暗証', purpose: 'secret', value: extraValue, sensitive: true, autofill: false },
      ],
      attachments: [{ id: 'att', name: 'codes.txt', type: 'text/plain', size: 4, sha256: 'ab12', addedAt: '2026-12-02T00:00:00.000Z' }],
      urlRules: [{ id: 'remove-rule', url: 'https://example.test/b', mode: 'exact' }],
      autoTypeRules: [{ id: 'remove-auto', urlRuleId: 'remove-rule', sequence: '{USERNAME}{TAB}{PASSWORD}{ENTER}', enabled: true }],
    }
    const group = findDuplicateEntryGroups([keeper, removed])[0]!

    const plan = planDuplicateEntryMerge([keeper, removed], group, keeper.id)

    expect(plan.status).toBe('ready')
    if (plan.status !== 'ready') return
    const merged = plan.entries.find((entry) => entry.id === keeper.id)!
    expect(merged.description).toBe('回復用の手順は紙にある')
    expect(entryField(merged, 'otp-secret')).toBe(otpUri)
    expect(merged.fields.find((field) => field.label === '暗証')).toMatchObject({ value: extraValue, sensitive: true })
    expect(new Set(merged.fields.map((field) => field.id)).size).toBe(merged.fields.length)
    expect(merged.attachments?.map((item) => [item.name, item.sha256])).toEqual([['codes.txt', 'ab12']])
    const rule = merged.urlRules?.find((candidate) => candidate.url === 'https://example.test/b')
    expect(rule).toBeDefined()
    expect(merged.autoTypeRules).toHaveLength(1)
    expect(merged.autoTypeRules?.[0]).toMatchObject({ urlRuleId: rule?.id, sequence: '{USERNAME}{TAB}{PASSWORD}{ENTER}', enabled: true })
    expect(merged.autoTypeRules?.[0]?.id).not.toBe('remove-auto')
    expect(plan.addedAttachments).toBe(1)
    expect(plan.addedAutoTypeRules).toBe(1)
  })

  it('同じ種類が両方にある時は残す項目を優先し、消す項目の物は任意の欄として足す', () => {
    const value = crypto.randomUUID()
    const keeperOtp = `otpauth://totp/a?k=${crypto.randomUUID()}`
    const removedOtp = `otpauth://totp/b?k=${crypto.randomUUID()}`
    const same: CredentialField = { id: 'x', label: '部署', purpose: 'text', value: '経理', sensitive: false, autofill: false }
    const keeperBase = login('keep', 'personal', 'https://example.test/a', 'operator', value)
    const keeper: VaultEntry = {
      ...keeperBase,
      description: '残す側のメモ',
      fields: [...keeperBase.fields,
        { id: 'keep-otp', label: 'ワンタイム', purpose: 'otp-secret', value: keeperOtp, sensitive: true, autofill: false },
        { ...same, id: 'keep-x' }],
      attachments: [{ id: 'k-att', name: 'a.txt', type: 'text/plain', size: 1, sha256: 'same', addedAt: '2026-12-01T00:00:00.000Z' }],
    }
    const removedBase = login('remove', 'personal', 'https://example.test/b', 'operator', value)
    const removed: VaultEntry = {
      ...removedBase,
      description: '消す側のメモ',
      fields: [...removedBase.fields,
        { id: 'remove-otp', label: 'ワンタイム', purpose: 'otp-secret', value: removedOtp, sensitive: true, autofill: false },
        { ...same, id: 'remove-x' }],
      attachments: [{ id: 'r-att', name: 'a-copy.txt', type: 'text/plain', size: 1, sha256: 'same', addedAt: '2026-12-01T00:00:00.000Z' }],
    }
    const group = findDuplicateEntryGroups([keeper, removed])[0]!

    const plan = planDuplicateEntryMerge([keeper, removed], group, keeper.id)

    expect(plan.status).toBe('ready')
    if (plan.status !== 'ready') return
    const merged = plan.entries.find((entry) => entry.id === keeper.id)!
    expect(merged.description).toBe('残す側のメモ')
    expect(merged.fields.find((field) => field.label === 'メモ (まとめた項目から)')?.value).toBe('消す側のメモ')
    expect(entryField(merged, 'otp-secret')).toBe(keeperOtp)
    expect(merged.fields.filter((field) => field.purpose === 'otp-secret')).toHaveLength(1)
    expect(merged.fields.find((field) => field.label === 'ワンタイム (まとめた項目から)')).toMatchObject({ value: removedOtp, sensitive: true })
    expect(merged.fields.filter((field) => field.label === '部署')).toHaveLength(1)
    expect(merged.attachments).toHaveLength(1)
  })

  it('パスワードが違えば、消す項目のパスワードを残す項目の履歴の1版として1回の保存で残す', () => {
    const keeper = login('keep', 'personal', 'https://example.test/a', 'operator', crypto.randomUUID())
    const removed = login('remove', 'personal', 'https://example.test/b', 'operator', crypto.randomUUID())
    const saved = documentFor('personal', [keeper, removed], 'space-personal')
    const group = findDuplicateEntryGroups([keeper, removed])[0]!
    const plan = planDuplicateEntryMerge([keeper, removed], group, keeper.id)

    expect(plan.status).toBe('ready')
    if (plan.status !== 'ready') return
    const next = documentFor('personal', plan.entries, 'space-personal', saved, undefined, undefined, [], plan.passwordVersions)

    const current = next.entries.find((entry) => entry.id === keeper.id)!
    expect(current.fields.find((field) => field.purpose === 'password')?.value).toBe(entryField(keeper, 'password'))
    const versions = next.entryVersions?.filter((version) => version.entryId === keeper.id) ?? []
    const passwords = versions.map((version) => version.snapshot.fields.find((field) => field.purpose === 'password')?.value)
    expect(passwords).toContain(entryField(removed, 'password'))
  })

  it('パスワードが同じ組では、履歴の版を足さない', () => {
    const value = crypto.randomUUID()
    const keeper = login('keep', 'personal', 'https://example.test/a', 'operator', value)
    const removed = login('remove', 'personal', 'https://example.test/b', 'operator', value)
    const group = findDuplicateEntryGroups([keeper, removed])[0]!
    const plan = planDuplicateEntryMerge([keeper, removed], group, keeper.id)

    expect(plan.status).toBe('ready')
    if (plan.status !== 'ready') return
    expect(plan.passwordVersions).toEqual([])
  })

  it('まとめで消した項目は、パスワードごと「最近削除した項目」に残り、確認文もそう言う', () => {
    const keeper = login('keep', 'personal', 'https://example.test/a', 'operator', crypto.randomUUID())
    const removed = login('remove', 'personal', 'https://example.test/b', 'operator', crypto.randomUUID())
    const saved = documentFor('personal', [keeper, removed], 'space-personal')
    const group = findDuplicateEntryGroups([keeper, removed])[0]!
    const plan = planDuplicateEntryMerge([keeper, removed], group, keeper.id)

    expect(plan.status).toBe('ready')
    if (plan.status !== 'ready') return
    const merged = documentFor('personal', plan.entries, 'space-personal', saved)
    const kept = merged.deletedEntries?.find((entry) => entry.entryId === removed.id)
    expect(kept?.snapshot.fields.find((field) => field.purpose === 'password')?.value).toBe(entryField(removed, 'password'))

    const message = duplicateMergeConfirmation(keeper.title, plan)
    expect(message).toContain('「最近削除した項目」から30日以内なら元に戻せます')
    expect(message).not.toContain('元に戻せません')
  })

  it('確認文は、個人の空間で選んだ保管の日数を約束する', () => {
    const keeper = login('keep', 'personal', 'https://example.test/a', 'operator', crypto.randomUUID())
    const removed = login('remove', 'personal', 'https://example.test/b', 'operator', crypto.randomUUID())
    const group = findDuplicateEntryGroups([keeper, removed])[0]!
    const plan = planDuplicateEntryMerge([keeper, removed], group, keeper.id)
    expect(plan.status).toBe('ready')
    if (plan.status !== 'ready') return

    const week = duplicateMergeConfirmation(keeper.title, plan, 7)
    expect(week).toContain('「最近削除した項目」から7日以内なら元に戻せます')
    expect(week).not.toContain('30日')
    const kept = duplicateMergeConfirmation(keeper.title, plan, 'never')
    expect(kept).toContain('「最近削除した項目」から元に戻せます')
    expect(kept).not.toMatch(/\d+日以内/)
  })
})

describe('重複の点検に出す項目', () => {
  it('アーカイブした項目は組にしない', () => {
    const value = crypto.randomUUID()
    const active = login('active', 'personal', 'https://example.test/a', 'operator', value)
    const archived = { ...login('archived', 'personal', 'https://example.test/b', 'operator', value), archived: true }

    expect(findDuplicateEntryGroups([active, archived])).toEqual([])
  })

  it('ごみ箱へ移した項目は、金庫から読み戻した項目にも組にも出ない', () => {
    const value = crypto.randomUUID()
    const kept = login('kept', 'personal', 'https://example.test/a', 'operator', value)
    const trashed = login('trashed', 'personal', 'https://example.test/b', 'operator', value)
    const before = documentFor('personal', [kept, trashed], 'space-personal')
    const after = documentFor('personal', [kept], 'space-personal', before)

    expect(after.deletedEntries?.map((entry) => entry.entryId)).toEqual(['trashed'])
    const reread = viewEntriesFromDocument(after, 'personal')
    expect(reread.map((entry) => entry.id)).toEqual(['kept'])
    expect(findDuplicateEntryGroups(reread)).toEqual([])
  })
})
