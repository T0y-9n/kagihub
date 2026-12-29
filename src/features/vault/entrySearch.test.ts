import { describe, expect, it } from 'vitest'
import { createAttachment } from './attachments'
import { draftToEntry } from './entryDraft'
import { filterEntriesBySearch } from './entrySearch'
import { parseSearchQuery } from './searchQuery'
import { addSavedSearch, savedSearchesFromSettings, savedSearchesSettings } from './savedSearches'
import type { EntryDraft } from './types'

describe('vault entry search query', () => {
  it('indexes archived parents once across terms and candidates', () => {
    const folder = draftToEntry({ parentId: null, kind: 'group', title: 'Archive Folder', url: '',
      username: '', password: '', description: '', environment: 'local',
      ownerLabel: '', tags: '', favorite: false, space: 'personal' })
    const first = { ...folder, id: 'first', parentId: folder.id, title: 'First', archived: true }
    const second = { ...first, id: 'second', title: 'Second' }
    const allEntries = [{ ...folder, archived: true }, first, second]
    const archivedFolder = allEntries[0]!
    let folderReads = 0
    Object.defineProperty(allEntries, 0, {
      get: () => {
        folderReads += 1
        return archivedFolder
      },
    })

    expect(filterEntriesBySearch([first, second], 'archive folder -title:second', allEntries)).toEqual([first])
    expect(folderReads).toBe(1)
    folderReads = 0
    expect(filterEntriesBySearch([first, second], 'title:first', allEntries)).toEqual([first])
    expect(folderReads).toBe(0)
  })

  it('requires every word, keeps quoted words together, excludes minus words, and normalizes Japanese width', () => {
    const work = draftToEntry({ parentId: null, kind: 'login', title: 'Google Work', url: 'https://work.example.test/sign-in',
      username: crypto.randomUUID(), password: crypto.randomUUID(), description: '', environment: 'cloud',
      ownerLabel: '', tags: '仕事, 管理', favorite: false, space: 'personal' })
    const privateEntry = draftToEntry({ parentId: null, kind: 'login', title: 'Google Private', url: 'https://private.example.test/sign-in',
      username: crypto.randomUUID(), password: crypto.randomUUID(), description: '', environment: 'cloud',
      ownerLabel: '', tags: '私用', favorite: false, space: 'personal' })
    const entries = [work, privateEntry]

    expect(filterEntriesBySearch(entries, 'Google 仕事', entries).map(entry => entry.title)).toEqual(['Google Work'])
    expect(filterEntriesBySearch(entries, '"Google Work"', entries).map(entry => entry.title)).toEqual(['Google Work'])
    expect(filterEntriesBySearch(entries, 'Google -tag:私用', entries).map(entry => entry.title)).toEqual(['Google Work'])
    expect(filterEntriesBySearch(entries, 'Ｇｏｏｇｌｅ　仕事', entries).map(entry => entry.title)).toEqual(['Google Work'])
    expect(filterEntriesBySearch(entries, '　 "" 　', entries)).toEqual(entries)
  })

  it('matches url: against every URL rule of an item, not only the first URL', () => {
    const base = draftToEntry({ parentId: null, kind: 'login', title: 'Google Workspace', url: 'https://admin.example.test/',
      username: 'admin', password: crypto.randomUUID(), description: '', environment: 'cloud',
      ownerLabel: '', tags: '', favorite: false, space: 'personal' })
    const login = { ...base, urlRules: [
      { id: 'rule-admin', url: 'https://admin.example.test/', mode: 'host' as const },
      { id: 'rule-mail', url: 'https://mail.example.test/', mode: 'host' as const },
    ] }
    expect(filterEntriesBySearch([login], 'url:mail.example.test', [login])).toEqual([login])
    expect(filterEntriesBySearch([login], '-url:mail.example.test', [login])).toEqual([])
  })
  it('matches every supported field only against that field', () => {
    const login = draftToEntry({ parentId: null, kind: 'login', title: '社内入口', url: 'https://portal.example.test/home',
      username: 'operator-alias', password: crypto.randomUUID(), description: '週次の説明', environment: 'cloud',
      ownerLabel: '総務', tags: '仕事, 管理', favorite: false, space: 'personal' })
    const note = draftToEntry({ parentId: null, kind: 'note', title: '引継ぎ', url: '', username: '', password: String(),
      itemValues: { 'note-body': '交代時のメモ本文' }, description: '説明の補足', environment: 'local',
      ownerLabel: '', tags: '', favorite: false, space: 'shared' })
    const entries = [login, note]

    expect(filterEntriesBySearch(entries, 'title:社内', entries)).toEqual([login])
    expect(filterEntriesBySearch(entries, 'url:portal.example.test', entries)).toEqual([login])
    expect(filterEntriesBySearch(entries, 'tag:管理', entries)).toEqual([login])
    expect(filterEntriesBySearch(entries, 'note:説明', entries)).toEqual([login, note])
    expect(filterEntriesBySearch(entries, 'note:"メモ本文"', entries)).toEqual([note])
    expect(filterEntriesBySearch(entries, 'user:operator-alias', entries)).toEqual([login])
    expect(filterEntriesBySearch(entries, 'kind:note', entries)).toEqual([note])
    expect(filterEntriesBySearch(entries, 'kind:秘密のメモ', entries)).toEqual([note])
    expect(filterEntriesBySearch(entries, 'space:personal', entries)).toEqual([login])
    expect(filterEntriesBySearch(entries, 'space:共有', entries)).toEqual([note])
  })

  it('matches favorite, archived, TOTP, attachment, passkey, and SSH states without reading their secret values', async () => {
    const favorite = draftToEntry({ parentId: null, kind: 'login', title: 'お気に入り', url: 'https://favorite.example.test',
      username: crypto.randomUUID(), password: crypto.randomUUID(), description: '', environment: 'cloud',
      ownerLabel: '', tags: '', favorite: true, space: 'personal' })
    const archived = { ...draftToEntry({ parentId: null, kind: 'login', title: '保管済み', url: 'https://archived.example.test',
      username: crypto.randomUUID(), password: crypto.randomUUID(), description: '', environment: 'cloud',
      ownerLabel: '', tags: '', favorite: false, space: 'personal' }), archived: true }
    const totp = draftToEntry({ parentId: null, kind: 'login', title: '確認コード付き', url: 'https://totp.example.test',
      username: crypto.randomUUID(), password: crypto.randomUUID(), totp: `otpauth://totp/test?secret=${crypto.randomUUID()}`,
      description: '', environment: 'cloud', ownerLabel: '', tags: '', favorite: false, space: 'personal' })
    const made = await createAttachment({ name: '資料.txt', type: 'text/plain', bytes: new TextEncoder().encode('添付の実データ') })
    const attachment = { ...draftToEntry({ parentId: null, kind: 'note', title: '添付付き', url: '', username: '', password: String(),
      itemValues: { 'note-body': '本文' }, description: '', environment: 'local', ownerLabel: '', tags: '', favorite: false,
      space: 'shared' }), attachments: [made.attachment] }
    const passkey = draftToEntry({ parentId: null, kind: 'passkey', title: '鍵で入る', url: '', username: '', password: String(),
      itemValues: { 'passkey-rp-id': 'passkey.example.test', 'passkey-private-key': crypto.randomUUID() }, description: '',
      environment: 'cloud', ownerLabel: '', tags: '', favorite: false, space: 'personal' })
    const ssh = draftToEntry({ parentId: null, kind: 'ssh-key', title: '署名鍵', url: '', username: '', password: String(),
      itemValues: { 'ssh-private-key': crypto.randomUUID(), 'ssh-public-key': 'ssh-ed25519 public' }, description: '',
      environment: 'local', ownerLabel: '', tags: '', favorite: false, space: 'personal' })
    const entries = [favorite, archived, totp, attachment, passkey, ssh]

    expect(filterEntriesBySearch(entries, 'is:favorite', entries)).toEqual([favorite])
    expect(filterEntriesBySearch(entries, 'is:archived', entries)).toEqual([archived])
    expect(filterEntriesBySearch(entries, 'has:totp', entries)).toEqual([totp])
    expect(filterEntriesBySearch(entries, 'has:attachment', entries)).toEqual([attachment])
    expect(filterEntriesBySearch(entries, 'has:passkey', entries)).toEqual([passkey])
    expect(filterEntriesBySearch(entries, 'has:ssh', entries)).toEqual([ssh])
  })

  it('applies the archived state only to the entries in the current list', () => {
    const active = draftToEntry({ parentId: null, kind: 'login', title: '通常の入口', url: 'https://active.example.test',
      username: crypto.randomUUID(), password: crypto.randomUUID(), description: '', environment: 'cloud',
      ownerLabel: '', tags: '', favorite: false, space: 'personal' })
    const archived = { ...draftToEntry({ parentId: null, kind: 'login', title: '保管した入口', url: 'https://stored.example.test',
      username: crypto.randomUUID(), password: crypto.randomUUID(), description: '', environment: 'cloud',
      ownerLabel: '', tags: '', favorite: false, space: 'personal' }), archived: true }
    const entries = [active, archived]

    expect(filterEntriesBySearch([active], 'is:archived', entries)).toEqual([])
    expect(filterEntriesBySearch([archived], 'is:archived', entries)).toEqual([archived])
  })

  it('does not treat an empty reserved TOTP field as a configured TOTP', () => {
    const entry = draftToEntry({ parentId: null, kind: 'login', title: '入力待ち', url: 'https://pending.example.test',
      username: crypto.randomUUID(), password: crypto.randomUUID(), description: '', environment: 'cloud',
      ownerLabel: '', tags: '', favorite: false, space: 'personal' })
    entry.fields.push({ id: crypto.randomUUID(), label: 'ワンタイムコード', purpose: 'otp-secret', value: String(), sensitive: true, autofill: true })

    expect(filterEntriesBySearch([entry], 'has:totp', [entry])).toEqual([])
  })

  it('keeps an unknown field selector as ordinary searchable text', () => {
    const named = draftToEntry({ parentId: null, kind: 'login', title: 'foo:bar の入口', url: 'https://unknown.example.test',
      username: crypto.randomUUID(), password: crypto.randomUUID(), description: '', environment: 'cloud',
      ownerLabel: '', tags: '', favorite: false, space: 'personal' })
    expect(filterEntriesBySearch([named], 'foo:bar', [named])).toEqual([named])
  })

  it('never matches a password, TOTP seed, or sensitive custom field value', () => {
    const passwordValue = crypto.randomUUID()
    const totpSeed = crypto.randomUUID()
    const customSecret = crypto.randomUUID()
    const entry = draftToEntry({ parentId: null, kind: 'login', title: '秘密を持つ入口', url: 'https://secret.example.test',
      username: 'public-user', password: passwordValue, totp: `otpauth://totp/test?secret=${totpSeed}`,
      additionalFields: [{ id: crypto.randomUUID(), label: '秘密欄', purpose: 'secret', value: customSecret, sensitive: true, autofill: false }],
      description: '', environment: 'cloud', ownerLabel: '', tags: '', favorite: false, space: 'personal' })

    expect(filterEntriesBySearch([entry], passwordValue, [entry])).toEqual([])
    expect(filterEntriesBySearch([entry], totpSeed, [entry])).toEqual([])
    expect(filterEntriesBySearch([entry], customSecret, [entry])).toEqual([])
  })

  it('never matches attachment names, passkey private keys, or SSH private keys', async () => {
    const attachmentName = `${crypto.randomUUID()}.txt`
    const made = await createAttachment({ name: attachmentName, type: 'text/plain', bytes: new TextEncoder().encode('添付の本文') })
    const attachment = { ...draftToEntry({ parentId: null, kind: 'note', title: '添付付きの記録', url: '', username: '', password: String(),
      itemValues: { 'note-body': '公開する本文' }, description: '', environment: 'local', ownerLabel: '', tags: '', favorite: false,
      space: 'shared' }), attachments: [made.attachment] }
    const passkeyPrivateKey = crypto.randomUUID()
    const passkey = draftToEntry({ parentId: null, kind: 'passkey', title: 'サイトの鍵', url: '', username: '', password: String(),
      itemValues: { 'passkey-rp-id': 'secure.example.test', 'passkey-private-key': passkeyPrivateKey }, description: '',
      environment: 'cloud', ownerLabel: '', tags: '', favorite: false, space: 'personal' })
    const sshPrivateKey = crypto.randomUUID()
    const ssh = draftToEntry({ parentId: null, kind: 'ssh-key', title: '端末の鍵', url: '', username: '', password: String(),
      itemValues: { 'ssh-private-key': sshPrivateKey, 'ssh-public-key': 'ssh-ed25519 visible' }, description: '',
      environment: 'local', ownerLabel: '', tags: '', favorite: false, space: 'personal' })
    const entries = [attachment, passkey, ssh]

    expect(filterEntriesBySearch(entries, attachmentName, entries)).toEqual([])
    expect(filterEntriesBySearch(entries, passkeyPrivateKey, entries)).toEqual([])
    expect(filterEntriesBySearch(entries, sshPrivateKey, entries)).toEqual([])
  })
})

describe('quick access search', () => {
  it('supports words, quotes, exclusion, title, and URL while rejecting full-list-only selectors', () => {
    const named = draftToEntry({ parentId: null, kind: 'login', title: '青い 扉', url: 'https://blue.example.test/sign-in',
      username: crypto.randomUUID(), password: crypto.randomUUID(), description: '説明にだけ針', environment: 'cloud',
      ownerLabel: '', tags: '仕事', favorite: true, space: 'personal' })
    const other = draftToEntry({ parentId: null, kind: 'login', title: '赤い扉', url: 'https://red.example.test/sign-in',
      username: crypto.randomUUID(), password: crypto.randomUUID(), description: '', environment: 'cloud',
      ownerLabel: '', tags: '', favorite: false, space: 'personal' })
    const entries = [named, other]

    expect(filterEntriesBySearch(entries, '青い "扉"', entries, 'quick')).toEqual([named])
    expect(filterEntriesBySearch(entries, '扉 -url:red.example.test', entries, 'quick')).toEqual([named])
    expect(filterEntriesBySearch(entries, 'title:青い', entries, 'quick')).toEqual([named])
    expect(filterEntriesBySearch(entries, 'url:red.example.test', entries, 'quick')).toEqual([other])
    expect(filterEntriesBySearch(entries, 'tag:仕事', entries, 'quick')).toEqual([])
    expect(filterEntriesBySearch(entries, '-tag:仕事', entries, 'quick')).toEqual([])
    expect(filterEntriesBySearch(entries, 'is:favorite', entries, 'quick')).toEqual([])
    expect(filterEntriesBySearch(entries, '針', entries, 'quick')).toEqual([])
  })
})

describe('expiry search terms', () => {
  // Local noon so the calendar day does not shift with the time zone of the machine running the test.
  const now = new Date(2026, 11, 2, 12, 0, 0)
  const login = (title: string, expiresAt?: string) => ({ ...draftToEntry({ parentId: null, kind: 'login', title,
    url: 'https://expiry.example.test/', username: 'alias', password: crypto.randomUUID(), description: '',
    environment: 'cloud', ownerLabel: '', tags: '', favorite: false, space: 'personal' }), expiresAt })
  const past = login('過ぎた', '2026-12-01')
  const today = login('今日まで', '2026-12-02')
  const in14 = login('14日後', '2026-12-16')
  const in20 = login('20日後', '2026-12-22')
  const none = login('期限なし')
  const license = draftToEntry({ parentId: null, kind: 'license', title: 'ライセンス', url: '', username: '', password: String(),
    itemValues: { 'license-expiry': '2026-12-10' }, description: '', environment: 'local',
    ownerLabel: '', tags: '', favorite: false, space: 'personal' })
  const entries = [past, today, in14, in20, none, license]
  const titles = (query: string) => filterEntriesBySearch(entries, query, entries, 'full', now).map(entry => entry.title)

  it('is:expired picks items whose expiry day has passed, and nothing else', () => {
    expect(titles('is:expired')).toEqual(['過ぎた'])
    expect(titles('-is:expired')).toEqual(['今日まで', '14日後', '20日後', '期限なし', 'ライセンス'])
  })

  it('is:expiring picks items that expire within 14 days from today, counting the kind-specific expiry too', () => {
    expect(titles('is:expiring')).toEqual(['今日まで', '14日後', 'ライセンス'])
  })

  it('expiring:N changes the number of days', () => {
    expect(titles('expiring:30')).toEqual(['今日まで', '14日後', '20日後', 'ライセンス'])
    expect(titles('expiring:0')).toEqual(['今日まで'])
    expect(titles('expiring:7')).toEqual(['今日まで'])
  })

  it('accepts the Japanese words for the same terms', () => {
    expect(titles('is:期限切れ')).toEqual(titles('is:expired'))
    expect(titles('is:期限間近')).toEqual(titles('is:expiring'))
    expect(titles('期限間近:30')).toEqual(titles('expiring:30'))
  })

  it('treats a malformed day count as an ordinary word', () => {
    expect(parseSearchQuery('expiring:abc')).toEqual([{ excluded: false, field: 'any', value: 'expiring:abc' }])
    expect(parseSearchQuery('expiring:-3')).toEqual([{ excluded: false, field: 'any', value: 'expiring:-3' }])
  })

  it('works from a saved search unchanged', () => {
    const saved = savedSearchesFromSettings(savedSearchesSettings(addSavedSearch([], '期限が近い', 'is:expiring -tag:私用')))
    expect(filterEntriesBySearch(entries, saved[0]!.query, entries, 'full', now).map(entry => entry.title))
      .toEqual(['今日まで', '14日後', 'ライセンス'])
  })

  it('is not available in quick access', () => {
    expect(filterEntriesBySearch(entries, 'is:expired', entries, 'quick', now)).toEqual([])
  })

  it('reads the card, identity and license fields in every stored form, and never counts an unreadable one', () => {
    const item = (kind: 'card' | 'identity', title: string, itemValues: EntryDraft['itemValues']) => draftToEntry({ parentId: null, kind,
      title, url: '', username: '', password: String(), itemValues, description: '', environment: 'local',
      ownerLabel: '', tags: '', favorite: false, space: 'personal' })
    const monthCard = item('card', '年月のカード', { 'card-expiry': '202612' })
    const stampedId = item('identity', '取り込んだ免許証', { 'id-expiry': String(Date.UTC(2026, 11, 5) / 1000) })
    const japaneseId = item('identity', '和文の資格', { 'id-expiry': '2026年11月30日' })
    const unknownId = item('identity', '読めない期限', { 'id-expiry': 'いつか' })
    const forms = [monthCard, stampedId, japaneseId, unknownId]
    const find = (query: string) => filterEntriesBySearch(forms, query, forms, 'full', now).map(entry => entry.title)
    expect(find('is:expired')).toEqual(['和文の資格'])
    expect(find('is:expiring')).toEqual(['取り込んだ免許証'])
    expect(find('expiring:30')).toEqual(['年月のカード', '取り込んだ免許証'])
    expect(find('expiring:9999')).not.toContain('読めない期限')
  })
})
