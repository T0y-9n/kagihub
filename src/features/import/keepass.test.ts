import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import { parseOtpAuthUri } from '../../core/totp'
import type { VaultEntry } from '../vault/types'
import { draftToEntry } from '../vault/entryDraft'
import { itemFieldValue } from '../vault/itemKinds'
import { applyKeePassImport, normalizeKeePassOtp, parseKeePassCsv, parseKeePassFile, parseKeePassXml, parseXml, planKeePassImport, verifyKeePassImport } from './keepass'

const here = dirname(fileURLToPath(import.meta.url))
const xml = readFileSync(join(here, 'fixtures', 'keepass-sample.xml'), 'utf8')
const csv = readFileSync(join(here, 'fixtures', 'keepass-1x.csv'), 'utf8')

const byPath = (entries: VaultEntry[], ...titles: string[]): VaultEntry => {
  let parentId: string | null = null
  let found: VaultEntry | undefined
  for (const title of titles) {
    found = entries.find((entry) => entry.parentId === parentId && entry.title === title)
    if (!found) throw new Error(`not found: ${titles.join(' / ')}`)
    parentId = found.id
  }
  return found as VaultEntry
}
const fieldValue = (entry: VaultEntry, purpose: VaultEntry['fields'][number]['purpose'], label?: string) =>
  entry.fields.find((field) => field.purpose === purpose && (label === undefined || field.label === label))?.value

describe('mini XML parser', () => {
  it('parses nesting, attributes, entities, CDATA and comments', () => {
    const root = parseXml('<?xml version="1.0"?><!-- c --><A x="1&amp;2"><B>t&lt;x&gt;</B><C/><![CDATA[<raw>]]></A>')
    const a = root.children[0]
    expect(a.name).toBe('A'); expect(a.attrs.x).toBe('1&2'); expect(a.children.map((node) => node.name)).toEqual(['B', 'C'])
    expect(a.children[0].text).toBe('t<x>'); expect(a.text).toBe('<raw>')
  })
  it('rejects DOCTYPE and unbalanced tags', () => {
    expect(() => parseXml('<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><A/>')).toThrow(/DOCTYPE/)
    expect(() => parseXml('<A><B></A>')).toThrow()
    expect(() => parseXml('<A>')).toThrow()
  })
})

describe('KeePass 2.x XML', () => {
  const document = parseKeePassXml(xml)
  it('maps the group tree 1:1 (3 levels) and marks the recycle bin', () => {
    expect(document.databaseName).toBe('Key Vault 移行テスト')
    expect(document.groups.map((group) => group.path.join('/'))).toEqual(['業務', '業務/クラウド', '業務/クラウド/Google', '業務/社内NAS', 'ごみ箱'])
    expect(document.groups.find((group) => group.path[0] === 'ごみ箱')?.inRecycleBin).toBe(true)
    expect(document.entries).toHaveLength(6)
    expect(document.entries.filter((entry) => entry.inRecycleBin).map((entry) => entry.title)).toEqual(['削除済みサービス'])
  })
  it('reads Title/UserName/Password/URL/Notes with entities and protected values', () => {
    const root = document.entries.find((entry) => entry.title === 'ルート直下サービス')
    expect(root?.groupPath).toEqual([])
    expect(root?.password).toBe('root-P@ss&word')
    expect(root?.notes).toBe('ルート直下のエントリ & 記号 <テスト> "引用"')
    expect(root?.created).toBe('2026-08-01T00:00:00.000Z'); expect(root?.modified).toBe('2026-08-02T00:00:00.000Z')
    expect(root?.expires).toBeUndefined()
  })
  it('normalizes otp URI, custom fields, KP2A URLs, tags, expiry, history count and attachments', () => {
    const google = document.entries.find((entry) => entry.title === 'Google Workspace 管理')!
    expect(google.groupPath).toEqual(['業務', 'クラウド', 'Google'])
    expect(google.otp.startsWith('otpauth://totp/')).toBe(true)
    expect(parseOtpAuthUri(google.otp)).toMatchObject({ secret: 'JBSWY3DPEHPK3PXP', issuer: 'Google', digits: 6, period: 30, algorithm: 'SHA1' })
    expect(google.custom).toEqual([{ key: '顧客番号', value: 'C-123456', protected: false }, { key: '復旧コード', value: 'abcd-efgh-ijkl', protected: true }])
    expect(google.extraUrls).toEqual(['https://mail.google.com/', 'https://drive.google.com/'])
    expect(google.tags).toEqual(['重要', '共有'])
    expect(google.expires).toBe('2027-12-31T00:00:00.000Z')
    expect(google.historyCount).toBe(2)
    expect(google.attachments).toEqual(['backup-codes.txt'])
    expect(google.notes).toBe('Google Workspace 管理者\n2段階認証あり')
  })
  it('converts TimeOtp-Secret-Base32 + Length/Period/Algorithm to otpauth', () => {
    const aws = document.entries.find((entry) => entry.title === 'AWS コンソール')!
    expect(parseOtpAuthUri(aws.otp)).toMatchObject({ secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', digits: 8, period: 60, algorithm: 'SHA256', issuer: 'AWS コンソール', account: 'ops' })
    expect(aws.custom).toEqual([])
  })
  it('detects the format by content as well as by extension', () => {
    expect(parseKeePassFile('export.txt', xml).format).toBe('xml')
    expect(parseKeePassFile('export.csv', csv).format).toBe('csv')
    expect(() => parseKeePassXml('<Other/>')).toThrow(/KeePassFile/)
  })
})

describe('KeePass Steam Guard fields', () => {
  it('prefers encoder=steam and consumes the accompanying TimeOtp fields', () => {
    const fields = [
      { key: 'otp', value: 'otpauth://totp/Steam:test?secret=63BEDWCQZKTQWPESARIERL5DTTQFCJTK&issuer=Steam&encoder=steam', protected: true },
      { key: 'TimeOtp-Secret-Base32', value: '63BEDWCQZKTQWPESARIERL5DTTQFCJTK', protected: true },
      { key: 'TimeOtp-Algorithm', value: 'HMAC-SHA-1', protected: false },
      { key: 'TimeOtp-Length', value: '5', protected: false },
      { key: 'TimeOtp-Period', value: '30', protected: false },
    ]
    const normalized = normalizeKeePassOtp(fields, 'Steam', 'test')

    expect(parseOtpAuthUri(normalized.otp)).toEqual(expect.objectContaining({ encoder: 'steam', digits: 5, period: 30, algorithm: 'SHA1' }))
    expect(normalized.consumed).toEqual(new Set(fields.map((field) => field.key)))
  })

  it('recognizes a five-character TimeOtp field set as Steam without an otp URI', () => {
    const fields = [
      { key: 'TimeOtp-Secret-Base32', value: '63BEDWCQZKTQWPESARIERL5DTTQFCJTK', protected: true },
      { key: 'TimeOtp-Algorithm', value: 'HMAC-SHA-1', protected: false },
      { key: 'TimeOtp-Length', value: '5', protected: false },
      { key: 'TimeOtp-Period', value: '30', protected: false },
    ]
    const normalized = normalizeKeePassOtp(fields, 'Steam', 'test')

    expect(normalized.error).toBeUndefined()
    expect(parseOtpAuthUri(normalized.otp)).toEqual(expect.objectContaining({ encoder: 'steam', digits: 5, period: 30, algorithm: 'SHA1' }))
    expect(normalized.consumed).toEqual(new Set(fields.map((field) => field.key)))
  })
})

describe('KeePass TimeOtp settings chosen by hand', () => {
  it('reads a seven-digit SHA-512 60-second TimeOtp field set without an otp URI', () => {
    const fields = [
      { key: 'TimeOtp-Secret-Base32', value: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', protected: true },
      { key: 'TimeOtp-Algorithm', value: 'HMAC-SHA-512', protected: false },
      { key: 'TimeOtp-Length', value: '7', protected: false },
      { key: 'TimeOtp-Period', value: '60', protected: false },
    ]
    const normalized = normalizeKeePassOtp(fields, 'Lab', 'operator')

    expect(normalized.error).toBeUndefined()
    expect(parseOtpAuthUri(normalized.otp)).toMatchObject({ algorithm: 'SHA512', digits: 7, period: 60, issuer: 'Lab', account: 'operator' })
    expect(normalized.consumed).toEqual(new Set(fields.map((field) => field.key)))
  })
})

describe('plan → apply → verify round trip', () => {
  const document = parseKeePassXml(xml)
  it('previews counts, excludes the recycle bin by default and flags in-source duplicates', () => {
    const plan = planKeePassImport(document, [], { space: 'shared' })
    expect(plan.stats).toMatchObject({ groups: 4, entries: 5, totp: 2, totpErrors: 0, attachmentsSkipped: 1, duplicates: 2, conflicts: 0, recycleBinEntries: 1, historyEntries: 2 })
    expect(plan.stats.attachmentNames).toEqual(['業務 / クラウド / Google / Google Workspace 管理: backup-codes.txt'])
    const withBin = planKeePassImport(document, [], { space: 'shared', includeRecycleBin: true })
    expect(withBin.stats).toMatchObject({ groups: 5, entries: 6 })
  })
  it('keeps the local calendar day of a KeePass expiry set at local midnight', () => {
    // KeePass stores ExpiryTime as a UTC instant. Local midnight on 2028-01-01 in Japan is
    // 2027-12-31T15:00Z, so cutting the first ten characters shows the day before.
    const localMidnight = new Date(2028, 0, 1, 0, 0, 0).toISOString()
    const shifted = { ...document, entries: document.entries.map((entry) => entry.title === 'Google Workspace 管理' ? { ...entry, expires: localMidnight } : entry) }
    const result = applyKeePassImport(planKeePassImport(shifted, [], { space: 'shared' }), [], { space: 'shared', conflict: 'skip' })
    expect(byPath(result.entries, '業務', 'クラウド', 'Google', 'Google Workspace 管理').expiresAt).toBe('2028-01-01')
  })
  it('imports into an empty vault and verifies every field by SHA-256', async () => {
    const plan = planKeePassImport(document, [], { space: 'shared' })
    const result = applyKeePassImport(plan, [], { space: 'shared', conflict: 'skip' })
    expect(result).toMatchObject({ added: 5, overwritten: 0, skipped: 0, groupsCreated: 4 })
    const google = byPath(result.entries, '業務', 'クラウド', 'Google', 'Google Workspace 管理')
    expect(google.kind).toBe('login'); expect(google.space).toBe('shared')
    expect(google).not.toHaveProperty('relatedIds')
    expect(fieldValue(google, 'username')).toBe('admin@example.jp')
    expect(fieldValue(google, 'password')).toBe('G00gle!Wsp#2026')
    expect(fieldValue(google, 'otp-secret')).toMatch(/^otpauth:\/\/totp\//)
    expect(fieldValue(google, 'text', '顧客番号')).toBe('C-123456')
    expect(google.fields.find((field) => field.label === '復旧コード')).toMatchObject({ purpose: 'secret', sensitive: true, autofill: false })
    expect(google.url).toBe('https://admin.google.com/')
    expect(google.urlRules?.map((rule) => rule.url)).toEqual(['https://admin.google.com/', 'https://mail.google.com/', 'https://drive.google.com/'])
    expect(google.tags).toEqual(['重要', '共有', 'KeePass取込'])
    expect(google.updatedAt).toBe('2026-06-30T12:00:00.000Z')
    expect(google.expiresAt).toBe('2027-12-31')
    expect(google.description).not.toContain('有効期限:')
    expect(google.description).toContain('KeePass 履歴 2件 (最新のみ取込)')
    expect(google.description).toContain('添付 1件は未取込: backup-codes.txt')
    expect(result.entries.find((entry) => entry.title === '削除済みサービス')).toBeUndefined()
    expect(byPath(result.entries, 'ルート直下サービス').parentId).toBeNull()
    const verify = await verifyKeePassImport(parseKeePassXml(xml), result.entries, { space: 'shared' })
    expect(verify.mismatches).toEqual([])
    expect(verify).toMatchObject({ ok: true, expectedEntries: 5, foundEntries: 5, expectedGroups: 4, foundGroups: 4 })
    expect(verify.fieldsChecked).toBe(5 * 2 + 2 + 2 + 5)
  })
  it('detects tampering after import', async () => {
    const result = applyKeePassImport(planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' })
    const tampered = result.entries.map((entry) => entry.title === 'AWS コンソール' ? { ...entry, fields: entry.fields.map((field) => field.purpose === 'password' ? { ...field, value: 'changed' } : field) } : entry)
    const verify = await verifyKeePassImport(document, tampered, { space: 'personal' })
    expect(verify.ok).toBe(false)
    expect(verify.mismatches).toEqual([{ fullPath: '業務 / クラウド / AWS コンソール', field: 'Password', reason: 'SHA-256 不一致' }])
  })
  it('handles conflicts with overwrite / keep-both / skip against an existing vault', async () => {
    const first = applyKeePassImport(planKeePassImport(document, [], { space: 'shared' }), [], { space: 'shared', conflict: 'skip' })
    const relatedTarget = first.entries.find((entry) => entry.title === 'Google Workspace 管理')!
    const existing = first.entries.map((entry) => entry.title === 'AWS コンソール' ? { ...entry, relatedIds: [relatedTarget.id], fields: entry.fields.map((field) => field.purpose === 'password' ? { ...field, value: 'stale' } : field) } : entry)
    const plan = planKeePassImport(document, existing, { space: 'shared' })
    expect(plan.stats.conflicts).toBe(5)
    expect(plan.stats.groups).toBe(4)

    const skipped = applyKeePassImport(plan, existing, { space: 'shared', conflict: 'skip' })
    expect(skipped).toMatchObject({ added: 0, skipped: 5, overwritten: 0, groupsCreated: 0 })
    expect(skipped.entries).toHaveLength(existing.length)

    const overwritten = applyKeePassImport(plan, existing, { space: 'shared', conflict: 'overwrite' })
    expect(overwritten).toMatchObject({ added: 0, skipped: 0, overwritten: 5, groupsCreated: 0 })
    expect(overwritten.entries).toHaveLength(existing.length)
    const aws = byPath(overwritten.entries, '業務', 'クラウド', 'AWS コンソール')
    expect(aws.id).toBe(byPath(existing, '業務', 'クラウド', 'AWS コンソール').id)
    expect(aws.relatedIds).toEqual([relatedTarget.id])
    expect(fieldValue(aws, 'password')).toBe('aws-secret-Pa55')
    expect((await verifyKeePassImport(document, overwritten.entries, { space: 'shared' })).ok).toBe(true)

    const both = applyKeePassImport(plan, existing, { space: 'shared', conflict: 'keep-both' })
    expect(both).toMatchObject({ added: 5, skipped: 0, overwritten: 0 })
    expect(byPath(both.entries, '業務', 'クラウド', 'AWS コンソール (KeePass 2)')).toBeTruthy()
    const verifyBoth = await verifyKeePassImport(document, both.entries, { space: 'shared', conflict: 'keep-both' })
    expect(verifyBoth.mismatches).toEqual([]); expect(verifyBoth.ok).toBe(true)
  })
  it('imports under a chosen parent group and keeps other spaces untouched', () => {
    const parent: VaultEntry = { id: 'p1', parentId: null, kind: 'group', title: '移行', description: '', environment: 'other', ownerLabel: '', url: '', fields: [], tags: [], favorite: false, updatedAt: '2026-01-01T00:00:00.000Z', space: 'personal' }
    const result = applyKeePassImport(planKeePassImport(document, [parent], { space: 'personal', parentId: 'p1' }), [parent], { space: 'personal', parentId: 'p1', conflict: 'skip' })
    expect(byPath(result.entries, '移行', '業務', 'クラウド', 'Google', 'Google Workspace 管理').space).toBe('personal')
    expect(result.entries.every((entry) => entry.space === 'personal')).toBe(true)
  })
})

describe('KeePass 1.x CSV', () => {
  it('reads Account/Login Name/Password/Web Site/Comments with quotes and newlines', async () => {
    const document = parseKeePassCsv(csv)
    expect(document.entries).toHaveLength(2)
    expect(document.entries[1]).toMatchObject({ title: '社内Wiki', username: 'wiki-user', password: 'wiki,pw"quoted"', url: 'https://wiki.example.jp/', notes: '複数行\nメモ', groupPath: [] })
    const result = applyKeePassImport(planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' })
    expect(result.added).toBe(2)
    expect((await verifyKeePassImport(document, result.entries, { space: 'personal' })).ok).toBe(true)
  })
  it('accepts header-less 1.x exports', () => {
    const document = parseKeePassCsv('"A","u","p","https://a.example/","n"\n')
    expect(document.entries[0]).toMatchObject({ title: 'A', username: 'u', password: 'p' })
  })

  it('keeps an existing Wi-Fi kind and all of its fields while importing a real CSV file', () => {
    const secret = crypto.randomUUID()
    const existing = draftToEntry({ kind: 'wifi', title: '作業場のWi-Fi', url: '', username: '', password: crypto.randomUUID(), parentId: null,
      description: '', environment: 'other', ownerLabel: '', tags: '', favorite: false, space: 'personal',
      itemValues: { 'wifi-ssid': '作業場', 'wifi-security': 'WPA3-Personal', 'wifi-password': secret } })
    const document = parseKeePassCsv(csv)
    const result = applyKeePassImport(planKeePassImport(document, [existing], { space: 'personal' }), [existing], { space: 'personal', conflict: 'skip' })
    const kept = result.entries.find(entry => entry.id === existing.id)!
    expect(kept.kind).toBe('wifi')
    expect(kept.fields).toEqual(existing.fields)
    expect(itemFieldValue(kept, 'wifi-password')).toBe(secret)
  })
})

describe('non-http primary URL (androidapp:// etc.)', () => {
  const entry = (url: string, extraUrls: string[]) => ({
    uuid: 'u1', groupPath: ['アプリ'], title: 'Bank App', username: 'user', password: 'pw', url, extraUrls,
    notes: '', otp: '', custom: [], tags: [], historyCount: 0, attachments: [], inRecycleBin: false,
  })
  const document = (url: string, extraUrls: string[]) => ({ format: 'xml' as const, databaseName: '', groups: [{ path: ['アプリ'], inRecycleBin: false }], entries: [entry(url, extraUrls)] })

  it('promotes the single https extra URL to entry.url and urlRules when the primary is androidapp://', async () => {
    const doc = document('androidapp://jp.example.bank', ['https://bank.example/login'])
    const result = applyKeePassImport(planKeePassImport(doc, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' })
    const imported = byPath(result.entries, 'アプリ', 'Bank App')
    expect(imported.url).toBe('https://bank.example/login')
    expect(imported.urlRules?.map((rule) => rule.url)).toEqual(['https://bank.example/login'])
    expect(imported.urlRules?.[0]?.mode).toBe('host')
    const verify = await verifyKeePassImport(doc, result.entries, { space: 'personal' })
    expect(verify.mismatches).toEqual([])
    expect(verify.ok).toBe(true)
  })

  it('keeps the non-http primary when no http(s) URL exists at all', () => {
    const doc = document('androidapp://jp.example.bank', [])
    const result = applyKeePassImport(planKeePassImport(doc, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' })
    const imported = byPath(result.entries, 'アプリ', 'Bank App')
    expect(imported.url).toBe('androidapp://jp.example.bank')
    expect(imported.urlRules).toBeUndefined()
  })

  it('keeps a single https primary without urlRules (unchanged behaviour) and ignores non-http extras', () => {
    const doc = document('https://bank.example/login', ['androidapp://jp.example.bank'])
    const result = applyKeePassImport(planKeePassImport(doc, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' })
    const imported = byPath(result.entries, 'アプリ', 'Bank App')
    expect(imported.url).toBe('https://bank.example/login')
    expect(imported.urlRules).toBeUndefined()
  })
})

describe('KeePass 1.x CSV backslash-escaped quotes via shared parseCsv', () => {
  it('decodes \\" inside quoted cells', () => {
    const document = parseKeePassCsv('"Say \\"hi\\"","u","p\\"w","https://a.example/","n"\n')
    expect(document.entries[0].title).toBe('Say "hi"')
    expect(document.entries[0].password).toBe('p"w')
  })
})

describe('matching source entries to vault items', () => {
  const entryXml = (uuid: string, title: string, password: string) => `<Entry><UUID>${uuid}</UUID><String><Key>Title</Key><Value>${title}</Value></String><String><Key>UserName</Key><Value>same-user</Value></String><String><Key>Password</Key><Value>${password}</Value></String><String><Key>URL</Key><Value>https://same.example.test/</Value></String></Entry>`
  const fileXml = (...groups: string[]) => `<KeePassFile><Meta></Meta><Root><Group><UUID>root</UUID><Name>root</Name>${groups.map((content, index) => `<Group><UUID>g${index}</UUID><Name>G${index}</Name>${content}</Group>`).join('')}</Group></Root></KeePassFile>`

  it('never lets two source entries overwrite the same item', () => {
    const [firstSecret, secondSecret] = [crypto.randomUUID(), crypto.randomUUID()]
    const start = parseKeePassXml(fileXml(entryXml('u0', 'saved', crypto.randomUUID())))
    const existing = applyKeePassImport(planKeePassImport(start, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' }).entries
    const document = parseKeePassXml(fileXml('', entryXml('u1', 'one', firstSecret), entryXml('u2', 'two', secondSecret)))
    const plan = planKeePassImport(document, existing, { space: 'personal' })
    const { entries, overwritten, added } = applyKeePassImport(plan, existing, { space: 'personal', conflict: 'overwrite' })

    expect({ overwritten, added }).toEqual({ overwritten: 1, added: 1 })
    expect(entries.flatMap((entry) => entry.fields.filter((field) => field.purpose === 'password').map((field) => field.value)).sort())
      .toEqual([firstSecret, secondSecret].sort())
  })

  it('counts untitled entries of one group as duplicates in the source', () => {
    const plan = planKeePassImport(parseKeePassXml(fileXml(entryXml('u1', '', 'a') + entryXml('u2', '', 'b'))), [], { space: 'personal' })
    expect(plan.rows.map((row) => row.duplicateInSource)).toEqual([true, true])
  })

  it('keeps a character reference outside Unicode as it is written', () => {
    const document = parseKeePassXml(fileXml(entryXml('u1', 'before &#x110000; &#x41;', 'a')))
    expect(document.entries[0]!.title).toBe('before &#x110000; A')
  })
})
