import { DOMParser, XMLSerializer } from '@xmldom/xmldom'
import { mkdtemp, readFile, rmdir, unlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Credentials, Kdbx, ProtectedValue } from 'kdbxweb'
import { afterEach, describe, expect, it } from 'vitest'
import { setLocale } from '../../i18n/translate'
import { exportVaultKdbx, type VaultExportAttachment } from '../export/vaultExport'
import { attachmentBytes, createAttachment } from '../vault/attachments'
import { ITEM_KIND_SPECS, type ItemKind } from '../vault/itemKinds'
import type { VaultEntry } from '../vault/types'
import { applyKeePassImport, parseKeePassCsv, parseKeePassXml, planKeePassImport, verifyKeePassImport, type KeePassDocument } from './keepass'
import { parseKeePassKdbx } from './keepass-kdbx'
import { applyKeePassSync, planKeePassSync } from './keepass-sync'

Object.assign(globalThis, { DOMParser, XMLSerializer })

const at = '2026-12-02T01:02:03.456Z'
const unlock = `keepass-${crypto.randomUUID()}`

async function throughRealFile(value: ArrayBuffer): Promise<ArrayBuffer> {
  const directory = await mkdtemp(join(tmpdir(), 'key-vault-roundtrip-'))
  const path = join(directory, 'vault.kdbx')
  try {
    await writeFile(path, new Uint8Array(value))
    return Uint8Array.from(await readFile(path)).buffer
  } finally {
    await unlink(path).catch(() => undefined)
    await rmdir(directory).catch(() => undefined)
  }
}

async function exported(entries: VaultEntry[], attachments: VaultExportAttachment[] = [], spaces: Array<'personal' | 'shared'> = ['personal']): Promise<KeePassDocument> {
  return parseKeePassKdbx(await throughRealFile(await exportVaultKdbx(entries, spaces, unlock, attachments)), unlock)
}

/** Opens the exported file the way KeePass does, changes it, and reads the saved result back. */
async function editedInKeePass(entries: VaultEntry[], change: (database: Kdbx) => void): Promise<KeePassDocument> {
  const credentials = new Credentials(ProtectedValue.fromString(unlock))
  await credentials.ready
  const database = await Kdbx.load(await throughRealFile(await exportVaultKdbx(entries, ['personal'], unlock, [])), credentials)
  change(database)
  return parseKeePassKdbx(await throughRealFile(await database.save()), unlock)
}

const kdbxEntry = (database: Kdbx, title: string) => database.getDefaultGroup().groups.find((group) => group.name === '個人')!.entries.find((entry) => entry.fields.get('Title') === title)!

function login(title: string, over: Partial<VaultEntry> = {}): VaultEntry {
  return {
    id: crypto.randomUUID(), parentId: null, kind: 'login', title, description: '一行目\n二行目\n', environment: 'cloud', ownerLabel: '担当',
    url: 'https://rain.example.test/path',
    fields: [
      { id: crypto.randomUUID(), label: '利用者名', purpose: 'username', value: `利用者-${crypto.randomUUID()}`, sensitive: false, autofill: true },
      { id: crypto.randomUUID(), label: '合言葉', purpose: 'password', value: crypto.randomUUID(), sensitive: true, autofill: true },
    ],
    tags: ['仕事'], favorite: true, createdAt: '2026-01-02T03:04:05.678Z', updatedAt: at, space: 'personal', ...over,
  }
}

/** Everything a login can carry that a KDBX entry has no place for. */
function marks(): Partial<VaultEntry> {
  return {
    archived: true, fillOnly: true, auditIgnore: { kinds: ['weak'], at }, templateId: 'template-1', referenceCategoryId: 'category-1',
    searchAliases: ['別名'], searchPurpose: '検索の目的', lastUsedAt: at, idpOrigins: ['https://id.example.test'], relatedIds: [crypto.randomUUID()],
    icon: 'cloud', passwordChangedAt: '2026-05-01T00:00:00.000Z', passwordMaxAgeDays: 30, browserFill: { mode: 'exactHost' },
    siteRotation: { id: 'rotation-1', origin: 'https://rain.example.test', fieldId: 'field-1', purpose: 'password', previous: crypto.randomUUID(), next: crypto.randomUUID() },
  }
}

function everyKind(): VaultEntry[] {
  return (Object.keys(ITEM_KIND_SPECS) as ItemKind[]).map((kind) => ({
    ...login(`種類 ${kind}`), kind, url: '',
    fields: ITEM_KIND_SPECS[kind].fields.map((spec, index) => ({
      id: crypto.randomUUID(), label: spec.label, purpose: spec.purpose, value: spec.purpose === 'wifi-hidden' ? 'false' : String(index + 1), sensitive: spec.sensitive, autofill: false,
    })),
  }))
}

const shape = (entry: VaultEntry) => ({
  kind: entry.kind, title: entry.title, fields: entry.fields.map(({ label, purpose, value, sensitive }) => ({ label, purpose, value, sensitive })),
})

afterEach(() => setLocale('ja'))

describe('KDBX round trip', () => {
  it('restores every item kind with its own fields', async () => {
    const source = everyKind()
    const document = await exported(source)
    const plan = planKeePassImport(document, [], { space: 'personal' })
    const restored = applyKeePassImport(plan, [], { space: 'personal', conflict: 'keep-both' }).entries.filter((entry) => entry.kind !== 'group')

    expect(restored.map(shape)).toEqual(source.map(shape))
  }, 30_000)

  it('does not restore the OS registration of an environment variable', async () => {
    const source = everyKind().find((entry) => entry.kind === 'env')!
    source.fields.push({ id: crypto.randomUUID(), label: '登録', purpose: 'env-registration', value: 'user', sensitive: false, autofill: false })
    const document = await exported([source])
    const [restored] = applyKeePassImport(planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'keep-both' }).entries.filter((entry) => entry.kind !== 'group')

    expect(restored!.kind).toBe('env')
    expect(restored!.fields.some((field) => field.purpose === 'env-registration')).toBe(false)
  }, 30_000)
})

describe('KDBX sync of an untouched export', () => {
  it('finds no difference in items that carry every mark, field and rule', async () => {
    const account = login('参照先のログイン')
    const file = await createAttachment({ name: '手順.txt', type: 'text/plain', bytes: new TextEncoder().encode('手順') })
    const rich = login('全部入り', {
      ...marks(), url: 'https://rain.example.test/path ', expiresAt: '2027-03-04', color: 'red', reprompt: true, tags: ['取込元:移行.kdbx', '仕事'],
      attachments: [file.attachment],
      urlRules: [
        { id: 'rule-1', url: 'https://rain.example.test/path', mode: 'exact' }, { id: 'rule-2', url: 'https://second.example.test', mode: 'subdomain' },
      ],
      autoTypeRules: [
        { id: 'auto-1', windowTitle: '雨*', sequence: '{USERNAME}{TAB}{PASSWORD}', enabled: true },
        { id: 'auto-2', windowTitle: '止めた窓', sequence: '{PASSWORD}', enabled: false },
        { id: 'auto-3', urlRuleId: 'rule-2', sequence: '{USERNAME}', enabled: true },
      ],
    })
    rich.fields.push(
      { id: crypto.randomUUID(), label: '確認コード', purpose: 'otp-secret', value: 'otpauth://totp/rain?secret=JBSWY3DPEHPK3PXP', sensitive: true, autofill: true },
      { id: crypto.randomUUID(), label: '部署', purpose: 'text', value: '開発', sensitive: false, autofill: true },
      { id: crypto.randomUUID(), label: '部署', purpose: 'text', value: '運用', sensitive: false, autofill: false },
      { id: crypto.randomUUID(), label: '', purpose: 'secret', value: `{REF:P@I:${account.id}}`, sensitive: true, autofill: false },
      { id: crypto.randomUUID(), label: '控え', purpose: 'email', value: 'spare@example.test', sensitive: false, autofill: false },
      { id: crypto.randomUUID(), label: '空の欄', purpose: 'text', value: '', sensitive: false, autofill: false },
    )
    const signedIn = login('外部のログイン', { signInWith: { provider: 'google', accountEntryId: account.id } })
    const unnamed = login('利用者名の無い項目')
    unnamed.fields = unnamed.fields.filter((field) => field.purpose === 'password')
    const existing = [account, rich, signedIn, unnamed, ...everyKind()]
    const bytes = await attachmentBytes([file.blob], file.attachment)

    const document = await exported(existing, [{ space: 'personal', sha256: file.attachment.sha256, name: '手順.txt', bytes }])
    const plan = planKeePassSync(document, existing, { space: 'personal' })

    expect(plan.updates.map((update) => ({ was: existing.find((entry) => entry.id === update.entryId), now: update.incoming }))).toEqual([])
    expect(plan.incomingHistoryEntries).toEqual([])
    expect(plan.summary).toEqual({ add: 0, updateFromKeePass: 0, updateFromVault: 0, deletedOnKeePass: 0 })
    expect(plan.entries).toEqual(existing)
  }, 30_000)

  it('finds no difference when the export was written in English and the screen is Japanese', async () => {
    const source = login('英語で書いた項目')
    source.fields.push({ id: crypto.randomUUID(), label: 'メモ', purpose: 'text', value: '控え', sensitive: false, autofill: false })
    const shared = { ...login('共有の項目'), space: 'shared' as const }
    setLocale('en')
    const document = await exported([source, shared], [], ['shared', 'personal'])
    setLocale('ja')

    const plan = planKeePassSync(document, [source, shared], { space: 'personal' })

    expect(plan.updates).toEqual([])
    expect(plan.summary.add).toBe(0)
  }, 30_000)
})

describe('overwriting from KeePass', () => {
  it('takes the KeePass values and keeps the marks KeePass cannot hold', async () => {
    const current = login('KeePassで直した項目', { ...marks(), expiresAt: '2027-03-04' })
    const nextPassword = crypto.randomUUID()
    const document = await editedInKeePass([current], (database) => {
      const entry = kdbxEntry(database, current.title)
      entry.fields.set('Password', ProtectedValue.fromString(nextPassword))
      entry.times.expires = false
      entry.times.lastModTime = new Date('2026-12-03T00:00:00.000Z')
    })

    const synced = applyKeePassSync(planKeePassSync(document, [current], { space: 'personal' }), new Set()).entries[0]!

    const { expiresAt: _expiry, passwordChangedAt: _changed, ...kept } = current
    expect(synced).toEqual({
      ...kept, updatedAt: '2026-12-03T00:00:00.000Z',
      fields: current.fields.map((field) => field.purpose === 'password' ? { ...field, value: nextPassword } : field),
    })
  }, 30_000)

  it('drops a field and a URL removed in KeePass and adds the new ones', async () => {
    const current = login('欄を入れ替えた項目', { urlRules: [
      { id: 'rule-1', url: 'https://rain.example.test/path', mode: 'exact' }, { id: 'rule-2', url: 'https://second.example.test', mode: 'subdomain' },
      { id: 'rule-3', url: 'https://third.example.test', mode: 'host' },
    ] })
    current.fields.push(
      { id: crypto.randomUUID(), label: '消す欄', purpose: 'text', value: '旧', sensitive: false, autofill: false },
      { id: 'kept-field', label: '残す欄', purpose: 'email', value: 'old@example.test', sensitive: false, autofill: true },
    )
    const document = await editedInKeePass([current], (database) => {
      const entry = kdbxEntry(database, current.title)
      entry.fields.delete('消す欄')
      entry.fields.set('残す欄', 'new@example.test')
      entry.fields.set('足した欄', '新')
      entry.fields.delete('KP2A_URL_1')
      entry.times.lastModTime = new Date('2026-12-03T00:00:00.000Z')
    })

    const synced = applyKeePassSync(planKeePassSync(document, [current], { space: 'personal' }), new Set()).entries[0]!

    expect(synced.fields.map(({ label, value }) => [label, value]).slice(2)).toEqual([['残す欄', 'new@example.test'], ['足した欄', '新']])
    expect(synced.fields.find((field) => field.id === 'kept-field')).toMatchObject({ purpose: 'email', autofill: true })
    expect(synced.urlRules).toEqual(current.urlRules!.slice(0, 2))
  }, 30_000)

  it('keeps what a CSV has no column for', () => {
    const current = login('CSVの項目', { ...marks(), expiresAt: '2027-03-04' })
    current.fields.push({ id: crypto.randomUUID(), label: '部署', purpose: 'text', value: '開発', sensitive: false, autofill: false })
    const nextPassword = crypto.randomUUID()
    const document = parseKeePassCsv(`"Account","Login Name","Password","Web Site","Comments"\n"${current.title}","csv-user","${nextPassword}","${current.url}","新しいメモ"\n`)
    const plan = planKeePassImport(document, [current], { space: 'personal' })
    const [after] = applyKeePassImport(plan, [current], { space: 'personal', conflict: 'overwrite' }).entries

    expect(after).toMatchObject({ archived: true, fillOnly: true, siteRotation: current.siteRotation, createdAt: current.createdAt, expiresAt: '2027-03-04', description: '新しいメモ' })
    expect(after!.fields.map((field) => field.value)).toEqual(['csv-user', nextPassword, '開発'])
    expect(after!.tags).toEqual(current.tags)
  })
})

describe('overwriting from a file that KagiHub did not write', () => {
  it('adds neither the import tag nor KeePass dates to the item', () => {
    const current = login('上書きする項目')
    const title = current.title, nextPassword = crypto.randomUUID()
    const source = `<KeePassFile><Meta></Meta><Root><Group><UUID>root</UUID><Name>root</Name><Entry><UUID>u1</UUID>`
      + `<Times><CreationTime>2020-01-02T03:04:05Z</CreationTime></Times>`
      + [['Title', title], ['UserName', 'xml-user'], ['Password', nextPassword], ['URL', current.url], ['Notes', '新しいメモ']]
        .map(([key, value]) => `<String><Key>${key}</Key><Value>${value}</Value></String>`).join('')
      + `<Tags>${current.tags.join(';')}</Tags></Entry></Group></Root></KeePassFile>`
    const document = parseKeePassXml(source)
    expect(document.entries[0]!.created).toBe('2020-01-02T03:04:05.000Z')
    const plan = planKeePassImport(document, [current], { space: 'personal' })
    const { entries, overwritten } = applyKeePassImport(plan, [current], { space: 'personal', conflict: 'overwrite' })
    const after = entries.find((entry) => entry.id === current.id)!

    expect(overwritten).toBe(1)
    expect(after.fields.map((field) => field.value)).toContain(nextPassword)
    expect(after.description).toBe('新しいメモ')
    expect(after.tags).toEqual(current.tags)
  })
})

describe('KDBX expiry day', () => {
  it('stays the same calendar day west of UTC', async () => {
    const zone = process.env.TZ
    process.env.TZ = 'America/New_York'
    try {
      expect(new Date('2027-03-04T00:00:00.000Z').getDate()).toBe(3)
      const source = login('期限のある項目', { expiresAt: '2027-03-04' })
      const document = await exported([source])
      const [restored] = applyKeePassImport(planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'keep-both' }).entries.filter((entry) => entry.kind === 'login')
      expect(restored!.expiresAt).toBe('2027-03-04')
    } finally {
      if (zone === undefined) delete process.env.TZ
      else process.env.TZ = zone
    }
  }, 30_000)
})

describe('importing an export again', () => {
  it('matches items of every kind and verifies them', async () => {
    const source = [login('普通のログイン'), ...everyKind()]
    const document = await exported(source)
    const first = applyKeePassImport(planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'keep-both' })
    const again = planKeePassImport(document, first.entries, { space: 'personal' })

    expect(again.stats.conflicts).toBe(source.length)
    const verified = await verifyKeePassImport(document, first.entries, { space: 'personal' })
    expect(verified.mismatches).toEqual([])
    expect(verified.ok).toBe(true)

    const card = first.entries.find((entry) => entry.kind === 'card')!
    const damaged = first.entries.map((entry) => entry === card ? { ...card, fields: card.fields.map((field) => field.purpose === 'card-number' ? { ...field, value: '違う' } : field) } : entry)
    expect((await verifyKeePassImport(document, damaged, { space: 'personal' })).ok).toBe(false)
  }, 30_000)
})
