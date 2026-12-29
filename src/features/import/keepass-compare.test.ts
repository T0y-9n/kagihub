import { DOMParser, XMLSerializer } from '@xmldom/xmldom'
import { Credentials, Kdbx, ProtectedValue } from 'kdbxweb'
import { describe, expect, it } from 'vitest'
import type { CredentialField, VaultEntry } from '../vault/types'
import { applyKeePassImport, planKeePassImport } from './keepass'
import { compareKeePassWithVault, missingOnlyDocument } from './keepass-compare'
import { parseKeePassKdbx } from './keepass-kdbx'

Object.assign(globalThis, { DOMParser, XMLSerializer })

interface Source { group?: string; title: string; user?: string; secret?: string; url?: string; notes?: string; otp?: string; custom?: Record<string, string>; file?: string; recycled?: boolean }

/** Writes a real encrypted KDBX and reads it back through the app's own parser. */
async function keePass(sources: Source[]) {
  const unlock = crypto.randomUUID()
  const credentials = new Credentials(ProtectedValue.fromString(unlock))
  await credentials.ready
  const database = Kdbx.create(credentials, '見比べの試験')
  database.setVersion(3)
  database.createRecycleBin()
  for (const source of sources) {
    const root = database.getDefaultGroup()
    const group = source.group ? root.groups.find((item) => item.name === source.group) ?? database.createGroup(root, source.group) : root
    const entry = database.createEntry(group)
    entry.fields.set('Title', source.title)
    entry.fields.set('UserName', source.user ?? '')
    entry.fields.set('Password', ProtectedValue.fromString(source.secret ?? ''))
    entry.fields.set('URL', source.url ?? '')
    entry.fields.set('Notes', source.notes ?? '')
    if (source.otp) entry.fields.set('otp', ProtectedValue.fromString(source.otp))
    for (const [key, value] of Object.entries(source.custom ?? {})) entry.fields.set(key, ProtectedValue.fromString(value))
    if (source.file) entry.binaries.set(source.file, await database.createBinary(new TextEncoder().encode(crypto.randomUUID()).buffer as ArrayBuffer))
    if (source.recycled) database.remove(entry)
  }
  return parseKeePassKdbx(await database.save(), unlock, { sourceName: 'test.kdbx' })
}

const field = (purpose: CredentialField['purpose'], value: string): CredentialField => ({ id: crypto.randomUUID(), label: purpose, purpose, value, sensitive: purpose === 'password', autofill: true })
function login(title: string, user: string, secret: string, extra: Partial<VaultEntry> = {}): VaultEntry {
  return { id: crypto.randomUUID(), parentId: null, kind: 'login', title, description: '', environment: 'other', ownerLabel: '', url: '',
    fields: [field('username', user), field('password', secret)], tags: [], favorite: false, updatedAt: new Date().toISOString(), space: 'personal', ...extra }
}
const statusOf = (result: ReturnType<typeof compareKeePassWithVault>) => Object.fromEntries(result.rows.map((row) => [row.title, row.status]))

describe('compare a KeePass file with the vault without saving', () => {
  it('finds a moved, renamed or shared item as saved and tells a different password from a missing item', async () => {
    const secrets = Array.from({ length: 5 }, () => crypto.randomUUID())
    const document = await keePass([
      { group: '旧', title: '共有へ移した', user: 'a', secret: secrets[0] },
      { group: '旧', title: '名前を変えた', user: 'b', secret: secrets[1], url: 'https://www.rename.test/login' },
      { group: '旧', title: 'パスワードが違う', user: 'c', secret: secrets[2] },
      { group: '旧', title: 'KVに無い', user: 'd', secret: secrets[3] },
      { group: '旧', title: '捨てた物', user: 'e', secret: secrets[4], recycled: true },
    ])
    const vault = [
      login('共有へ移した', 'a', secrets[0], { space: 'shared' }),
      login('別の名前', 'b', secrets[1], { url: 'https://rename.test/' }),
      login('パスワードが違う', 'c', crypto.randomUUID()),
    ]
    const result = compareKeePassWithVault(document, vault)
    expect(statusOf(result)).toEqual({ '共有へ移した': 'saved', '名前を変えた': 'saved', 'パスワードが違う': 'different', 'KVに無い': 'missing' })
    expect(result.counts).toEqual({ total: 4, saved: 2, incomplete: 0, different: 1, missing: 1, empty: 0, recycleBin: 1 })
  })

  it('does not call an item saved only because another account at the same site or title exists', async () => {
    const document = await keePass([{ title: '同じ店', user: 'second', secret: crypto.randomUUID(), url: 'https://shop.test/' }])
    const result = compareKeePassWithVault(document, [login('同じ店', 'first', crypto.randomUUID(), { url: 'https://shop.test/' })])
    expect(result.rows[0].status).toBe('missing')
  })

  it('does not accept a folder that only carries the same name', async () => {
    const document = await keePass([{ title: 'Mail', user: 'a', secret: crypto.randomUUID() }])
    const folder = login('Mail', 'a', '', { kind: 'group', fields: [] })
    expect(compareKeePassWithVault(document, [folder]).rows[0].status).toBe('missing')
  })

  it('lists the kinds of content the vault item lacks, never the values', async () => {
    const secret = crypto.randomUUID(), note = `復旧-${crypto.randomUUID()}`, pin = crypto.randomUUID()
    const document = await keePass([{ title: '足りない', user: 'a', secret, url: 'https://lack.test/', notes: note, otp: 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP', custom: { 暗証: pin }, file: 'key.txt' }])
    const vault = [login('足りない', 'a', secret)]
    const result = compareKeePassWithVault(document, vault)
    expect(result.rows[0]).toMatchObject({ status: 'incomplete', lacks: ['url', 'notes', 'otp', 'custom', 'attachments'] })
    const text = JSON.stringify(result.rows.map(({ title, fullPath, status, lacks, changedLater }) => ({ title, fullPath, status, lacks, changedLater })))
    for (const value of [secret, note, pin]) expect(text).not.toContain(value)
  })

  it('reports an item that only holds a site address instead of counting it as empty', async () => {
    const document = await keePass([{ title: 'アドレスだけ', url: 'https://only-url.test/' }])
    expect(compareKeePassWithVault(document, []).rows[0].status).toBe('missing')
  })

  it('does not accept a short note only because it is part of another value', async () => {
    const secret = `${crypto.randomUUID()}-42`
    const document = await keePass([{ title: '短いメモ', user: 'a', secret, notes: '42' }])
    expect(compareKeePassWithVault(document, [login('短いメモ', 'a', secret)]).rows[0]).toMatchObject({ status: 'incomplete', lacks: ['notes'] })
  })

  it('reports every item as fully saved after the app itself imported the file', async () => {
    const document = await keePass([
      { group: '仕事', title: '全部入り', user: 'a', secret: crypto.randomUUID(), url: 'https://all.test/', notes: '1行目\r\n2行目', otp: 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP', custom: { 暗証: '0000' }, file: 'key.txt' },
      { title: 'メモだけ', notes: '覚え書き' }, { title: '空' },
    ])
    const imported = applyKeePassImport(planKeePassImport(document, [], { space: 'personal' }), [], { space: 'personal', conflict: 'skip' })
    expect(compareKeePassWithVault(document, imported.entries).counts).toEqual({ total: 3, saved: 2, incomplete: 0, different: 0, missing: 0, empty: 1, recycleBin: 0 })
  })

  it('hands only the missing items and their folders to the import, which leaves the other items unchanged', async () => {
    const kept = crypto.randomUUID()
    const document = await keePass([{ group: '在る', title: '在る物', user: 'a', secret: kept }, { group: '無い', title: '無い物', user: 'b', secret: crypto.randomUUID() }])
    const vault = [login('在る物', 'a', kept)]
    const only = missingOnlyDocument(document, compareKeePassWithVault(document, vault))
    expect(only.entries.map((entry) => entry.title)).toEqual(['無い物'])
    const imported = applyKeePassImport(planKeePassImport(only, vault, { space: 'personal' }), vault, { space: 'personal', conflict: 'keep-both' })
    expect(imported.entries[0]).toEqual(vault[0])
    expect(imported.entries.slice(1).map((entry) => entry.title)).toEqual(['無い', '無い物'])
    expect(compareKeePassWithVault(document, imported.entries).counts.missing).toBe(0)
  })
})
