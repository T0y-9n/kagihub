import { DOMParser, XMLSerializer } from '@xmldom/xmldom'
import { Credentials, Kdbx, ProtectedValue } from 'kdbxweb'
import { describe, expect, it } from 'vitest'
import { decryptVaultEnvelope, encryptVaultDocument, generateSpaceDek, type VaultDocument } from '../../core'
import { mergeVaultDocuments } from '../../core/merge'
import type { VaultEntry as CoreVaultEntry } from '../../core/types'
import { documentFor, restoreEntryView, viewEntriesFromDocument } from '../../storage/vaultPersistence'
import { exportVaultKdbx } from '../export/vaultExport'
import { importBitwardenJson } from '../import/bitwardenJson'
import { importBrowserCsv, importedRowToDraft } from '../import/csv'
import { applyKeePassImport, parseKeePassXml, planKeePassImport } from '../import/keepass'
import { parseKeePassKdbx } from '../import/keepass-kdbx'
import { duplicateEntry } from '../vault/entryDuplicate'
import { draftToEntry } from '../vault/entryDraft'
import type { VaultEntry } from '../vault/types'

Object.assign(globalThis, { DOMParser, XMLSerializer })

/** KeePassXC has no such mark: Key Vault keeps it in the entry CustomData under its own key. */
const kdbxRepromptMark = 'KeyVault.Reprompt'

const at = '2026-12-02T01:00:00.000Z'
const author = { deviceId: 'device-reprompt', deviceName: '検査端末' }

function coreEntry(id: string, title: string, reprompt?: boolean): CoreVaultEntry {
  return {
    id, parentId: null, kind: 'login', environment: 'other', title, urls: [], fields: [], tags: [], favorite: false,
    createdAt: at, updatedAt: at, updatedByDeviceId: 'device-reprompt', revision: 1, ...(reprompt ? { reprompt: true } : {}),
  }
}

function repromptDocument(): VaultDocument {
  return {
    schemaVersion: 1, vaultId: 'vault-reprompt', spaceId: 'space-reprompt', name: '個人保管庫', createdAt: at, updatedAt: at,
    entries: [coreEntry('marked', '印の項目', true), coreEntry('plain', '印なし')],
    tombstones: [], changes: [], settings: {},
  }
}

function viewLogin(title: string, reprompt?: boolean): VaultEntry {
  return draftToEntry({ kind: 'login', title, url: `https://${encodeURIComponent(title)}.example.test/`, username: 'reprompt-user',
    password: `pw-${crypto.randomUUID()}`, parentId: null, description: '', environment: 'cloud', ownerLabel: '', tags: '', favorite: false,
    space: 'personal', ...(reprompt === undefined ? {} : { reprompt }) })
}

describe('the re-prompt mark in the saved vault', () => {
  it('keeps the mark through a real encrypted document and back without a new version', async () => {
    const document = repromptDocument()
    const dek = generateSpaceDek()
    const encrypted = await encryptVaultDocument(document, dek, [], { name: 'argon2id', salt: 'salt', userKekSalt: 'user-salt', memoryKiB: 8, iterations: 1, parallelism: 1 })
    const read = viewEntriesFromDocument(await decryptVaultEnvelope(encrypted, dek), 'personal')

    expect(read.find((item) => item.id === 'marked')?.reprompt).toBe(true)
    expect(read.find((item) => item.id === 'plain')?.reprompt).toBeUndefined()
    const written = documentFor('personal', read, document.spaceId, document, undefined, author)
    expect(written.entries.find((item) => item.id === 'marked')?.reprompt).toBe(true)
    expect(written.entries.find((item) => item.id === 'marked')?.revision).toBe(1)
    dek.fill(0)
  })

  it('counts turning the mark off as an edit and brings it back from the older version in the history', () => {
    const document = repromptDocument()
    const read = viewEntriesFromDocument(document, 'personal')
    const unmarked = read.map((item) => item.id === 'marked' ? { ...item, reprompt: undefined } : item)
    const written = documentFor('personal', unmarked, document.spaceId, document, undefined, author)
    const saved = written.entries.find((item) => item.id === 'marked')!
    expect(saved.reprompt).toBeUndefined()
    expect(saved.revision).toBe(2)

    const current = viewEntriesFromDocument(written, 'personal').find((item) => item.id === 'marked')!
    expect(restoreEntryView(current, document.entries[0]!).reprompt).toBe(true)
    expect(restoreEntryView(current, document.entries[1]!).reprompt).toBeUndefined()
  })

  it('keeps a mark set on one device while another device renames the item', () => {
    const base = repromptDocument()
    base.entries[1] = { ...base.entries[1]! }
    const local = structuredClone(base)
    local.entries[1] = { ...local.entries[1]!, title: '手元で変えた名前', revision: 2 }
    const remote = structuredClone(base)
    remote.entries[1] = { ...remote.entries[1]!, reprompt: true, revision: 2 }

    const result = mergeVaultDocuments(base, local, remote)
    expect(result.hasConflicts).toBe(false)
    expect(result.document.entries.find((item) => item.id === 'plain')).toMatchObject({ title: '手元で変えた名前', reprompt: true })
  })

  it('keeps the mark when an ordinary edit saves the item, and lets the editor turn it on and off', () => {
    const marked = viewLogin('編集の項目', true)
    expect(marked.reprompt).toBe(true)
    const draft = { kind: 'login' as const, title: '名前だけ変えた', url: marked.url, username: 'reprompt-user', password: crypto.randomUUID(),
      parentId: null, description: '', environment: 'cloud' as const, ownerLabel: '', tags: '', favorite: false, space: 'personal' as const }
    // A draft that does not name the mark (an import overwrite, a bulk edit) keeps the saved one.
    expect(draftToEntry(draft, marked).reprompt).toBe(true)
    expect(draftToEntry({ ...draft, reprompt: false }, marked).reprompt).toBeUndefined()
    expect(draftToEntry({ ...draft, reprompt: true }, viewLogin('印なし')).reprompt).toBe(true)
    expect(draftToEntry({ ...draft, kind: 'group', reprompt: true }).reprompt).toBeUndefined()
  })

  it('carries the mark onto a duplicate so the copy is not easier to read than the original', () => {
    expect(duplicateEntry(viewLogin('複製の元', true)).reprompt).toBe(true)
  })
})

describe('the re-prompt mark from Bitwarden', () => {
  it('reads reprompt 1 from a Bitwarden CSV export into the mark', () => {
    const csv = [
      'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp',
      ',,login,印あり,,,1,https://marked.example.test/,marked-user,marked-pass,',
      ',,login,印なし,,,0,https://plain.example.test/,plain-user,plain-pass,',
      ',,note,印ありのメモ,本文,,1,,,,',
    ].join('\n')
    const rows = importBrowserCsv(csv, [])
    const saved = rows.map((row) => draftToEntry(importedRowToDraft(row)))

    expect(saved.find((entry) => entry.title === '印あり')?.reprompt).toBe(true)
    expect(saved.find((entry) => entry.title === '印なし')?.reprompt).toBeUndefined()
    expect(saved.find((entry) => entry.title === '印ありのメモ')?.reprompt).toBe(true)
  })

  it('reads reprompt 1 from a Bitwarden JSON export into the mark', () => {
    const json = JSON.stringify({
      encrypted: false, folders: [],
      items: [
        { id: 'a', type: 1, name: 'JSON の印あり', reprompt: 1, favorite: false, login: { username: 'json-user', password: crypto.randomUUID(), uris: [{ uri: 'https://json.example.test/' }] } },
        { id: 'b', type: 1, name: 'JSON の印なし', reprompt: 0, favorite: false, login: { username: 'json-user-2', password: crypto.randomUUID(), uris: [{ uri: 'https://json2.example.test/' }] } },
        { id: 'c', type: 3, name: 'JSON のカード', reprompt: 1, favorite: false, card: { cardholderName: 'TARO TEST', number: `4${'1'.repeat(15)}`, expMonth: '3', expYear: '27', code: '321' } },
      ],
    })
    const saved = importBitwardenJson(json, []).rows.map((row) => draftToEntry(importedRowToDraft(row)))

    expect(saved.find((entry) => entry.title === 'JSON の印あり')?.reprompt).toBe(true)
    expect(saved.find((entry) => entry.title === 'JSON の印なし')?.reprompt).toBeUndefined()
    expect(saved.find((entry) => entry.title === 'JSON のカード')?.reprompt).toBe(true)
  })
})

function importDocument(document: Awaited<ReturnType<typeof parseKeePassKdbx>>, existing: VaultEntry[] = [], conflict: 'skip' | 'overwrite' = 'skip') {
  return applyKeePassImport(planKeePassImport(document, existing, { space: 'personal' }), existing, { space: 'personal', conflict }).entries
}

describe('the re-prompt mark in KeePass files', () => {
  it('writes the mark into the entry CustomData under a KagiHub key and reads it back', async () => {
    const unlock = `reprompt-${crypto.randomUUID()}`
    const data = await exportVaultKdbx([viewLogin('KDBX の印あり', true), viewLogin('KDBX の印なし')], ['personal'], unlock, [])

    const raw = await Kdbx.load(data, new Credentials(ProtectedValue.fromString(unlock)))
    const rawEntries = [...raw.getDefaultGroup().allEntries()]
    const marked = rawEntries.find((entry) => entry.fields.get('Title') === 'KDBX の印あり')!
    const plain = rawEntries.find((entry) => entry.fields.get('Title') === 'KDBX の印なし')!
    expect(marked.customData?.get(kdbxRepromptMark)?.value).toBe('true')
    expect(plain.customData?.has(kdbxRepromptMark) ?? false).toBe(false)

    const imported = importDocument(await parseKeePassKdbx(data, unlock))
    expect(imported.find((entry) => entry.title === 'KDBX の印あり')?.reprompt).toBe(true)
    expect(imported.find((entry) => entry.title === 'KDBX の印なし')?.reprompt).toBeUndefined()
  })

  it('keeps the mark on an overwritten item when the KeePass entry carries none', async () => {
    const unlock = `reprompt-${crypto.randomUUID()}`
    const data = await exportVaultKdbx([viewLogin('上書きの項目')], ['personal'], unlock, [])
    const existing = [viewLogin('上書きの項目', true)]
    const imported = importDocument(await parseKeePassKdbx(data, unlock), existing, 'overwrite')
    expect(imported.filter((entry) => entry.title === '上書きの項目')).toHaveLength(1)
    expect(imported[0]!.id).toBe(existing[0]!.id)
    expect(imported[0]!.reprompt).toBe(true)
  })

  it('reads the mark from the CustomData of a KeePass XML export', () => {
    const xml = `<?xml version="1.0" encoding="utf-8"?><KeePassFile><Root><Group><Name>Root</Name>
      <Entry><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID>
        <String><Key>Title</Key><Value>XML の印あり</Value></String><String><Key>UserName</Key><Value>xml-user</Value></String>
        <CustomData><Item><Key>${kdbxRepromptMark}</Key><Value>true</Value></Item></CustomData>
      </Entry></Group></Root></KeePassFile>`
    const imported = importDocument(parseKeePassXml(xml))
    expect(imported.find((entry) => entry.title === 'XML の印あり')?.reprompt).toBe(true)
  })
})
