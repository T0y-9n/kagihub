import { DOMParser, XMLSerializer } from '@xmldom/xmldom'
import { Credentials, Kdbx, ProtectedValue } from 'kdbxweb'
import { describe, expect, it } from 'vitest'
import { applyKeePassImport, parseKeePassXml, planKeePassImport } from '../import/keepass'
import { parseKeePassKdbx } from '../import/keepass-kdbx'
import { entryColorDefinition } from '../vault/entryColor'
import type { VaultEntry } from '../vault/types'
import { exportVaultKdbx } from './vaultExport'

Object.assign(globalThis, { DOMParser, XMLSerializer })

const at = '2026-12-02T01:00:00.000Z'

function coloredLogin(title: string, color?: string): VaultEntry {
  return {
    id: crypto.randomUUID(), parentId: null, kind: 'login', title, description: '', environment: 'cloud', ownerLabel: '',
    url: 'https://color.example.test/', fields: [
      { id: crypto.randomUUID(), label: 'ログインID', purpose: 'username', value: 'color-user', sensitive: false, autofill: true },
    ],
    ...(color ? { color } : {}), tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
  }
}

function importDocument(document: Awaited<ReturnType<typeof parseKeePassKdbx>>, existing: VaultEntry[] = [], conflict: 'skip' | 'overwrite' = 'skip') {
  return applyKeePassImport(planKeePassImport(document, existing, { space: 'personal' }), existing, { space: 'personal', conflict }).entries
}

describe('item color in KeePass files', () => {
  it('writes the palette color as KeePass BackgroundColor and reads it back to the same color', async () => {
    const passphrase = `color-${crypto.randomUUID()}`
    const data = await exportVaultKdbx([coloredLogin('緑の項目', 'green'), coloredLogin('色なしの項目')], ['personal'], passphrase, [])

    const raw = await Kdbx.load(data, new Credentials(ProtectedValue.fromString(passphrase)))
    const rawEntries = [...raw.getDefaultGroup().allEntries()]
    const green = rawEntries.find((entry) => entry.fields.get('Title') === '緑の項目')!
    const plain = rawEntries.find((entry) => entry.fields.get('Title') === '色なしの項目')!
    expect(green.bgColor).toBe(entryColorDefinition('green')!.hex)
    expect(plain.bgColor).toBeFalsy()

    const imported = importDocument(await parseKeePassKdbx(data, passphrase))
    expect(imported.find((entry) => entry.title === '緑の項目')?.color).toBe('green')
    expect(imported.find((entry) => entry.title === '色なしの項目')?.color).toBeUndefined()
  })

  it('brings a KeePass color outside the palette in as the closest palette color', async () => {
    const unlock = `generated-${crypto.randomUUID()}`
    const database = Kdbx.create(new Credentials(ProtectedValue.fromString(unlock)), 'Color database')
    const source = database.createEntry(database.getDefaultGroup())
    source.fields.set('Title', 'KeePass の薄い赤')
    source.fields.set('UserName', 'pale-user')
    source.bgColor = '#FFC0C0'
    const data = await database.save()

    const imported = importDocument(await parseKeePassKdbx(data, unlock))
    expect(imported.find((entry) => entry.title === 'KeePass の薄い赤')?.color).toBe('red')
  })

  it('reads BackgroundColor from a KeePass XML export', () => {
    const xml = `<?xml version="1.0" encoding="utf-8"?><KeePassFile><Root><Group><Name>Root</Name>
      <Entry><UUID>AAAAAAAAAAAAAAAAAAAAAA==</UUID><BackgroundColor>#0000FF</BackgroundColor>
        <String><Key>Title</Key><Value>XML の青</Value></String><String><Key>UserName</Key><Value>xml-user</Value></String>
      </Entry></Group></Root></KeePassFile>`
    const imported = importDocument(parseKeePassXml(xml))
    expect(imported.find((entry) => entry.title === 'XML の青')?.color).toBe('blue')
  })

  it('keeps the saved color when an overwriting KeePass entry carries none', async () => {
    const passphrase = `color-${crypto.randomUUID()}`
    const data = await exportVaultKdbx([coloredLogin('上書きの項目')], ['personal'], passphrase, [])
    const existing = [coloredLogin('上書きの項目', 'purple')]
    const imported = importDocument(await parseKeePassKdbx(data, passphrase), existing, 'overwrite')
    expect(imported.filter((entry) => entry.title === '上書きの項目')).toHaveLength(1)
    expect(imported[0]!.id).toBe(existing[0]!.id)
    expect(imported.find((entry) => entry.title === '上書きの項目')?.color).toBe('purple')
  })
})
