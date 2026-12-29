import { DOMParser, XMLSerializer } from '@xmldom/xmldom'
import { mkdtemp, readFile, rmdir, unlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { decryptVaultEnvelope, deriveUserKek, encryptVaultDocument, generateSpaceDek, wrapSpaceKey } from '../../core'
import { randomBytes } from '../../core/encoding'
import { exportVaultCsv, exportVaultKdbx } from '../export/vaultExport'
import { applyKeePassImport, planKeePassImport } from '../import/keepass'
import { parseKeePassKdbx } from '../import/keepass-kdbx'
import { documentFor, viewEntriesFromDocument } from '../../storage/vaultPersistence'
import { resolveEntryReferences } from './fieldReferences'
import type { VaultEntry } from './types'

Object.assign(globalThis, { DOMParser, XMLSerializer })

const at = '2026-12-02T02:30:00.000Z'

async function encryptedEntries(entries: VaultEntry[]): Promise<VaultEntry[]> {
  const document = documentFor('personal', entries, 'field-reference-round-trip')
  const dek = generateSpaceDek()
  const derived = await deriveUserKek(`round-trip-${crypto.randomUUID()}`, randomBytes(32), { memoryKiB: 19 * 1024, iterations: 2 })
  const wrapped = await wrapSpaceKey(dek, derived.key, 'user', 'round-trip-user', document.vaultId)
  const envelope = await encryptVaultDocument(document, dek, [wrapped], derived.kdf)
  const opened = await decryptVaultEnvelope(envelope, dek)
  dek.fill(0)
  derived.key.fill(0)
  return viewEntriesFromDocument(opened, 'personal')
}

async function throughFile(name: string, bytes: Uint8Array | ArrayBuffer): Promise<ArrayBuffer> {
  const directory = await mkdtemp(join(tmpdir(), 'key-vault-field-reference-'))
  const path = join(directory, name)
  try {
    await writeFile(path, new Uint8Array(bytes))
    const read = Uint8Array.from(await readFile(path))
    return read.buffer.slice(read.byteOffset, read.byteOffset + read.byteLength)
  } finally {
    await unlink(path).catch(() => undefined)
    await rmdir(directory).catch(() => undefined)
  }
}

describe('field reference import and export through real files', () => {
  it('writes resolved CSV values but preserves a remapped reference through a KDBX round trip', async () => {
    const targetId = crypto.randomUUID()
    const sourceId = crypto.randomUUID()
    const secret = `round-trip-secret-${crypto.randomUUID()}`
    const entries = await encryptedEntries([
      {
        id: targetId, parentId: null, kind: 'login', title: '参照先', description: '', environment: 'cloud', ownerLabel: '',
        url: 'https://round-trip.example.test/', fields: [
          { id: crypto.randomUUID(), label: 'ログインID', purpose: 'username', value: 'round-trip-user', sensitive: false, autofill: true },
          { id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: secret, sensitive: true, autofill: true },
        ], tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
      },
      {
        id: sourceId, parentId: null, kind: 'login', title: '参照元', description: '', environment: 'cloud', ownerLabel: '',
        url: 'https://source.example.test/', fields: [
          { id: crypto.randomUUID(), label: 'ログインID', purpose: 'username', value: `{REF:U@I:${targetId}}`, sensitive: false, autofill: true },
          { id: crypto.randomUUID(), label: 'パスワード', purpose: 'password', value: `{REF:P@I:${targetId}}`, sensitive: true, autofill: true },
        ], tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal',
      },
    ])

    const csv = new TextDecoder().decode(new Uint8Array(await throughFile('field-reference.csv', new TextEncoder().encode(exportVaultCsv(entries, ['personal'])))))
    expect(csv).toContain(`参照元,https://source.example.test/,round-trip-user,${secret}`)
    expect(csv).not.toContain('{REF:')

    const passphrase = `kdbx-${crypto.randomUUID()}`
    const kdbx = await throughFile('field-reference.kdbx', await exportVaultKdbx(entries, ['personal'], passphrase, []))
    const document = await parseKeePassKdbx(kdbx, passphrase)
    const exportedTarget = document.entries.find((entry) => entry.title === '参照先')!
    const exportedSource = document.entries.find((entry) => entry.title === '参照元')!
    expect(exportedSource.password).toBe(`{REF:P@I:${exportedTarget.uuid}}`)
    expect(exportedSource.password).not.toContain(targetId)

    const plan = planKeePassImport(document, [], { space: 'personal' })
    expect(plan.stats.missingReferences).toBe(0)
    const imported = applyKeePassImport(plan, [], { space: 'personal', conflict: 'skip' }).entries
    const importedTarget = imported.find((entry) => entry.title === '参照先')!
    const importedSource = imported.find((entry) => entry.title === '参照元')!
    expect(importedSource.fields.find((field) => field.purpose === 'password')?.value).toBe(`{REF:P@I:${importedTarget.id}}`)
    expect(resolveEntryReferences(importedSource, imported).fields.find((field) => field.purpose === 'password')?.value).toBe(secret)
  }, 30_000)

  it('leaves an external KeePass UUID unchanged and reports the number of fields whose target is absent', async () => {
    const { Credentials, Kdbx, ProtectedValue } = await import('kdbxweb')
    const passphrase = `external-${crypto.randomUUID()}`
    const credentials = new Credentials(ProtectedValue.fromString(passphrase))
    const database = Kdbx.create(credentials, 'External reference')
    const entry = database.createEntry(database.getDefaultGroup())
    const missingId = crypto.randomUUID()
    entry.fields.set('Title', '参照先なし')
    entry.fields.set('Password', ProtectedValue.fromString(`{REF:P@I:${missingId}}`))
    const document = await parseKeePassKdbx(await throughFile('external-reference.kdbx', await database.save()), passphrase)

    const plan = planKeePassImport(document, [], { space: 'personal' })
    expect(plan.stats.missingReferences).toBe(1)
    const imported = applyKeePassImport(plan, [], { space: 'personal', conflict: 'skip' }).entries[0]!
    expect(imported.fields.find((field) => field.purpose === 'password')?.value).toBe(`{REF:P@I:${missingId}}`)
  }, 30_000)

  it('counts a target excluded with the recycle bin as absent from the actual import', async () => {
    const { Credentials, Kdbx, ProtectedValue } = await import('kdbxweb')
    const passphrase = `excluded-${crypto.randomUUID()}`
    const credentials = new Credentials(ProtectedValue.fromString(passphrase))
    const database = Kdbx.create(credentials, 'Excluded reference')
    const target = database.createEntry(database.getDefaultGroup())
    target.fields.set('Title', '取り込まない参照先')
    const source = database.createEntry(database.getDefaultGroup())
    source.fields.set('Title', '取り込む参照元')
    source.fields.set('Password', ProtectedValue.fromString(`{REF:P@I:${target.uuid.id}}`))
    const document = await parseKeePassKdbx(await throughFile('excluded-reference.kdbx', await database.save()), passphrase)
    document.entries.find((entry) => entry.title === '取り込まない参照先')!.inRecycleBin = true

    const plan = planKeePassImport(document, [], { space: 'personal', includeRecycleBin: false })
    expect(plan.stats.entries).toBe(1)
    expect(plan.stats.missingReferences).toBe(1)
  }, 30_000)
})
