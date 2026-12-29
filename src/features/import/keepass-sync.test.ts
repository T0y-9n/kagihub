import { DOMParser, XMLSerializer } from '@xmldom/xmldom'
import { mkdtemp, readFile, rmdir, unlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Credentials, Kdbx, ProtectedValue } from 'kdbxweb'
import { describe, expect, it } from 'vitest'
import { decryptVaultEnvelope, encryptVaultDocument } from '../../core'
import { exportVaultKdbx } from '../export/vaultExport'
import type { VaultEntry } from '../vault/types'
import { documentFor } from '../../storage/vaultPersistence'
import { parseKeePassKdbx } from './keepass-kdbx'
import { applyKeePassSync, planKeePassSync } from './keepass-sync'
import { attachmentBytes } from '../vault/attachments'

Object.assign(globalThis, { DOMParser, XMLSerializer })

async function throughRealFile(name: string, value: ArrayBuffer): Promise<ArrayBuffer> {
  const directory = await mkdtemp(join(tmpdir(), 'key-vault-kdbx-sync-'))
  const path = join(directory, name)
  try {
    await writeFile(path, new Uint8Array(value))
    return Uint8Array.from(await readFile(path)).buffer
  } finally {
    await unlink(path).catch(() => undefined)
    await rmdir(directory).catch(() => undefined)
  }
}

function login(title: string, secret: string, updatedAt: string): VaultEntry {
  return {
    id: crypto.randomUUID(), parentId: null, kind: 'login', title, description: '', environment: 'cloud', ownerLabel: '',
    url: '', fields: [
      { id: crypto.randomUUID(), label: '利用者名', purpose: 'username', value: `利用者-${crypto.randomUUID()}`, sensitive: false, autofill: true },
      { id: crypto.randomUUID(), label: '合言葉', purpose: 'password', value: secret, sensitive: true, autofill: true },
    ], tags: [], favorite: false, createdAt: updatedAt, updatedAt, space: 'personal',
  }
}

const secretOf = (entry: VaultEntry | undefined) => entry?.fields.find((field) => field.purpose === 'password')?.value

describe('KeePass KDBX file sync', () => {
  it('stores the unchosen KDBX value as one encrypted-vault history version when KagiHub is newer', async () => {
    const current = login('KV側が新しい項目', crypto.randomUUID(), '2026-12-02T02:00:00.000Z')
    const olderSecret = crypto.randomUUID()
    const incoming = {
      ...current,
      fields: current.fields.map((field) => field.purpose === 'password' ? { ...field, value: olderSecret } : field),
      updatedAt: '2026-12-01T02:00:00.000Z',
    }
    const base = documentFor('personal', [current], crypto.randomUUID())

    const written = documentFor('personal', [current], base.spaceId, base, undefined,
      { deviceId: crypto.randomUUID(), deviceName: '試験端末' }, [incoming])

    const dek = crypto.getRandomValues(new Uint8Array(32))
    const encrypted = await encryptVaultDocument(written, dek, [], {
      name: 'argon2id', salt: crypto.randomUUID(), userKekSalt: crypto.randomUUID(), memoryKiB: 19_456, iterations: 2, parallelism: 1,
    })
    const reopened = await decryptVaultEnvelope(encrypted, dek)

    expect(JSON.stringify(encrypted)).not.toContain(olderSecret)
    expect(reopened.entryVersions).toHaveLength(1)
    expect(reopened.entryVersions?.[0]).toMatchObject({ entryId: current.id })
    expect(reopened.entryVersions?.[0]?.snapshot.fields.find((field) => field.purpose === 'password')?.value).toBe(olderSecret)
  })

  it('keeps the newer KagiHub value and sends the older real KDBX value to encrypted history', async () => {
    const currentSecret = crypto.randomUUID()
    const olderSecret = crypto.randomUUID()
    const current = login('KV側を採る項目', currentSecret, '2026-12-02T04:00:00.000Z')
    const older = {
      ...current,
      fields: current.fields.map((field) => field.purpose === 'password' ? { ...field, value: olderSecret } : field),
      updatedAt: '2026-12-01T04:00:00.000Z',
    }
    const unlock = `keepass-${crypto.randomUUID()}`
    const data = await throughRealFile('sync-older.kdbx', await exportVaultKdbx([older], ['personal'], unlock, []))
    const document = await parseKeePassKdbx(data, unlock)

    const plan = planKeePassSync(document, [current], { space: 'personal' })
    const applied = applyKeePassSync(plan, new Set())

    expect(plan.summary).toEqual({ add: 0, updateFromKeePass: 0, updateFromVault: 1, deletedOnKeePass: 0 })
    expect(secretOf(applied.entries[0])).toBe(currentSecret)
    expect(secretOf(applied.incomingHistoryEntries[0])).toBe(olderSecret)
  }, 30_000)

  it('previews and applies one newer update, one addition, and one deletion through a real KDBX file', async () => {
    const before = '2026-12-01T01:00:00.000Z'
    const after = '2026-12-02T01:00:00.000Z'
    const originalSecret = crypto.randomUUID()
    const changedSecret = crypto.randomUUID()
    const addedSecret = crypto.randomUUID()
    const changed = login('変更する項目', originalSecret, before)
    const removed = login('相手で消す項目', crypto.randomUUID(), before)
    const sourceUnlock = `keepass-${crypto.randomUUID()}`
    const sourceBytes = await throughRealFile('sync-source.kdbx', await exportVaultKdbx([changed, removed], ['personal'], sourceUnlock, []))
    const credentials = new Credentials(ProtectedValue.fromString(sourceUnlock))
    await credentials.ready
    const database = await Kdbx.load(sourceBytes, credentials)
    const personal = database.getDefaultGroup().groups.find((group) => group.name === '個人')!
    const changedKdbx = personal.entries.find((entry) => entry.fields.get('Title') === changed.title)!
    changedKdbx.pushHistory()
    changedKdbx.fields.set('Password', ProtectedValue.fromString(changedSecret))
    changedKdbx.times.lastModTime = new Date(after)
    const addedKdbx = database.createEntry(personal)
    addedKdbx.fields.set('Title', '相手で足した項目')
    addedKdbx.fields.set('UserName', `利用者-${crypto.randomUUID()}`)
    addedKdbx.fields.set('Password', ProtectedValue.fromString(addedSecret))
    addedKdbx.times.lastModTime = new Date(after)
    database.remove(personal.entries.find((entry) => entry.fields.get('Title') === removed.title)!)
    const changedBytes = await throughRealFile('sync-changed.kdbx', await database.save())
    await credentials.setPassword(null)

    const document = await parseKeePassKdbx(changedBytes, sourceUnlock)
    const plan = planKeePassSync(document, [changed, removed], { space: 'personal' })

    expect(plan.summary).toEqual({ add: 1, updateFromKeePass: 1, updateFromVault: 0, deletedOnKeePass: 1 })
    expect(plan.updates[0]).toMatchObject({ entryId: changed.id, winner: 'keepass' })
    expect(plan.deletedOnKeePass[0]?.entryId).toBe(removed.id)

    const applied = applyKeePassSync(plan, new Set([removed.id]))
    expect(secretOf(applied.entries.find((entry) => entry.id === changed.id))).toBe(changedSecret)
    expect(secretOf(applied.entries.find((entry) => entry.title === '相手で足した項目'))).toBe(addedSecret)
    expect(applied.entries.some((entry) => entry.id === removed.id)).toBe(false)
    expect(applied).toMatchObject({ added: 1, updated: 1, deleted: 1 })

    const writtenUnlock = `keepass-${crypto.randomUUID()}`
    const writtenBytes = await throughRealFile('sync-written.kdbx', await exportVaultKdbx(applied.entries, ['personal'], writtenUnlock, []))
    const reopened = await parseKeePassKdbx(writtenBytes, writtenUnlock)
    expect(reopened.entries.some((entry) => entry.title === removed.title)).toBe(false)
    expect(reopened.entries.find((entry) => entry.title === changed.title)?.password).toBe(changedSecret)
    expect(reopened.entries.find((entry) => entry.title === '相手で足した項目')?.password).toBe(addedSecret)
    await expect(parseKeePassKdbx(writtenBytes, `wrong-${crypto.randomUUID()}`)).rejects.toThrow('KeePass データベースを開けません')
  }, 30_000)

  it('opens a real KDBX3 file and reports its DeletedObjects entry without deleting KagiHub automatically', async () => {
    const source = login('KDBX3で消す項目', crypto.randomUUID(), '2026-12-01T03:00:00.000Z')
    const unlock = `keepass-${crypto.randomUUID()}`
    const initial = await throughRealFile('sync-v3-source.kdbx', await exportVaultKdbx([source], ['personal'], unlock, []))
    const credentials = new Credentials(ProtectedValue.fromString(unlock))
    await credentials.ready
    const database = await Kdbx.load(initial, credentials)
    database.setVersion(3)
    database.meta.recycleBinEnabled = false
    const personal = database.getDefaultGroup().groups.find((group) => group.name === '個人')!
    database.remove(personal.entries[0]!)
    const deleted = await throughRealFile('sync-v3-deleted.kdbx', await database.save())
    await credentials.setPassword(null)

    const document = await parseKeePassKdbx(deleted, unlock)
    const plan = planKeePassSync(document, [source], { space: 'personal' })

    expect(document.deletedObjectUuids).toHaveLength(1)
    expect(plan.summary).toEqual({ add: 0, updateFromKeePass: 0, updateFromVault: 0, deletedOnKeePass: 1 })
    expect(applyKeePassSync(plan, new Set()).entries).toEqual([source])
  }, 30_000)

  it('writes and reopens the synced KDBX with the selected real key file', async () => {
    const source = login('鍵ファイル付きの同期', crypto.randomUUID(), '2026-12-02T05:00:00.000Z')
    const keyFile = crypto.getRandomValues(new Uint8Array(32))
    const bytes = await throughRealFile('sync-key-file.kdbx', await exportVaultKdbx(
      [source], ['personal'], '', [], undefined, { keyFile },
    ))

    const reopened = await parseKeePassKdbx(bytes, '', { keyFile })
    const wrong = crypto.getRandomValues(new Uint8Array(32))

    expect(reopened.entries.find((entry) => entry.title === source.title)?.uuid).toBeDefined()
    await expect(parseKeePassKdbx(bytes, '', { keyFile: wrong })).rejects.toThrow('KeePass データベースを開けません')
  }, 30_000)

  it('takes a real KDBX attachment when a matched item is newer on the KeePass side', async () => {
    const source = login('添付を同期する項目', crypto.randomUUID(), '2026-12-01T06:00:00.000Z')
    const unlock = `keepass-${crypto.randomUUID()}`
    const initial = await throughRealFile('sync-attachment-source.kdbx', await exportVaultKdbx([source], ['personal'], unlock, []))
    const credentials = new Credentials(ProtectedValue.fromString(unlock))
    await credentials.ready
    const database = await Kdbx.load(initial, credentials)
    const entry = database.getDefaultGroup().groups.find((group) => group.name === '個人')!.entries[0]!
    const expected = new TextEncoder().encode(`添付-${crypto.randomUUID()}`)
    entry.binaries.set('同期資料.txt', await database.createBinary(Uint8Array.from(expected).buffer))
    entry.times.lastModTime = new Date('2026-12-02T06:00:00.000Z')
    const changed = await throughRealFile('sync-attachment-changed.kdbx', await database.save())
    await credentials.setPassword(null)

    const document = await parseKeePassKdbx(changed, unlock)
    const applied = applyKeePassSync(planKeePassSync(document, [source], { space: 'personal' }), new Set())
    const synced = applied.entries.find((candidate) => candidate.id === source.id)!

    expect(synced.attachments?.map((attachment) => attachment.name)).toEqual(['同期資料.txt'])
    expect(await attachmentBytes(applied.attachmentBlobs, synced.attachments![0]!)).toEqual(expected)
  }, 30_000)
})
