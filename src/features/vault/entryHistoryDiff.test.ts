import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { encryptVaultDocument, type VaultDocument, type VaultEntryVersion } from '../../core'
import { documentFor, readLocalEntryHistory, viewEntriesFromDocument, type VaultSession } from '../../storage/vaultPersistence'
import { entryHistoryDiff } from './entryHistoryDiff'

const madeDirectories: string[] = []

afterEach(async () => {
  await Promise.all(madeDirectories.splice(0).map((path) => rm(path, { recursive: true, force: true })))
})

function versionOf(snapshot: VaultDocument['entries'][number]): VaultEntryVersion {
  return {
    id: crypto.randomUUID(), entryId: snapshot.id, revision: snapshot.revision,
    updatedAt: snapshot.updatedAt, updatedByDeviceId: snapshot.updatedByDeviceId, snapshot,
  }
}

describe('entryHistoryDiff', () => {
  it('returns each added, removed and changed field without mixing in storage metadata', () => {
    const oldSecret = crypto.randomUUID()
    const newSecret = crypto.randomUUID()
    const before: VaultDocument['entries'][number] = {
      id: crypto.randomUUID(), parentId: null, kind: 'login', title: '保守端末', description: '夜間だけ利用',
      environment: 'lan', ownerLabel: '', urls: [{ id: 'main-url', url: 'https://vault.local/old', mode: 'exact' }],
      fields: [
        { id: 'user-field', label: '利用者名', purpose: 'username', value: 'operator-a', sensitive: false, autofill: true },
        { id: 'secret-field', label: '合言葉', purpose: 'password', value: oldSecret, sensitive: true, autofill: true },
        { id: 'removed-field', label: '旧補助欄', purpose: 'text', value: '廃止', sensitive: false, autofill: false },
      ],
      attachments: [{ id: 'old-file', name: '旧手順.txt', type: 'text/plain', size: 12, sha256: 'ab', addedAt: '2026-12-01T01:00:00.000Z' }],
      tags: ['社内'], favorite: false, createdAt: '2026-12-01T00:00:00.000Z', updatedAt: '2026-12-01T01:00:00.000Z',
      updatedByDeviceId: '端末甲', revision: 1,
    }
    const currentDocument: VaultDocument = {
      schemaVersion: 1, vaultId: crypto.randomUUID(), spaceId: crypto.randomUUID(), name: '個人保管庫',
      createdAt: '2026-12-01T00:00:00.000Z', updatedAt: '2026-12-02T02:00:00.000Z',
      entries: [{
        ...before, title: '保守用端末', description: '', icon: 'terminal',
        urls: [{ id: 'main-url', url: 'https://vault.local/new', mode: 'exact' }],
        fields: [
          { ...before.fields[0]!, value: 'operator-b' },
          { ...before.fields[1]!, value: newSecret },
          { id: 'added-field', label: '新補助欄', purpose: 'text', value: '追加', sensitive: false, autofill: false },
        ],
        attachments: [{ id: 'new-file', name: '新手順.txt', type: 'text/plain', size: 8, sha256: 'cd', addedAt: '2026-12-02T02:00:00.000Z' }],
        updatedAt: '2026-12-02T02:00:00.000Z', revision: 2,
      }],
      tombstones: [], changes: [], settings: {},
    }

    const changes = entryHistoryDiff(versionOf(before), viewEntriesFromDocument(currentDocument, 'personal')[0]!)
    const change = (label: string) => changes.find((item) => item.label === label)

    expect(change('項目名')).toMatchObject({ kind: 'changed', before: '保守端末', after: '保守用端末' })
    expect(change('メモ')).toMatchObject({ kind: 'removed', before: '夜間だけ利用' })
    expect(change('アイコン')).toMatchObject({ kind: 'added', after: 'terminal' })
    expect(change('利用者名')).toMatchObject({ kind: 'changed', before: 'operator-a', after: 'operator-b' })
    expect(change('旧補助欄')).toMatchObject({ kind: 'removed', before: '廃止' })
    expect(change('新補助欄')).toMatchObject({ kind: 'added', after: '追加' })
    expect(change('添付ファイル')).toMatchObject({ kind: 'changed', before: '旧手順.txt', after: '新手順.txt' })
    expect(change('合言葉')).toEqual(expect.objectContaining({ kind: 'changed', secret: true }))
    expect(changes.some((item) => item.label === '更新日時')).toBe(false)
  })

  it('reports URL and tag order changes separately from value changes', () => {
    const entry: VaultDocument['entries'][number] = {
      id: crypto.randomUUID(), parentId: null, kind: 'login', title: '並びの確認', environment: 'cloud', ownerLabel: '',
      urls: [
        { id: 'url-a', url: 'https://vault.local/a', mode: 'exact' },
        { id: 'url-b', url: 'https://vault.local/b', mode: 'host' },
      ],
      fields: [], tags: ['青', '緑'], favorite: false, createdAt: '2026-12-01T00:00:00.000Z',
      updatedAt: '2026-12-01T01:00:00.000Z', updatedByDeviceId: '端末甲', revision: 1,
    }
    const current = viewEntriesFromDocument({
      schemaVersion: 1, vaultId: crypto.randomUUID(), spaceId: crypto.randomUUID(), name: '共有保管庫',
      createdAt: entry.createdAt, updatedAt: entry.updatedAt,
      entries: [{ ...entry, urls: [...entry.urls].reverse(), tags: [...entry.tags].reverse() }],
      tombstones: [], changes: [], settings: {},
    }, 'shared')[0]!

    expect(entryHistoryDiff(versionOf(entry), current)).toEqual(expect.arrayContaining([
      expect.objectContaining({ label: 'URL', kind: 'reordered' }),
      expect.objectContaining({ label: 'タグ', kind: 'reordered' }),
    ]))
  })

  it('keeps secret values out of the default string output and reveals only the requested row', () => {
    const beforeValue = crypto.randomUUID()
    const afterValue = crypto.randomUUID()
    const entry: VaultDocument['entries'][number] = {
      id: crypto.randomUUID(), parentId: null, kind: 'login', title: '秘密の確認', environment: 'other', ownerLabel: '', urls: [],
      fields: [{ id: 'secret-field', label: '秘密欄', purpose: 'secret', value: beforeValue, sensitive: false, autofill: false }],
      tags: [], favorite: false, createdAt: '2026-12-01T00:00:00.000Z', updatedAt: '2026-12-01T01:00:00.000Z',
      updatedByDeviceId: '端末甲', revision: 1,
    }
    const current = viewEntriesFromDocument({
      schemaVersion: 1, vaultId: crypto.randomUUID(), spaceId: crypto.randomUUID(), name: '個人保管庫',
      createdAt: entry.createdAt, updatedAt: '2026-12-02T01:00:00.000Z',
      entries: [{ ...entry, fields: [{ ...entry.fields[0]!, value: afterValue }], revision: 2 }],
      tombstones: [], changes: [], settings: {},
    }, 'personal')[0]!
    const hidden = entryHistoryDiff(versionOf(entry), current)
    const secret = hidden.find((item) => item.secret)!

    expect(JSON.stringify(hidden)).not.toContain(beforeValue)
    expect(JSON.stringify(hidden)).not.toContain(afterValue)
    expect(entryHistoryDiff(versionOf(entry), current, { revealSecretIds: new Set([secret.id]) }))
      .toEqual([expect.objectContaining({ id: secret.id, before: beforeValue, after: afterValue })])
  })

  it('treats different field ids with the same label and purpose as one removal and one addition', () => {
    const before: VaultDocument['entries'][number] = {
      id: crypto.randomUUID(), parentId: null, kind: 'login', title: '欄IDの確認', environment: 'other', ownerLabel: '', urls: [],
      fields: [{ id: 'old-field', label: '補助欄', purpose: 'text', value: '以前', sensitive: false, autofill: false }],
      tags: [], favorite: false, createdAt: '2026-12-01T00:00:00.000Z', updatedAt: '2026-12-01T01:00:00.000Z',
      updatedByDeviceId: '端末甲', revision: 1,
    }
    const current = viewEntriesFromDocument({
      schemaVersion: 1, vaultId: crypto.randomUUID(), spaceId: crypto.randomUUID(), name: '個人保管庫',
      createdAt: before.createdAt, updatedAt: '2026-12-02T01:00:00.000Z',
      entries: [{ ...before, fields: [{ id: 'new-field', label: '補助欄', purpose: 'text', value: '現在', sensitive: false, autofill: false }], revision: 2 }],
      tombstones: [], changes: [], settings: {},
    }, 'personal')[0]!

    expect(entryHistoryDiff(versionOf(before), current).filter((change) => change.label === '補助欄')).toEqual([
      expect.objectContaining({ id: 'field:old-field', kind: 'removed', before: '以前' }),
      expect.objectContaining({ id: 'field:new-field', kind: 'added', after: '現在' }),
    ])
  })

  it('reports a field value, label, purpose, secrecy and autofill as separate rows', () => {
    const beforeValue = crypto.randomUUID()
    const afterValue = crypto.randomUUID()
    const before: VaultDocument['entries'][number] = {
      id: crypto.randomUUID(), parentId: null, kind: 'login', title: '欄属性の確認', environment: 'other', ownerLabel: '', urls: [],
      fields: [{ id: 'field-a', label: '補助欄', purpose: 'text', value: beforeValue, sensitive: false, autofill: false }],
      tags: [], favorite: false, createdAt: '2026-12-01T00:00:00.000Z', updatedAt: '2026-12-01T01:00:00.000Z',
      updatedByDeviceId: '端末甲', revision: 1,
    }
    const current = viewEntriesFromDocument({
      schemaVersion: 1, vaultId: crypto.randomUUID(), spaceId: crypto.randomUUID(), name: '個人保管庫',
      createdAt: before.createdAt, updatedAt: '2026-12-02T01:00:00.000Z',
      entries: [{ ...before, fields: [{ id: 'field-a', label: '合言葉', purpose: 'secret', value: afterValue, sensitive: true, autofill: true }], revision: 2 }],
      tombstones: [], changes: [], settings: {},
    }, 'personal')[0]!

    const changes = entryHistoryDiff(versionOf(before), current)
    expect(changes.map((change) => change.id)).toEqual([
      'field:field-a:value', 'field:field-a:label', 'field:field-a:purpose', 'field:field-a:sensitive', 'field:field-a:autofill',
    ])
    expect(changes[0]).toEqual(expect.objectContaining({ label: '合言葉', kind: 'changed', secret: true }))
    expect(JSON.stringify(changes)).not.toContain(beforeValue)
    expect(JSON.stringify(changes)).not.toContain(afterValue)
    expect(changes.slice(1).every((change) => !change.secret && change.before !== undefined && change.after !== undefined)).toBe(true)
  })

  it('reports purpose changes even when both purposes have the same field label', () => {
    const before: VaultDocument['entries'][number] = {
      id: crypto.randomUUID(), parentId: null, kind: 'card', title: '用途の確認', environment: 'other', ownerLabel: '', urls: [],
      fields: [{ id: 'expiry-field', label: '有効期限', purpose: 'card-expiry', value: '04/2027', sensitive: false, autofill: false }],
      tags: [], favorite: false, createdAt: '2026-12-01T00:00:00.000Z', updatedAt: '2026-12-01T01:00:00.000Z',
      updatedByDeviceId: '端末甲', revision: 1,
    }
    const current = viewEntriesFromDocument({
      schemaVersion: 1, vaultId: crypto.randomUUID(), spaceId: crypto.randomUUID(), name: '個人保管庫',
      createdAt: before.createdAt, updatedAt: '2026-12-02T01:00:00.000Z', entries: [{ ...before, kind: 'identity',
        fields: [{ ...before.fields[0]!, purpose: 'id-expiry' }], revision: 2 }], tombstones: [], changes: [], settings: {},
    }, 'personal')[0]!

    expect(entryHistoryDiff(versionOf(before), current)).toEqual(expect.arrayContaining([
      expect.objectContaining({ id: 'field:expiry-field:purpose', before: 'クレジットカード / 有効期限', after: '身分証・資格 / 有効期限' }),
    ]))
  })

  it('compares item expiry fields and an optional future top-level expiry without a required type member', () => {
    const before = Object.assign({
      id: crypto.randomUUID(), parentId: null, kind: 'license' as const, title: '期限の確認', environment: 'other' as const,
      ownerLabel: '', urls: [], fields: [{ id: 'expiry-field', label: '期限', purpose: 'license-expiry' as const,
        value: '2027-04-01', sensitive: false, autofill: false }], tags: [], favorite: false,
      createdAt: '2026-12-01T00:00:00.000Z', updatedAt: '2026-12-01T01:00:00.000Z', updatedByDeviceId: '端末甲', revision: 1,
    }, { expiresAt: '2027-05-01' })
    const currentDocument: VaultDocument = {
      schemaVersion: 1, vaultId: crypto.randomUUID(), spaceId: crypto.randomUUID(), name: '個人保管庫',
      createdAt: before.createdAt, updatedAt: '2026-12-02T01:00:00.000Z', entries: [{ ...before,
        fields: [{ ...before.fields[0]!, value: '2028-04-01' }], revision: 2 }], tombstones: [], changes: [], settings: {},
    }
    const current = Object.assign(viewEntriesFromDocument(currentDocument, 'personal')[0]!, { expiresAt: '2028-05-01' })

    expect(entryHistoryDiff(versionOf(before), current)).toEqual(expect.arrayContaining([
      expect.objectContaining({ id: 'field:expiry-field:value', label: '期限', before: '2027-04-01', after: '2028-04-01' }),
      expect.objectContaining({ id: 'expiry', label: '期限', before: '2027-05-01', after: '2028-05-01' }),
    ]))
  })

  it('compares both saved revisions after two edits from an actually encrypted vault file', async () => {
    const initial: VaultDocument = {
      schemaVersion: 1, vaultId: crypto.randomUUID(), spaceId: crypto.randomUUID(), name: '検査用個人金庫',
      createdAt: '2026-12-01T00:00:00.000Z', updatedAt: '2026-12-01T00:00:00.000Z',
      entries: [{
        id: crypto.randomUUID(), parentId: null, kind: 'login', title: '初版', description: '最初のメモ', environment: 'local', ownerLabel: '',
        urls: [{ id: 'main-url', url: 'https://vault.local/history', mode: 'exact' }], fields: [], tags: [], favorite: false,
        createdAt: '2026-12-01T00:00:00.000Z', updatedAt: '2026-12-01T00:00:00.000Z', updatedByDeviceId: '端末甲', revision: 1,
      }],
      tombstones: [], changes: [], settings: {},
    }
    let document = initial
    let entries = viewEntriesFromDocument(document, 'personal')
    entries[0] = { ...entries[0]!, title: '二版' }
    document = documentFor('personal', entries, document.spaceId, document)
    entries = viewEntriesFromDocument(document, 'personal')
    entries[0] = { ...entries[0]!, description: '二度目のメモ' }
    document = documentFor('personal', entries, document.spaceId, document)

    const dek = crypto.getRandomValues(new Uint8Array(32))
    const envelope = await encryptVaultDocument(document, dek, [], {
      name: 'argon2id', salt: crypto.randomUUID(), userKekSalt: crypto.randomUUID(), memoryKiB: 65_536, iterations: 3, parallelism: 1,
    })
    const directory = await mkdtemp(join(tmpdir(), 'kv-history-'))
    madeDirectories.push(directory)
    const path = join(directory, 'encrypted-vault.json')
    await writeFile(path, JSON.stringify(envelope), 'utf8')
    const fromFile = JSON.parse(await readFile(path, 'utf8')) as typeof envelope
    const empty = await encryptVaultDocument({ ...document, vaultId: crypto.randomUUID(), spaceId: crypto.randomUUID(), entries: [], entryVersions: [] }, dek, [], {
      name: 'argon2id', salt: crypto.randomUUID(), userKekSalt: crypto.randomUUID(), memoryKiB: 65_536, iterations: 3, parallelism: 1,
    })
    const session = {
      identity: { organizationId: crypto.randomUUID(), userId: crypto.randomUUID(), ownerUserId: crypto.randomUUID(), role: 'owner' as const,
        spaceIds: { shared: crypto.randomUUID(), personal: document.spaceId } },
      shared: { dek, envelope: empty, revision: 1 }, personal: { dek, envelope: fromFile, revision: 1 },
    } as VaultSession

    const versions = await readLocalEntryHistory('personal', document.entries[0]!.id, session)
    const current = viewEntriesFromDocument(document, 'personal')[0]!

    expect(versions.map((version) => version.revision)).toEqual([2, 1])
    expect(entryHistoryDiff(versions[0]!, current)).toEqual([
      expect.objectContaining({ label: 'メモ', kind: 'changed', before: '最初のメモ', after: '二度目のメモ' }),
    ])
    expect(entryHistoryDiff(versions[1]!, current)).toEqual(expect.arrayContaining([
      expect.objectContaining({ label: '項目名', kind: 'changed', before: '初版', after: '二版' }),
      expect.objectContaining({ label: 'メモ', kind: 'changed', before: '最初のメモ', after: '二度目のメモ' }),
    ]))
  }, 30_000)
})
