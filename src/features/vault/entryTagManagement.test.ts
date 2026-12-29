import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { decryptVaultEnvelope, encryptVaultDocument, generateSpaceDek, type VaultDocument } from '../../core'
import { documentFor, viewEntriesFromDocument } from '../../storage/vaultPersistence'
import { collectEntryTags, removeEntryTag, renameEntryTag, tagRenamePreview } from './entryTags'
import type { VaultEntry } from './types'

const madeDirectories: string[] = []
const at = '2026-12-02T06:00:00.000Z'
const changedAt = '2026-12-02T06:05:00.000Z'

function item(id: string, space: 'personal' | 'shared', tags: string[], archived = false): VaultEntry {
  return {
    id, parentId: null, kind: 'login', title: id, url: '', urlRules: [], fields: [], tags, favorite: false,
    description: '', environment: 'other', ownerLabel: '', createdAt: at, updatedAt: at, space,
    ...(archived ? { archived: true } : {}),
  }
}

function encryptedDocument(): VaultDocument {
  return {
    schemaVersion: 1, vaultId: 'vault-tags', spaceId: 'space-tags', name: '個人保管庫', createdAt: at, updatedAt: at,
    entries: [
      { id: 'target', parentId: null, kind: 'login', title: 'まとめ先', urls: [], fields: [], tags: ['仕事'], favorite: false,
        environment: 'other', createdAt: at, updatedAt: at, updatedByDeviceId: 'device-before', revision: 1 },
      { id: 'live', parentId: null, kind: 'login', title: '通常', urls: [], fields: [], tags: ['Work'], favorite: false,
        environment: 'other', createdAt: at, updatedAt: at, updatedByDeviceId: 'device-before', revision: 1 },
      { id: 'archived', parentId: null, kind: 'login', title: '保管済み', urls: [], fields: [], tags: ['ＷＯＲＫ', '保管'], favorite: false,
        environment: 'other', archived: true, createdAt: at, updatedAt: at, updatedByDeviceId: 'device-before', revision: 2 },
    ],
    tombstones: [], changes: [], settings: {},
  }
}

afterEach(async () => {
  await Promise.all(madeDirectories.splice(0).map((directory) => rm(directory, { recursive: true, force: true })))
})

describe('tag management', () => {
  it('counts case and full-width forms as one tag by NFKC normalization', () => {
    expect(collectEntryTags([
      item('one', 'personal', ['Work']),
      item('two', 'personal', ['ｗｏｒｋ']),
    ])).toEqual([{ label: 'Work', count: 2 }])
  })

  it('previews a merge into the existing canonical label and its current count', () => {
    expect(tagRenamePreview(
      [{ label: '仕事', count: 2 }, { label: 'Work', count: 3 }],
      '仕事', 'ｗｏｒｋ',
    )).toEqual({ label: 'Work', affected: 2, mergeCount: 3 })
  })

  it('renames and merges every matching entry in only the selected space, including archived entries', () => {
    const personal = item('personal', 'personal', ['仕事', 'Work'])
    const archived = item('archived', 'personal', ['仕事'], true)
    const shared = item('shared', 'shared', ['仕事'])

    const result = renameEntryTag([personal, archived, shared], 'personal', '仕事', 'ｗｏｒｋ', changedAt)

    expect(result.changed).toBe(2)
    expect(result.entries.find((entry) => entry.id === 'personal')?.tags).toEqual(['Work'])
    expect(result.entries.find((entry) => entry.id === 'archived')).toMatchObject({ tags: ['Work'], archived: true, updatedAt: changedAt })
    expect(result.entries.find((entry) => entry.id === 'shared')).toBe(shared)
  })

  it('removes the normalized tag from every matching entry without deleting entries', () => {
    const first = item('first', 'personal', ['重要', '仕事'])
    const second = item('second', 'personal', ['ＷＯＲＫ'], true)
    const result = removeEntryTag([first, second], 'personal', 'work', changedAt)

    expect(result.changed).toBe(1)
    expect(result.entries).toHaveLength(2)
    expect(result.entries[0]?.tags).toEqual(['重要', '仕事'])
    expect(result.entries[1]).toMatchObject({ id: 'second', tags: [], archived: true, updatedAt: changedAt })
  })

  it('renames the child tags with their parent and merges a child into an existing tag of the new name', () => {
    const first = item('first', 'personal', ['仕事', '仕事/顧客'])
    const second = item('second', 'personal', ['仕事 / 顧客 / A社', '個人'])
    const existing = item('existing', 'personal', ['業務/顧客'])
    const similar = item('similar', 'personal', ['仕事場'])

    const result = renameEntryTag([first, second, existing, similar], 'personal', '仕事', '業務', changedAt)

    expect(result.changed).toBe(2)
    expect(result.entries.find((entry) => entry.id === 'first')?.tags).toEqual(['業務', '業務/顧客'])
    expect(result.entries.find((entry) => entry.id === 'second')?.tags).toEqual(['業務/顧客/A社', '個人'])
    expect(result.entries.find((entry) => entry.id === 'existing')).toBe(existing)
    expect(result.entries.find((entry) => entry.id === 'similar')).toBe(similar)
  })

  it('renames a parent that no item carries by itself through its children', () => {
    const child = item('child', 'personal', ['仕事/顧客'])
    const result = renameEntryTag([child], 'personal', '仕事', '業務', changedAt)
    expect(result.entries[0]?.tags).toEqual(['業務/顧客'])
  })

  it('tells how many child tags move along and refuses a child name that would get too long', () => {
    const tags = [{ label: '仕事', count: 1 }, { label: '仕事/顧客', count: 2 }, { label: '仕事/社内', count: 1 }]
    expect(tagRenamePreview(tags, '仕事', '業務')).toEqual({ label: '業務', affected: 1, childTags: 2 })
    expect(tagRenamePreview([{ label: '仕事/顧客', count: 2 }], '仕事', '業務')).toEqual({ label: '業務', affected: 0, childTags: 1 })
    expect(() => tagRenamePreview(tags, '仕事', 'あ'.repeat(22))).toThrow('下の階層のタグ')
  })

  it('writes the batch into one real encrypted vault file, reads it back, and keeps history for each changed entry', async () => {
    const previous = encryptedDocument()
    const before = viewEntriesFromDocument(previous, 'personal')
    const renamed = renameEntryTag(before, 'personal', 'work', '仕事', changedAt)
    const written = documentFor('personal', renamed.entries, previous.spaceId, previous, undefined,
      { deviceId: 'device-tags', deviceName: '検査端末' })
    const dek = generateSpaceDek()
    const envelope = await encryptVaultDocument(written, dek, [], {
      name: 'argon2id', salt: 'tag-salt', userKekSalt: 'tag-user-salt', memoryKiB: 8, iterations: 1, parallelism: 1,
    })
    const directory = await mkdtemp(join(tmpdir(), 'kv-tags-'))
    madeDirectories.push(directory)
    const path = join(directory, 'vault.encrypted.json')
    await writeFile(path, JSON.stringify(envelope), 'utf8')

    const read = await decryptVaultEnvelope(JSON.parse(await readFile(path, 'utf8')), dek)
    const entries = viewEntriesFromDocument(read, 'personal')

    expect(entries.map((entry) => ({ id: entry.id, tags: entry.tags, archived: entry.archived }))).toEqual([
      { id: 'target', tags: ['仕事'], archived: undefined },
      { id: 'live', tags: ['仕事'], archived: undefined },
      { id: 'archived', tags: ['仕事', '保管'], archived: true },
    ])
    expect(read.entryVersions?.map((version) => version.entryId).sort()).toEqual(['archived', 'live'])
    expect(JSON.stringify(envelope)).not.toContain('ＷＯＲＫ')
  })
})
