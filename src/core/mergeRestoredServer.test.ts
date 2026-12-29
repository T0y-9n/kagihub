import { describe, expect, it } from 'vitest'
import { mergeRestoredServerDocuments } from './merge'
import type { VaultDocument, VaultEntry } from './types'

const at = (day: number) => `2026-08-${String(day).padStart(2, '0')}T00:00:00.000Z`

function entry(id: string, title: string, day: number, parentId: string | null = null): VaultEntry {
  return {
    id, title, parentId, kind: 'login', urls: [], fields: [], tags: [], favorite: false,
    createdAt: at(1), updatedAt: at(day), updatedByDeviceId: 'device', revision: day,
  }
}

function doc(entries: VaultEntry[], more: Partial<VaultDocument> = {}): VaultDocument {
  return {
    schemaVersion: 1, vaultId: 'vault', spaceId: 'space', name: 'Vault', createdAt: at(1), updatedAt: at(1),
    entries, tombstones: [], changes: [], settings: {}, ...more,
  }
}

const version = (value: VaultEntry) => ({ id: crypto.randomUUID(), entryId: value.id, revision: value.revision,
  updatedAt: value.updatedAt, updatedByDeviceId: value.updatedByDeviceId, snapshot: value })
const removed = (value: VaultEntry, day: number) => ({
  tombstones: [{ entryId: value.id, deletedAt: at(day), deletedByDeviceId: 'device', baseRevision: value.revision }],
  deletedEntries: [{ entryId: value.id, rootEntryId: value.id, deletedAt: at(day), originalPath: value.title, snapshot: value }],
  changes: [{ id: crypto.randomUUID(), entryId: value.id, type: 'delete' as const, at: at(day), deviceId: 'device', deviceName: 'Device' }],
})
const titles = (document: VaultDocument) => document.entries.map((item) => item.title).sort()

describe('merge with a server restored from a backup', () => {
  it('keeps what this device added, edited and deleted after the backup, without asking', () => {
    const old = entry('a', 'Old', 2), edited = entry('a', 'Edited', 5), gone = entry('b', 'Gone', 2), added = entry('c', 'Added', 5)
    const local = doc([edited, added], { entryVersions: [version(old)], ...removed(gone, 5) })
    const result = mergeRestoredServerDocuments(local, local, doc([old, gone]))
    expect(result.conflicts).toEqual([])
    expect(titles(result.document)).toEqual(['Added', 'Edited'])
    expect(result.document.tombstones.map((item) => item.entryId)).toEqual(['b'])
  })

  it('takes over what another device sent to the restored server', () => {
    const old = entry('a', 'Old', 2), newer = entry('a', 'Newer', 7), gone = entry('b', 'Gone', 2), added = entry('c', 'Added', 7)
    const local = doc([old, gone])
    const remote = doc([newer, added], { entryVersions: [version(old)], ...removed(gone, 7) })
    const result = mergeRestoredServerDocuments(local, local, remote)
    expect(result.conflicts).toEqual([])
    expect(titles(result.document)).toEqual(['Added', 'Newer'])
  })

  it('combines different fields edited on both sides since their last common version', () => {
    const old = entry('a', 'Old', 2)
    const local = doc([{ ...old, title: 'Local', updatedAt: at(5) }], { entryVersions: [version(old)] })
    const remote = doc([{ ...old, favorite: true, updatedAt: at(7) }], { entryVersions: [version(old)] })
    const result = mergeRestoredServerDocuments(local, local, remote)
    expect(result.conflicts).toEqual([])
    expect(result.document.entries[0]).toMatchObject({ title: 'Local', favorite: true })
  })

  it('asks when the two sides share no known version', () => {
    const local = doc([entry('a', 'Here', 5)])
    const result = mergeRestoredServerDocuments(local, local, doc([entry('a', 'There', 2)]))
    expect(result.conflicts.map((item) => item.entryId)).toEqual(['a'])
  })

  it('asks when the server changed an item this device deleted', () => {
    const old = entry('a', 'Old', 2)
    const local = doc([], removed(old, 5))
    const remote = doc([entry('a', 'Newer', 7)], { entryVersions: [version(old)] })
    expect(mergeRestoredServerDocuments(local, local, remote).conflicts.map((item) => item.reason)).toEqual(['delete-update'])
  })

  it('keeps an edit that went back to earlier content', () => {
    const first = entry('a', 'First', 2), second = entry('a', 'Second', 3), back = entry('a', 'First', 5)
    const local = doc([back], { entryVersions: [version(first), version(second)] })
    const result = mergeRestoredServerDocuments(local, local, doc([second], { entryVersions: [version(first)] }))
    expect(result.conflicts).toEqual([])
    expect(titles(result.document)).toEqual(['First'])
  })

  it('keeps an item brought back from the trash after the backup', () => {
    const item = entry('a', 'Back', 2), deletion = removed(item, 3)
    const local = doc([item], { changes: deletion.changes })
    const result = mergeRestoredServerDocuments(local, local, doc([], deletion))
    expect(result.conflicts).toEqual([])
    expect(titles(result.document)).toEqual(['Back'])
    expect(result.document.tombstones).toEqual([])
  })

  it('accepts an older tree in which a folder did not exist yet', () => {
    const child = entry('child', 'Child', 2), moved = entry('child', 'Child', 5, 'folder')
    const local = doc([{ ...entry('folder', 'Folder', 5), kind: 'group' as VaultEntry['kind'] }, moved], { entryVersions: [version(child)] })
    const result = mergeRestoredServerDocuments(local, local, doc([child]))
    expect(result.conflicts).toEqual([])
    expect(result.document.entries.find((item) => item.id === 'child')?.parentId).toBe('folder')
  })

  it('keeps generated passwords made after the backup and does not bring back a removed one', () => {
    const made = (id: string) => ({ id, value: `value-${id}`, generatedAt: at(3) })
    const previous = doc([], { settings: { generatedPasswordHistory: [made('removed'), made('new')] } })
    const local = doc([], { settings: { generatedPasswordHistory: [made('new')] } })
    const remote = doc([], { settings: { generatedPasswordHistory: [made('removed')] } })
    expect(mergeRestoredServerDocuments(previous, local, remote).document.settings.generatedPasswordHistory?.map((item) => item.id)).toEqual(['new'])
  })
})
