import { describe, expect, it } from 'vitest'
import {
  DEFAULT_ENTRY_HISTORY_LIMIT, ENTRY_HISTORY_LIMIT_CHOICES, ENTRY_HISTORY_LIMIT_SETTING,
  entryHistoryLimitSettings, readEntryHistoryLimit, trimEntryVersions,
} from './entryHistoryLimit'
import { mergeSettings, mergeVaultDocuments } from './merge'
import type { VaultDocument, VaultEntry, VaultEntryVersion } from './types'

const at = '2026-12-02T03:00:00.000Z'

function entry(id: string, revision: number): VaultEntry {
  return {
    id, parentId: null, kind: 'login', title: id, environment: 'cloud', urls: [], fields: [], tags: [], favorite: false,
    createdAt: at, updatedAt: at, updatedByDeviceId: 'device-a', revision,
  }
}

function version(entryId: string, revision: number, deviceId = 'device-a'): VaultEntryVersion {
  const updatedAt = new Date(Date.parse(at) - (100 - revision) * 1000).toISOString()
  return { id: `${entryId}-${deviceId}-${revision}`, entryId, revision, updatedAt, updatedByDeviceId: deviceId,
    snapshot: { ...entry(entryId, revision), updatedAt, updatedByDeviceId: deviceId } }
}

function document(versions: VaultEntryVersion[], settings: VaultDocument['settings'] = {}): VaultDocument {
  return {
    schemaVersion: 1, vaultId: 'vault-a', spaceId: 'space-a', name: '個人保管庫', createdAt: at, updatedAt: at,
    entries: [entry('entry-a', 50), entry('entry-b', 50)], tombstones: [], changes: [], entryVersions: versions, settings,
  }
}

describe('entry history limit setting', () => {
  it('keeps the current twenty versions when a vault has never chosen a limit', () => {
    expect(DEFAULT_ENTRY_HISTORY_LIMIT).toBe(20)
    expect(readEntryHistoryLimit({})).toBe(20)
    expect(readEntryHistoryLimit(undefined)).toBe(20)
    expect(ENTRY_HISTORY_LIMIT_CHOICES).toEqual([5, 10, 20, 30, 100, null])
  })

  it('reads a chosen count and the unlimited choice back from the settings it wrote', () => {
    expect(readEntryHistoryLimit(entryHistoryLimitSettings(5, at))).toBe(5)
    expect(readEntryHistoryLimit(entryHistoryLimitSettings(null, at))).toBeNull()
    expect(entryHistoryLimitSettings(30, at)).toEqual({ [ENTRY_HISTORY_LIMIT_SETTING]: { maxItems: 30, updatedAt: at } })
  })

  it('falls back to the default for a broken stored value and refuses to write one', () => {
    for (const broken of [{ maxItems: 0, updatedAt: at }, { maxItems: 2.5, updatedAt: at }, { maxItems: '5', updatedAt: at },
      { maxItems: 5 }, { maxItems: 5, updatedAt: 'later' }, 5, null, []]) {
      expect(readEntryHistoryLimit({ [ENTRY_HISTORY_LIMIT_SETTING]: broken })).toBe(20)
    }
    expect(() => entryHistoryLimitSettings(0, at)).toThrow(RangeError)
    expect(() => entryHistoryLimitSettings(1.5, at)).toThrow(RangeError)
  })

  it('takes the more recent choice when two devices changed the limit, whichever side is local', () => {
    const older = entryHistoryLimitSettings(5, '2026-12-01T00:00:00.000Z')
    const newer = entryHistoryLimitSettings(null, '2026-12-02T00:00:00.000Z')
    expect(readEntryHistoryLimit(mergeSettings({ ...older, theme: 'dark' }, newer))).toBeNull()
    expect(readEntryHistoryLimit(mergeSettings(newer, older))).toBeNull()
    expect(readEntryHistoryLimit(mergeSettings({}, older))).toBe(5)
  })
})

describe('trimming versions to the limit', () => {
  it('keeps the newest versions of every item and leaves items under the limit alone', () => {
    const versions = [...Array.from({ length: 8 }, (_, index) => version('entry-a', index + 1)), version('entry-b', 1), version('entry-b', 2)]
    const kept = trimEntryVersions(versions, 3)
    expect(kept.filter((item) => item.entryId === 'entry-a').map((item) => item.revision)).toEqual([8, 7, 6])
    expect(kept.filter((item) => item.entryId === 'entry-b').map((item) => item.revision)).toEqual([2, 1])
    expect(trimEntryVersions(versions, null)).toHaveLength(10)
  })
})

describe('merging versions under a chosen limit', () => {
  it('uses the merged limit instead of the fixed twenty', () => {
    const local = Array.from({ length: 30 }, (_, index) => version('entry-a', index + 1))
    const remote = Array.from({ length: 30 }, (_, index) => version('entry-a', index + 1, 'device-b'))
    const limit = entryHistoryLimitSettings(null, at)
    const merged = mergeVaultDocuments(document([], limit), document(local, limit), document(remote, limit))
    expect(merged.document.entryVersions).toHaveLength(60)
  })

  it('does not drop below what either side kept when the limit is lower than its count', () => {
    const local = Array.from({ length: 12 }, (_, index) => version('entry-a', index + 1))
    const remote = [...local, version('entry-a', 13, 'device-b')]
    const limit = entryHistoryLimitSettings(5, at)
    const merged = mergeVaultDocuments(document([], limit), document(local, limit), document(remote, limit))
    expect(merged.document.entryVersions?.map((item) => item.revision)).toEqual([13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1])
  })

  it('still caps a union that grew past every side at the limit', () => {
    const local = Array.from({ length: 4 }, (_, index) => version('entry-a', index + 1))
    const remote = Array.from({ length: 4 }, (_, index) => version('entry-a', index + 5, 'device-b'))
    const limit = entryHistoryLimitSettings(5, at)
    const merged = mergeVaultDocuments(document([], limit), document(local, limit), document(remote, limit))
    expect(merged.document.entryVersions?.map((item) => item.revision)).toEqual([8, 7, 6, 5, 4])
  })
})
