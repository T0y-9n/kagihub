import { describe, expect, it } from 'vitest'
import { encryptVaultDocument, entryHistoryLimitSettings, type VaultDocument } from '../core'
import { trashRetentionFromSettings, trashRetentionSettings } from '../features/vault/trashRetention'
import { clipboardClearFromSettings, clipboardClearSettings } from '../features/security/clipboardClearDelay'
import { countLocalEntryHistoryOverLimit, documentFor, documentWithoutHistory, documentWithTrimmedEntryHistory, entryVersionsOverLimit, restoreDeletedEntries, readLocalEntryHistory, readLocalEntryHistoryLimit, restoreEntryView, saveLocalEntryHistoryLimit, trimLocalEntryHistory, viewEntriesFromDocument, type VaultSession } from './vaultPersistence'

function previousDocument(): VaultDocument {
  return {
    schemaVersion: 1, vaultId: 'vault-shared', spaceId: 'space-shared', name: '共有保管庫',
    createdAt: '2026-08-14T00:00:00.000Z', updatedAt: '2026-08-14T00:00:00.000Z',
    entries: [
      { id: 'entry-a', parentId: null, kind: 'login', title: 'A', description: 'old', environment: 'cloud',
        urls: [{ id: 'url-a', url: 'https://a.example/login', mode: 'exact' }], fields: [], tags: [], favorite: false,
        autoTypeRules: [{ id: 'macro-a', urlRuleId: 'url-a', sequence: '{USERNAME}{TAB}{PASSWORD}', enabled: true }],
        createdAt: '2026-08-14T00:00:00.000Z', updatedAt: '2026-08-14T00:00:00.000Z', updatedByDeviceId: 'device-a', revision: 4 },
      { id: 'entry-b', parentId: null, kind: 'login', title: 'B', environment: 'lan',
        urls: [{ id: 'url-b', url: 'https://b.example/login', mode: 'exact' }], fields: [], tags: [], favorite: false,
        createdAt: '2026-08-14T00:00:00.000Z', updatedAt: '2026-08-14T00:00:00.000Z', updatedByDeviceId: 'device-b', revision: 7 },
    ],
    tombstones: [{ entryId: 'entry-old', deletedAt: '2026-08-13T00:00:00.000Z', deletedByDeviceId: 'device-a', baseRevision: 2 }],
    changes: [{ id: 'change-old', entryId: 'entry-old', type: 'delete', at: '2026-08-13T00:00:00.000Z', deviceId: 'device-a', deviceName: '端末A' }],
    settings: { theme: 'dark' },
  }
}

describe('documentFor', () => {
  it('keeps the archived mark through document save and readback', () => {
    const previous = previousDocument()
    const entries = viewEntriesFromDocument(previous, 'shared')
    entries[0] = { ...entries[0]!, archived: true }

    const next = documentFor('shared', entries, previous.spaceId, previous)

    expect(next.entries[0]?.archived).toBe(true)
    expect(viewEntriesFromDocument(next, 'shared')[0]?.archived).toBe(true)
  })

  it('preserves sync metadata and stable entry/url identities while incrementing only the edited entry', () => {
    const previous = previousDocument()
    const entries = viewEntriesFromDocument(previous, 'shared')
    entries[0] = { ...entries[0]!, description: 'edited' }

    const next = documentFor('shared', entries, previous.spaceId, previous)

    expect(next.entries[0]).toMatchObject({ id: 'entry-a', revision: 5, createdAt: previous.entries[0]!.createdAt,
      updatedByDeviceId: 'pwa-local', urls: [{ id: 'url-a', url: 'https://a.example/login' }],
      autoTypeRules: previous.entries[0]!.autoTypeRules })
    expect(next.entries[1]).toEqual(previous.entries[1])
    expect(next.tombstones).toEqual(previous.tombstones)
    expect(next.changes[0]).toEqual(previous.changes[0])
    expect(next.changes.at(-1)).toMatchObject({ entryId: 'entry-a', type: 'update', deviceId: 'pwa-local' })
    expect(next.settings).toEqual({ theme: 'dark' })
    expect(next.entryVersions).toEqual([expect.objectContaining({
      entryId: 'entry-a', revision: 4,
      snapshot: expect.objectContaining({ id: 'entry-a', title: 'A', description: 'old' }),
    })])
  })

  it('creates durable tombstones and delete events instead of dropping deletion history', () => {
    const previous = previousDocument()
    const entries = viewEntriesFromDocument(previous, 'shared').filter((entry) => entry.id !== 'entry-a')

    const next = documentFor('shared', entries, previous.spaceId, previous)

    expect(next.entries.map((entry) => entry.id)).toEqual(['entry-b'])
    expect(next.tombstones).toEqual(expect.arrayContaining([
      previous.tombstones[0], expect.objectContaining({ entryId: 'entry-a', baseRevision: 4, deletedByDeviceId: 'pwa-local' }),
    ]))
    expect(next.changes.at(-1)).toMatchObject({ entryId: 'entry-a', type: 'delete' })
    expect(next.deletedEntries).toEqual([expect.objectContaining({
      entryId: 'entry-a', rootEntryId: 'entry-a', originalPath: 'A',
      snapshot: expect.objectContaining({ id: 'entry-a', title: 'A', description: 'old' }),
    })])
  })

  it('keeps deleted content for thirty days and drops it on a save after thirty-one days', () => {
    const previous = previousDocument()
    const deleted = documentFor('shared', viewEntriesFromDocument(previous, 'shared').slice(1), previous.spaceId, previous)
    expect(deleted.deletedEntries).toHaveLength(1)
    deleted.deletedEntries![0]!.deletedAt = new Date(Date.now() - 31 * 24 * 60 * 60 * 1000).toISOString()

    const saved = documentFor('shared', viewEntriesFromDocument(deleted, 'shared'), deleted.spaceId, deleted)

    expect(saved.deletedEntries).toEqual([])
  })

  /** A personal-space document whose one deleted item was removed `days` days ago. */
  function personalDeletedDaysAgo(days: number): VaultDocument {
    const previous = previousDocument()
    const deleted = documentFor('personal', viewEntriesFromDocument(previous, 'personal').slice(1), previous.spaceId, previous)
    expect(deleted.deletedEntries).toHaveLength(1)
    deleted.deletedEntries![0]!.deletedAt = new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString()
    return deleted
  }

  it('drops personal deleted content after the chosen retention on the save that sets it', () => {
    const recent = personalDeletedDaysAgo(6)
    expect(documentFor('personal', viewEntriesFromDocument(recent, 'personal'), recent.spaceId, recent, trashRetentionSettings(7))
      .deletedEntries).toHaveLength(1)
    const older = personalDeletedDaysAgo(8)
    const saved = documentFor('personal', viewEntriesFromDocument(older, 'personal'), older.spaceId, older, trashRetentionSettings(7))
    expect(saved.deletedEntries).toEqual([])
    // The choice stays in the document, so later saves keep using it.
    expect(trashRetentionFromSettings(saved.settings)).toBe(7)
  })

  it('keeps personal deleted content beyond a year when set to never', () => {
    const old = personalDeletedDaysAgo(400)
    const saved = documentFor('personal', viewEntriesFromDocument(old, 'personal'), old.spaceId, old, trashRetentionSettings('never'))
    expect(saved.deletedEntries).toHaveLength(1)
  })

  it('keeps the clipboard clear delay in the personal settings across later saves', () => {
    const previous = previousDocument()
    const chosen = documentFor('personal', viewEntriesFromDocument(previous, 'personal'), previous.spaceId, previous, clipboardClearSettings(10))
    expect(clipboardClearFromSettings(chosen.settings)).toBe(10)
    // A later save that does not mention the choice keeps it.
    const later = documentFor('personal', viewEntriesFromDocument(chosen, 'personal'), chosen.spaceId, chosen)
    expect(clipboardClearFromSettings(later.settings)).toBe(10)
    const never = documentFor('personal', viewEntriesFromDocument(later, 'personal'), later.spaceId, later, clipboardClearSettings('never'))
    expect(clipboardClearFromSettings(never.settings)).toBe('never')
  })

  it('keeps the shared trash at thirty days whatever the setting says', () => {
    const previous = previousDocument()
    const deleted = documentFor('shared', viewEntriesFromDocument(previous, 'shared').slice(1), previous.spaceId, previous)
    deleted.deletedEntries![0]!.deletedAt = new Date(Date.now() - 10 * 24 * 60 * 60 * 1000).toISOString()
    const saved = documentFor('shared', viewEntriesFromDocument(deleted, 'shared'), deleted.spaceId, deleted, trashRetentionSettings(7))
    expect(saved.deletedEntries).toHaveLength(1)
  })

  it('restores a deleted item with the same id and clears its tombstone', () => {
    const previous = previousDocument()
    const deleted = documentFor('shared', viewEntriesFromDocument(previous, 'shared').slice(1), previous.spaceId, previous)
    const restoredEntries = restoreDeletedEntries(deleted, 'entry-a', 'shared')
    const restored = documentFor('shared', restoredEntries, deleted.spaceId, deleted)

    expect(restored.entries.find((entry) => entry.id === 'entry-a')).toMatchObject({ id: 'entry-a', title: 'A' })
    expect(restored.tombstones.some((item) => item.entryId === 'entry-a')).toBe(false)
    expect(restored.deletedEntries).toEqual([])
    expect(restored.changes.at(-1)).toMatchObject({ entryId: 'entry-a', type: 'restore' })
  })

  it('restores a deleted group and all of its children together', () => {
    const previous = previousDocument()
    previous.entries = [
      { ...previous.entries[0]!, id: 'group-a', kind: 'group', title: '親', urls: [], fields: [] },
      { ...previous.entries[1]!, id: 'entry-child', parentId: 'group-a', title: '子' },
    ]
    const deleted = documentFor('shared', [], previous.spaceId, previous)

    const restoredEntries = restoreDeletedEntries(deleted, 'group-a', 'shared')
    const restored = documentFor('shared', restoredEntries, deleted.spaceId, deleted)

    expect(restored.entries.map((entry) => entry.id).sort()).toEqual(['entry-child', 'group-a'])
    expect(restored.entries.find((entry) => entry.id === 'entry-child')?.parentId).toBe('group-a')
    expect(restored.tombstones).toEqual([previous.tombstones[0]])
  })

  it('returns an equivalent document when the view has not changed', () => {
    const previous = previousDocument()
    expect(documentFor('shared', viewEntriesFromDocument(previous, 'shared'), previous.spaceId, previous)).toEqual(previous)
  })

  it('restores several trash roots in one update and rejects missing roots before saving', () => {
    const previous = previousDocument()
    const deleted = documentFor('shared', [], previous.spaceId, previous)
    const ids = previous.entries.map((entry) => entry.id)
    const restoredEntries = restoreDeletedEntries(deleted, ids, 'shared')
    expect(restoredEntries.map((entry) => entry.id).sort()).toEqual([...ids].sort())
    expect(documentFor('shared', restoredEntries, deleted.spaceId, deleted).deletedEntries).toEqual([])
    expect(() => restoreDeletedEntries(deleted, [...ids, 'missing'], 'shared')).toThrow('削除した項目を確認できません')
  })

  it('round-trips encrypted Auto-Type declarations without exposing or rewriting their sequence', () => {
    const previous = previousDocument()
    const view = viewEntriesFromDocument(previous, 'shared')
    expect(view[0]!.autoTypeRules).toEqual(previous.entries[0]!.autoTypeRules)
    expect(documentFor('shared', view, previous.spaceId, previous)).toEqual(previous)
  })

  it('preserves the last-used time when an entry is decrypted and saved again', () => {
    const previous = previousDocument()
    const lastUsedAt = '2026-11-27T02:00:00.000Z'
    previous.entries[0] = { ...previous.entries[0]!, lastUsedAt }

    const entries = viewEntriesFromDocument(previous, 'shared')
    expect(entries[0]?.lastUsedAt).toBe(lastUsedAt)

    const next = documentFor('shared', entries, previous.spaceId, previous)
    expect(next.entries[0]?.lastUsedAt).toBe(lastUsedAt)
  })

  it('keeps only the most recent twenty previous versions for an item', () => {
    let document = previousDocument()
    for (let index = 1; index <= 25; index += 1) {
      const entries = viewEntriesFromDocument(document, 'shared')
      entries[0] = { ...entries[0]!, description: `edit-${index}` }
      document = documentFor('shared', entries, document.spaceId, document)
    }
    expect(document.entryVersions).toHaveLength(20)
    expect(document.entryVersions?.map((version) => version.revision)).toEqual(
      Array.from({ length: 20 }, (_, index) => 28 - index),
    )
  })
})

describe('documentWithoutHistory', () => {
  it('drops the tombstones and change log while keeping every live entry and setting', () => {
    const previous = previousDocument()
    const purged = documentWithoutHistory(previous, '2026-08-23T14:00:00.000Z')
    expect(purged.tombstones).toEqual([])
    expect(purged.changes).toEqual([])
    expect(purged.entryVersions).toEqual([])
    expect(purged.entries).toEqual(previous.entries)
    expect(purged.settings).toEqual(previous.settings)
    expect(purged.vaultId).toBe(previous.vaultId)
    expect(purged.spaceId).toBe(previous.spaceId)
    expect(purged.createdAt).toBe(previous.createdAt)
    expect(purged.updatedAt).toBe('2026-08-23T14:00:00.000Z')
  })

  it('leaves the source document untouched', () => {
    const previous = previousDocument()
    documentWithoutHistory(previous, '2026-08-23T14:00:00.000Z')
    expect(previous.tombstones).toHaveLength(1)
    expect(previous.changes).toHaveLength(1)
  })
})

it('restores an older URL rule without discarding the current use time', () => {
  const previous = previousDocument()
  const current = viewEntriesFromDocument(previous, 'personal')[0]!
  const currentEntry = { ...current, url: 'https://new.example/login', urlRules: [{ id: 'url-new', url: 'https://new.example/login', mode: 'exact' as const }],
    idpOrigins: ['https://idp.new.example'], autoTypeRules: [{ id: 'macro-new', urlRuleId: 'url-new', sequence: '{USERNAME}', enabled: true }],
    lastUsedAt: '2026-11-26T10:00:00.000Z' }
  const { autoTypeRules: _autoTypeRules, ...oldEntry } = previous.entries[0]!
  const oldVersion = { ...oldEntry, urls: [{ id: 'url-a', url: 'https://a.example/login', mode: 'exact' as const }] }

  const restored = restoreEntryView(currentEntry, oldVersion)

  expect(restored.url).toBe('https://a.example/login')
  expect(restored.urlRules).toEqual(oldVersion.urls)
  expect(restored.idpOrigins).toEqual([])
  expect(restored.autoTypeRules).toEqual([])
  expect(restored.lastUsedAt).toBe(currentEntry.lastUsedAt)
  expect(restored.siteRotation).toBeUndefined()
})

it('refuses history restore while a site password rotation is pending', () => {
  const previous = previousDocument()
  const current = viewEntriesFromDocument(previous, 'personal')[0]!
  const activeRotation = { id: 'rotation-a', origin: 'https://a.example', fieldId: 'password', purpose: 'password' as const,
    previous: 'old-secret-ref', next: 'new-secret-ref' }
  const currentEntry = { ...current, siteRotation: activeRotation }
  const oldVersion = { ...previous.entries[0]!, urls: [{ id: 'url-old', url: 'https://old.example/login', mode: 'exact' as const }] }

  expect(() => restoreEntryView(currentEntry, oldVersion)).toThrow('サイトの変更を確定または取り消してから履歴を復元してください。')
})

it('reads history only from the selected encrypted space and never from a use-only catalog entry', async () => {
  const document = previousDocument()
  const version = {
    id: 'version-a', entryId: 'entry-a', revision: 3, updatedAt: '2026-08-13T00:00:00.000Z', updatedByDeviceId: 'device-a',
    snapshot: { ...document.entries[0]!, revision: 3 },
  }
  document.entryVersions = [version]
  document.settings.useOnlyCatalog = [{ id: 'capsule-a', accessMode: 'use_only' }]
  const dek = crypto.getRandomValues(new Uint8Array(32))
  const kdf = { name: 'argon2id' as const, salt: 'fixture-salt', userKekSalt: 'fixture-user-kek-salt', memoryKiB: 65_536, iterations: 3, parallelism: 1 }
  const envelope = await encryptVaultDocument(document, dek, [], kdf)
  const personalDocument = { ...document, vaultId: 'vault-personal', spaceId: 'space-personal', entries: [], entryVersions: [] }
  const personalEnvelope = await encryptVaultDocument(personalDocument, dek, [], kdf)
  const session = {
    identity: { organizationId: 'org', userId: 'member', ownerUserId: 'owner', role: 'member' as const,
      spaceIds: { shared: document.spaceId, personal: 'space-personal' } },
    shared: { dek, envelope, revision: 1 },
    personal: { dek, envelope: personalEnvelope, revision: 1 },
  } as VaultSession

  expect(JSON.stringify(envelope)).not.toContain('old')
  await expect(readLocalEntryHistory('shared', 'entry-a', session)).resolves.toEqual([version])
  await expect(readLocalEntryHistory('shared', 'capsule-a', session)).resolves.toEqual([])
  await expect(readLocalEntryHistory('personal', 'entry-a', session)).resolves.toEqual([])
})

it('keeps a pending site rotation through storage without changing the active credential', () => {
  const previous = previousDocument()
  const entry = viewEntriesFromDocument(previous, 'personal')[0]!
  const pending = { id: crypto.randomUUID(), origin: 'https://a.example', fieldId: 'primary', purpose: 'password' as const, previous: crypto.randomUUID(), next: crypto.randomUUID() }
  const document = documentFor('personal', [{ ...entry, siteRotation: pending }], previous.spaceId, previous)
  const restored = viewEntriesFromDocument(document, 'personal')[0]!
  expect(restored.siteRotation?.next === pending.next).toBe(true)
})

describe('entry history limit', () => {
  const editTimes = (start: VaultDocument, entryId: string, times: number, settings?: VaultDocument['settings']) => {
    let document = start
    for (let index = 1; index <= times; index += 1) {
      const entries = viewEntriesFromDocument(document, 'shared').map((entry) => entry.id === entryId
        ? { ...entry, description: `${entryId}-edit-${index}` } : entry)
      document = documentFor('shared', entries, document.spaceId, document, index === 1 ? settings : undefined)
    }
    return document
  }
  const countFor = (document: VaultDocument, entryId: string) => (document.entryVersions ?? []).filter((item) => item.entryId === entryId).length

  it('keeps only the chosen number of versions for an item saved under a lower limit', () => {
    const document = editTimes(previousDocument(), 'entry-a', 8, entryHistoryLimitSettings(5, '2026-12-02T00:00:00.000Z'))
    expect(countFor(document, 'entry-a')).toBe(5)
    expect(document.entryVersions?.map((item) => item.revision)).toEqual([11, 10, 9, 8, 7])
  })

  it('keeps every version when the vault chose no limit', () => {
    const document = editTimes(previousDocument(), 'entry-a', 25, entryHistoryLimitSettings(null, '2026-12-02T00:00:00.000Z'))
    expect(countFor(document, 'entry-a')).toBe(25)
  })

  it('applies the same limit to an archived item', () => {
    const previous = previousDocument()
    previous.entries[0] = { ...previous.entries[0]!, archived: true }
    const document = editTimes(previous, 'entry-a', 7, entryHistoryLimitSettings(5, '2026-12-02T00:00:00.000Z'))
    expect(document.entries[0]?.archived).toBe(true)
    expect(countFor(document, 'entry-a')).toBe(5)
  })

  it('leaves versions of items not saved this time until the person trims them, then reports how many went', () => {
    const many = editTimes(editTimes(previousDocument(), 'entry-a', 12), 'entry-b', 3)
    const lowered = documentFor('shared', viewEntriesFromDocument(many, 'shared'), many.spaceId, many, entryHistoryLimitSettings(5, '2026-12-02T00:00:00.000Z'))
    expect(countFor(lowered, 'entry-a')).toBe(12)
    expect(entryVersionsOverLimit(lowered)).toBe(7)

    const trimmed = documentWithTrimmedEntryHistory(lowered, '2026-12-02T01:00:00.000Z')
    expect(trimmed.removed).toBe(7)
    expect(countFor(trimmed.document, 'entry-a')).toBe(5)
    expect(countFor(trimmed.document, 'entry-b')).toBe(3)
    expect(trimmed.document.entries).toEqual(lowered.entries)
    expect(trimmed.document.tombstones).toEqual(lowered.tombstones)
    expect(trimmed.document.settings).toEqual(lowered.settings)
    expect(documentWithTrimmedEntryHistory(trimmed.document, '2026-12-02T02:00:00.000Z').removed).toBe(0)
  })

  it('reads the limit and the over-limit count from the encrypted space and refuses a member writing the shared limit', async () => {
    const many = editTimes(previousDocument(), 'entry-a', 9)
    const shared = documentFor('shared', viewEntriesFromDocument(many, 'shared'), many.spaceId, many, entryHistoryLimitSettings(5, '2026-12-02T00:00:00.000Z'))
    const dek = crypto.getRandomValues(new Uint8Array(32))
    const kdf = { name: 'argon2id' as const, salt: 'fixture-salt', userKekSalt: 'fixture-user-kek-salt', memoryKiB: 65_536, iterations: 3, parallelism: 1 }
    const personalDocument = { ...previousDocument(), vaultId: 'vault-personal', spaceId: 'space-personal', entries: [], tombstones: [], changes: [], settings: {} }
    const session = {
      identity: { organizationId: 'org', userId: 'member', ownerUserId: 'owner', role: 'member' as const,
        spaceIds: { shared: shared.spaceId, personal: 'space-personal' } },
      shared: { dek, envelope: await encryptVaultDocument(shared, dek, [], kdf), revision: 1 },
      personal: { dek, envelope: await encryptVaultDocument(personalDocument, dek, [], kdf), revision: 1 },
    } as VaultSession

    await expect(readLocalEntryHistoryLimit('shared', session)).resolves.toBe(5)
    await expect(readLocalEntryHistoryLimit('personal', session)).resolves.toBe(20)
    await expect(countLocalEntryHistoryOverLimit('shared', session)).resolves.toBe(4)
    await expect(saveLocalEntryHistoryLimit([], session, 'shared', 10)).rejects.toThrow('共有')
    await expect(trimLocalEntryHistory('shared', session)).rejects.toThrow('共有')
  })
})
