import { describe, expect, it } from 'vitest'
import { applyTombstone, createTombstone, mergeVaultDocuments } from './merge'
import type { VaultDocument, VaultEntry } from './types'

function entry(id: string, title: string, parentId: string | null = null): VaultEntry {
  return {
    id, title, parentId, kind: 'login', urls: [], fields: [], tags: [], favorite: false,
    createdAt: '2026-08-14T00:00:00.000Z', updatedAt: '2026-08-14T00:00:00.000Z',
    updatedByDeviceId: 'base', revision: 1,
  }
}

function doc(entries: VaultEntry[]): VaultDocument {
  return {
    schemaVersion: 1, vaultId: 'vault', spaceId: 'space', name: 'Vault',
    createdAt: '2026-08-14T00:00:00.000Z', updatedAt: '2026-08-14T00:00:00.000Z',
    entries, tombstones: [], changes: [], settings: {},
  }
}

describe('three-way merge', () => {
  it('takes over a removed sign-in origin and a new expiry date while the title changed here', () => {
    const base = doc([{ ...entry('a', 'A'), idpOrigins: ['https://idp.example.com'] }])
    const local = structuredClone(base)
    local.entries[0] = { ...local.entries[0]!, title: 'Local A', revision: 2 }
    const remote = structuredClone(base)
    remote.entries[0] = { ...remote.entries[0]!, idpOrigins: [], expiresAt: '2027-03-31', revision: 2 }
    const result = mergeVaultDocuments(base, local, remote)
    expect(result.document.entries[0]).toMatchObject({ title: 'Local A', idpOrigins: [], expiresAt: '2027-03-31' })
    expect(result.conflicts).toEqual([])
  })

  it('reports an expiry date changed differently on both devices', () => {
    const base = doc([entry('a', 'A')])
    const local = structuredClone(base)
    local.entries[0] = { ...local.entries[0]!, expiresAt: '2027-01-01', revision: 2 }
    const remote = structuredClone(base)
    remote.entries[0] = { ...remote.entries[0]!, expiresAt: '2027-03-31', revision: 2 }
    expect(mergeVaultDocuments(base, local, remote).conflicts).toHaveLength(1)
  })

  const deleted = (id: string) => ({ entryId: id, rootEntryId: id, deletedAt: '2026-12-01T00:00:00.000Z', originalPath: id, snapshot: entry(id, id) })
  const version = (id: string, revision: number) => ({ id: `${id}-${revision}`, entryId: id, revision, updatedAt: `2026-12-0${revision}T00:00:00.000Z`,
    updatedByDeviceId: 'base', snapshot: entry(id, `${id} ${revision}`) })

  it.each(['here', 'there'] as const)('does not bring back what was emptied from the trash %s while the other device edited', (side) => {
    const base = doc([entry('a', 'A')])
    base.tombstones = ['old', 'other'].map((id) => createTombstone(entry(id, id), '2026-12-01T00:00:00.000Z', 'base'))
    base.deletedEntries = [deleted('old'), deleted('other')]
    const emptied = { ...structuredClone(base), deletedEntries: [deleted('other')] }
    const edited = structuredClone(base)
    edited.entries[0] = { ...edited.entries[0]!, title: 'Edited', revision: 2 }
    edited.tombstones.push(createTombstone(entry('new', 'new'), '2026-12-02T00:00:00.000Z', 'base'))
    edited.deletedEntries!.push({ ...deleted('new'), deletedAt: '2026-12-02T00:00:00.000Z' })
    const { document } = side === 'here' ? mergeVaultDocuments(base, emptied, edited) : mergeVaultDocuments(base, edited, emptied)
    expect(document.deletedEntries!.map((item) => item.entryId).sort()).toEqual(['new', 'other'])
    expect(document.tombstones).toHaveLength(3)
  })

  it.each(['here', 'there'] as const)('does not bring back older versions cleared %s, and keeps the ones added on the other device', (side) => {
    const base = doc([entry('a', 'A')])
    base.entryVersions = [version('a', 1), version('a', 2)]
    const cleared = { ...structuredClone(base), entryVersions: [version('a', 2)] }
    const edited = structuredClone(base)
    edited.entries[0] = { ...edited.entries[0]!, title: 'Edited', revision: 4 }
    edited.entryVersions!.push(version('a', 3))
    const { document } = side === 'here' ? mergeVaultDocuments(base, cleared, edited) : mergeVaultDocuments(base, edited, cleared)
    expect(document.entryVersions!.map((item) => item.revision).sort()).toEqual([2, 3])
  })

  it('keeps the older versions of an item one device deleted while the other edited it', () => {
    const base = doc([entry('a', 'A')])
    base.entryVersions = [version('a', 1)]
    const local = structuredClone(base)
    local.entries[0] = { ...local.entries[0]!, title: 'Edited', revision: 2 }
    const remote = doc([])
    remote.tombstones = [createTombstone(entry('a', 'A'), '2026-12-02T00:00:00.000Z', 'other')]
    const { document, hasConflicts } = mergeVaultDocuments(base, local, remote)
    expect(hasConflicts).toBe(true)
    if (document.entries.length) expect(document.entryVersions!.map((item) => item.revision)).toEqual([1])
  })

  it('keeps passwords generated on both devices and does not bring back a removed one', () => {
    const made = (id: string) => ({ id, value: `value-${id}`, generatedAt: '2026-12-01T00:00:00.000Z' })
    const base = doc([entry('a', 'A')])
    base.settings = { generatedPasswordHistory: [made('old'), made('removed')] }
    const local = structuredClone(base)
    local.settings = { generatedPasswordHistory: [made('local'), made('old')] }
    const remote = structuredClone(base)
    remote.settings = { generatedPasswordHistory: [made('remote'), made('old'), made('removed')] }
    const ids = (document: typeof base) => (document.settings.generatedPasswordHistory ?? []).map((item) => item.id).sort()
    expect(ids(mergeVaultDocuments(base, local, remote).document)).toEqual(['local', 'old', 'remote'])
    expect(ids(mergeVaultDocuments(base, remote, local).document)).toEqual(['local', 'old', 'remote'])
  })

  it('combines changes made to different entries', () => {
    const base = doc([entry('a', 'A'), entry('b', 'B')])
    const local = structuredClone(base)
    local.entries[0] = { ...local.entries[0]!, title: 'Local A', revision: 2 }
    const remote = structuredClone(base)
    remote.entries[1] = { ...remote.entries[1]!, title: 'Remote B', revision: 2 }
    const result = mergeVaultDocuments(base, local, remote)
    expect(result.hasConflicts).toBe(false)
    expect(result.document.entries.map((item) => item.title)).toEqual(['Local A', 'Remote B'])
  })

  it('keeps prior encrypted versions from both devices for live entries', () => {
    const base = doc([entry('a', 'A')])
    const snapshot = { ...entry('a', 'A'), revision: 1 }
    const local = { ...base, entryVersions: [{ id: 'version-local', entryId: 'a', revision: 1,
      updatedAt: snapshot.updatedAt, updatedByDeviceId: snapshot.updatedByDeviceId, snapshot }] }
    const remote = { ...base, entryVersions: [{ id: 'version-remote', entryId: 'a', revision: 2,
      updatedAt: snapshot.updatedAt, updatedByDeviceId: snapshot.updatedByDeviceId, snapshot: { ...snapshot, revision: 2 } }] }

    expect(mergeVaultDocuments(base, local, remote).document.entryVersions?.map((version) => version.id).sort())
      .toEqual(['version-local', 'version-remote'])
  })

  it('retains base, local, and remote versions for concurrent edits to one entry', () => {
    const base = doc([entry('a', 'A')])
    const local = structuredClone(base)
    local.entries[0] = { ...local.entries[0]!, title: 'Local', revision: 2 }
    const remote = structuredClone(base)
    remote.entries[0] = { ...remote.entries[0]!, title: 'Remote', revision: 2 }
    const result = mergeVaultDocuments(base, local, remote)
    expect(result.hasConflicts).toBe(true)
    expect(result.conflicts[0]).toMatchObject({
      reason: 'concurrent-update',
      changedFields: ['title'],
      base: { kind: 'entry', entry: { title: 'A' } },
      local: { kind: 'entry', entry: { title: 'Local' } },
      remote: { kind: 'entry', entry: { title: 'Remote' } },
    })
  })

  it('keeps a color chosen on one device while another device renames the entry', () => {
    const base = doc([entry('a', 'A')])
    const local = structuredClone(base)
    local.entries[0] = { ...local.entries[0]!, title: 'Local title', revision: 2 }
    const remote = structuredClone(base)
    remote.entries[0] = { ...remote.entries[0]!, color: 'purple', revision: 2 }

    const result = mergeVaultDocuments(base, local, remote)

    expect(result.hasConflicts).toBe(false)
    expect(result.document.entries[0]).toMatchObject({ title: 'Local title', color: 'purple' })
  })

  it('reports two different colors chosen on two devices as a conflict on color', () => {
    const base = doc([entry('a', 'A')])
    const local = structuredClone(base)
    local.entries[0] = { ...local.entries[0]!, color: 'red', revision: 2 }
    const remote = structuredClone(base)
    remote.entries[0] = { ...remote.entries[0]!, color: 'blue', revision: 2 }

    const result = mergeVaultDocuments(base, local, remote)

    expect(result.hasConflicts).toBe(true)
    expect(result.conflicts[0]).toMatchObject({ changedFields: ['color'] })
  })

  it('automatically combines different fields changed on the same entry', () => {
    const base = doc([entry('a', 'A')])
    const local = structuredClone(base)
    local.entries[0] = { ...local.entries[0]!, title: 'Local title', revision: 2 }
    const remote = structuredClone(base)
    remote.entries[0] = { ...remote.entries[0]!, description: 'Remote description', revision: 2 }

    const result = mergeVaultDocuments(base, local, remote)

    expect(result.hasConflicts).toBe(false)
    expect(result.document.entries[0]).toMatchObject({ title: 'Local title', description: 'Remote description' })
  })

  it('keeps a remote browser treatment while merging a local title change', () => {
    const base = doc([entry('a', 'A')])
    const local = structuredClone(base)
    local.entries[0] = { ...local.entries[0]!, title: 'Local title', revision: 2 }
    const remote = structuredClone(base)
    Object.assign(remote.entries[0]!, { browserFill: { mode: 'never' }, revision: 2 })

    const result = mergeVaultDocuments(base, local, remote)

    expect(result.hasConflicts).toBe(false)
    expect(result.document.entries[0]).toMatchObject({ title: 'Local title', browserFill: { mode: 'never' } })
  })

  it('requires a decision when both devices change browser treatment', () => {
    const baseEntry = entry('a', 'A')
    Object.assign(baseEntry, { browserFill: { mode: 'normal' } })
    const base = doc([baseEntry])
    const local = structuredClone(base)
    Object.assign(local.entries[0]!, { browserFill: { mode: 'never' } })
    const remote = structuredClone(base)
    Object.assign(remote.entries[0]!, { browserFill: { mode: 'exactHost' } })

    const result = mergeVaultDocuments(base, local, remote)

    expect(result.hasConflicts).toBe(true)
    expect(result.conflicts[0]).toMatchObject({ changedFields: ['browserFill'] })
  })

  it('keeps a related-item change from one device while another device renames the entry', () => {
    const base = doc([entry('a', 'A'), entry('b', 'B')])
    const local = structuredClone(base)
    local.entries[0] = { ...local.entries[0]!, title: 'Local title', revision: 2 }
    const remote = structuredClone(base)
    remote.entries[0] = { ...remote.entries[0]!, relatedIds: ['b'], revision: 2 }

    const result = mergeVaultDocuments(base, local, remote)

    expect(result.hasConflicts).toBe(false)
    expect(result.document.entries[0]).toMatchObject({ title: 'Local title', relatedIds: ['b'] })
  })

  it('keeps the latest use time when another device edits the same entry', () => {
    const baseEntry = { ...entry('a', 'A'), lastUsedAt: '2026-08-14T01:00:00.000Z' }
    const base = doc([baseEntry])
    const local = structuredClone(base)
    local.entries[0] = { ...local.entries[0]!, title: 'Local title', revision: 2 }
    const remote = structuredClone(base)
    remote.entries[0] = { ...remote.entries[0]!, lastUsedAt: '2026-08-14T02:00:00.000Z' }

    const result = mergeVaultDocuments(base, local, remote)

    expect(result.hasConflicts).toBe(false)
    expect(result.document.entries[0]).toMatchObject({ title: 'Local title', lastUsedAt: '2026-08-14T02:00:00.000Z' })
  })

  it('keeps a valid use time when a concurrent device sends an invalid timestamp', () => {
    const baseEntry = { ...entry('a', 'A'), lastUsedAt: '2026-08-14T01:00:00.000Z' }
    const base = doc([baseEntry])
    const local = structuredClone(base)
    local.entries[0] = { ...local.entries[0]!, title: 'Local title', revision: 2 }
    const remote = structuredClone(base)
    remote.entries[0] = { ...remote.entries[0]!, lastUsedAt: 'not-a-timestamp' }

    const result = mergeVaultDocuments(base, local, remote)

    expect(result.hasConflicts).toBe(false)
    expect(result.document.entries[0]?.lastUsedAt).toBe('2026-08-14T01:00:00.000Z')
  })

  it('automatically combines changes to separate credential fields', () => {
    const baseEntry = entry('a', 'A')
    baseEntry.fields = [
      { id: 'username', label: 'ID', purpose: 'username', value: 'old-id', sensitive: false, autofill: true },
      { id: 'password', label: 'Password', purpose: 'password', value: 'old-pass', sensitive: true, autofill: true },
    ]
    const base = doc([baseEntry])
    const local = structuredClone(base)
    local.entries[0]!.fields[0]!.value = 'new-id'
    const remote = structuredClone(base)
    remote.entries[0]!.fields[1]!.value = 'new-pass'

    const result = mergeVaultDocuments(base, local, remote)

    expect(result.hasConflicts).toBe(false)
    expect(result.document.entries[0]!.fields.map((field) => field.value)).toEqual(['new-id', 'new-pass'])
  })

  it('keeps a remote Auto-Type rule change while automatically merging a local title change', () => {
    const baseEntry = entry('a', 'A')
    baseEntry.autoTypeRules = [{ id: 'macro-a', urlRuleId: 'url-a', sequence: '{USERNAME}', enabled: true }]
    const base = doc([baseEntry])
    const local = structuredClone(base)
    local.entries[0]!.title = 'Local title'
    const remote = structuredClone(base)
    remote.entries[0]!.autoTypeRules![0]!.sequence = '{PASSWORD}'

    const result = mergeVaultDocuments(base, local, remote)

    expect(result.hasConflicts).toBe(false)
    expect(result.document.entries[0]).toMatchObject({ title: 'Local title',
      autoTypeRules: [{ sequence: '{PASSWORD}' }] })
  })

  it('retains both states when the same Auto-Type rule collection changes concurrently', () => {
    const baseEntry = entry('a', 'A')
    baseEntry.autoTypeRules = [{ id: 'macro-a', urlRuleId: 'url-a', sequence: '{USERNAME}', enabled: true }]
    const base = doc([baseEntry])
    const local = structuredClone(base)
    local.entries[0]!.autoTypeRules![0]!.sequence = '{USERNAME}{TAB}{PASSWORD}'
    const remote = structuredClone(base)
    remote.entries[0]!.autoTypeRules![0]!.enabled = false

    const result = mergeVaultDocuments(base, local, remote)

    expect(result.hasConflicts).toBe(true)
    expect(result.conflicts[0]).toMatchObject({ changedFields: ['autoTypeRules'] })
    expect(result.conflicts[0]!.local).toMatchObject({ kind: 'entry', entry: { autoTypeRules: [{ sequence: '{USERNAME}{TAB}{PASSWORD}' }] } })
    expect(result.conflicts[0]!.remote).toMatchObject({ kind: 'entry', entry: { autoTypeRules: [{ enabled: false }] } })
  })

  it('requires a decision for move versus edit even when properties differ', () => {
    const base = doc([entry('folder', 'Folder'), entry('a', 'A')])
    const local = structuredClone(base)
    local.entries[1] = { ...local.entries[1]!, parentId: 'folder', revision: 2 }
    const remote = structuredClone(base)
    remote.entries[1] = { ...remote.entries[1]!, description: 'Remote edit', revision: 2 }

    const result = mergeVaultDocuments(base, local, remote)

    expect(result.hasConflicts).toBe(true)
    expect(result.conflicts[0]).toMatchObject({ reason: 'concurrent-update' })
    expect(result.conflicts[0]!.changedFields).toEqual(expect.arrayContaining(['parentId', 'description']))
  })

  it('keeps a remote-only move when the local difference is metadata only', () => {
    const base = doc([entry('folder', 'Folder'), entry('a', 'A')])
    const local = structuredClone(base)
    local.entries[1] = { ...local.entries[1]!, revision: 2, updatedByDeviceId: 'local-metadata' }
    const remote = structuredClone(base)
    remote.entries[1] = { ...remote.entries[1]!, parentId: 'folder', revision: 2 }

    const result = mergeVaultDocuments(base, local, remote)

    expect(result.hasConflicts).toBe(false)
    expect(result.document.entries.find((item) => item.id === 'a')?.parentId).toBe('folder')
  })

  it('merges archive and restore with a concurrent edit to another field', () => {
    const archiveBase = doc([entry('a', 'A')])
    const archiveLocal = structuredClone(archiveBase)
    archiveLocal.entries[0] = { ...archiveLocal.entries[0]!, title: 'Local title', revision: 2 }
    const archiveRemote = structuredClone(archiveBase)
    archiveRemote.entries[0] = { ...archiveRemote.entries[0]!, archived: true, revision: 2 }
    const archived = mergeVaultDocuments(archiveBase, archiveLocal, archiveRemote)
    expect(archived.hasConflicts).toBe(false)
    expect(archived.document.entries[0]).toMatchObject({ title: 'Local title', archived: true })

    const restoreBase = structuredClone(archived.document)
    const restoreLocal = structuredClone(restoreBase)
    restoreLocal.entries[0] = { ...restoreLocal.entries[0]!, title: 'Edited while archived', revision: 3 }
    const restoreRemote = structuredClone(restoreBase)
    restoreRemote.entries[0] = { ...restoreRemote.entries[0]!, archived: false, revision: 3 }
    const restored = mergeVaultDocuments(restoreBase, restoreLocal, restoreRemote)
    expect(restored.hasConflicts).toBe(false)
    expect(restored.document.entries[0]).toMatchObject({ title: 'Edited while archived', archived: false })
  })

  it('keeps delete-versus-update as an explicit conflict', () => {
    const base = doc([entry('a', 'A')])
    const tombstone = createTombstone(base.entries[0]!, '2026-08-14T01:00:00.000Z', 'local')
    const local = applyTombstone(base, tombstone)
    const remote = structuredClone(base)
    remote.entries[0] = { ...remote.entries[0]!, title: 'Remote', revision: 2 }
    const result = mergeVaultDocuments(base, local, remote)
    expect(result.conflicts[0]?.reason).toBe('delete-update')
    expect(result.conflicts[0]?.local.kind).toBe('deleted')
    expect(result.conflicts[0]?.remote.kind).toBe('entry')
  })

  it('rejects a cross-device cycle and keeps the valid local tree as the provisional document', () => {
    const base = doc([entry('a', 'A'), entry('b', 'B')])
    const local = structuredClone(base)
    local.entries[0] = { ...local.entries[0]!, parentId: 'b', revision: 2 }
    const remote = structuredClone(base)
    remote.entries[1] = { ...remote.entries[1]!, parentId: 'a', revision: 2 }
    const result = mergeVaultDocuments(base, local, remote)
    expect(result.hasConflicts).toBe(true)
    expect(result.conflicts.some((conflict) => conflict.reason === 'invalid-tree')).toBe(true)
    expect(result.document.entries).toEqual(local.entries)
  })
})

describe('settings merge', () => {
  const grant = (id: string, revokedAt: string | null = null) => ({
    id, appId: 'mail-thunder', appLabel: 'Mail-Thunder', entryId: 'a', purpose: '',
    createdAt: '2026-08-14T00:00:00.000Z', createdByDeviceId: 'base',
    lastUsedAt: null, revokedAt, binaryPath: null, binarySha256: null,
  })

  function docs(localSettings: Record<string, unknown>, remoteSettings: Record<string, unknown>) {
    const base = doc([entry('a', 'A')])
    const local = structuredClone(base)
    local.settings = localSettings
    const remote = structuredClone(base)
    remote.settings = remoteSettings
    return { base, local, remote }
  }

  it('keeps a revocation made on the other device', () => {
    // The reason this merge exists: settings used to be taken from `local` wholesale, so a
    // permission revoked on the phone stayed alive on the desktop.
    const { base, local, remote } = docs(
      { appGrants: [grant('g1')] },
      { appGrants: [grant('g1', '2026-09-01T00:00:00.000Z')] },
    )
    const merged = mergeVaultDocuments(base, local, remote).document.settings
    expect((merged.appGrants as { revokedAt: string }[])[0]?.revokedAt).toBe('2026-09-01T00:00:00.000Z')
  })

  it('takes the earlier instant when both devices revoked', () => {
    const { base, local, remote } = docs(
      { appGrants: [grant('g1', '2026-09-02T00:00:00.000Z')] },
      { appGrants: [grant('g1', '2026-09-01T00:00:00.000Z')] },
    )
    const merged = mergeVaultDocuments(base, local, remote).document.settings
    expect((merged.appGrants as { revokedAt: string }[])[0]?.revokedAt).toBe('2026-09-01T00:00:00.000Z')
  })

  it('unions grants created on either side', () => {
    const { base, local, remote } = docs(
      { appGrants: [grant('local-only')] },
      { appGrants: [grant('remote-only')] },
    )
    const merged = mergeVaultDocuments(base, local, remote).document.settings
    expect((merged.appGrants as { id: string }[]).map((g) => g.id).sort())
      .toEqual(['local-only', 'remote-only'])
  })

  it('keeps the later use, so one device does not erase the other\'s delivery record', () => {
    const log = (id: string, lastUsedAt: string) => ({ id, lastUsedAt })
    const { base, local, remote } = docs(
      { appDeliveryLog: [log('d1', '2026-08-01T00:00:00.000Z')] },
      { appDeliveryLog: [log('d1', '2026-09-01T00:00:00.000Z')] },
    )
    const merged = mergeVaultDocuments(base, local, remote).document.settings
    expect((merged.appDeliveryLog as { lastUsedAt: string }[])[0]?.lastUsedAt)
      .toBe('2026-09-01T00:00:00.000Z')
  })

  it('carries an item share revoked on the other device', () => {
    const share = (id: string, revokedAt: string | null, rotatedAt: string | null = null) =>
      ({ id, entryId: 'a', memberId: 'staff-1', memberLabel: '山田', createdAt: '2026-08-01T00:00:00.000Z',
         createdByDeviceId: 'base', revokedAt, rotatedAt })
    const { base, local, remote } = docs(
      { itemShares: [share('s1', null)] },
      { itemShares: [share('s1', '2026-09-01T00:00:00.000Z')] },
    )
    const merged = mergeVaultDocuments(base, local, remote).document.settings
    expect((merged.itemShares as { revokedAt: string }[])[0]?.revokedAt).toBe('2026-09-01T00:00:00.000Z')
  })

  it('does not resurrect a warning once the value has actually been rotated', () => {
    // A revocation is only finished when the value itself was changed. If the device that
    // recorded the rotation loses to an older copy, the warning comes back and the person is
    // told to do something they already did.
    const share = (revokedAt: string, rotatedAt: string | null) =>
      ({ id: 's1', entryId: 'a', memberId: 'staff-1', memberLabel: '山田',
         createdAt: '2026-08-01T00:00:00.000Z', createdByDeviceId: 'base', revokedAt, rotatedAt })
    const revokedAt = '2026-09-01T00:00:00.000Z'
    const { base, local, remote } = docs(
      { itemShares: [share(revokedAt, null)] },
      { itemShares: [share(revokedAt, '2026-09-01T02:00:00.000Z')] },
    )
    const merged = mergeVaultDocuments(base, local, remote).document.settings
    expect((merged.itemShares as { rotatedAt: string | null }[])[0]?.rotatedAt)
      .toBe('2026-09-01T02:00:00.000Z')
  })

  it('carries a use_only share revoked on the other device', () => {
    const row = (revokedAt: string | null, lastUsedAt: string, catalog: string[]) => ({
      id: 'uo1', revokedAt, lastUsedAt, catalog,
    })
    const { base, local, remote } = docs(
      { useOnlyShares: [row(null, '2026-09-01T00:00:00.000Z', ['a'])] },
      { useOnlyShares: [row('2026-09-12T00:00:00.000Z', '2026-09-12T00:00:00.000Z', ['a'])] },
    )
    const merged = mergeVaultDocuments(base, local, remote).document.settings
    expect((merged.useOnlyShares as { revokedAt: string | null }[])[0]?.revokedAt)
      .toBe('2026-09-12T00:00:00.000Z')
  })

  it('keeps the later use_only catalog when neither side revoked', () => {
    const row = (lastUsedAt: string, catalog: string[]) => ({
      id: 'uo1', revokedAt: null, lastUsedAt, catalog,
    })
    const { base, local, remote } = docs(
      { useOnlyShares: [row('2026-09-01T00:00:00.000Z', ['a'])] },
      { useOnlyShares: [row('2026-09-12T00:00:00.000Z', ['a', 'b'])] },
    )
    const merged = mergeVaultDocuments(base, local, remote).document.settings
    expect((merged.useOnlyShares as { catalog: string[] }[])[0]?.catalog).toEqual(['a', 'b'])
  })

  it('leaves every other setting to the local side, rather than guessing a rule', () => {
    const { base, local, remote } = docs(
      { theme: 'calm', onlyLocal: 1 },
      { theme: 'dark', onlyRemote: 2 },
    )
    const merged = mergeVaultDocuments(base, local, remote).document.settings
    expect(merged.theme).toBe('calm')
    expect(merged.onlyLocal).toBe(1)
    expect(merged.onlyRemote).toBe(2)
  })
})

it('preserves a remote pending site rotation when the local title changed', () => {
  const base = doc([entry('a', 'A')])
  const local = structuredClone(base), remote = structuredClone(base)
  local.entries[0]!.title = 'changed'
  const rotation = { id: crypto.randomUUID(), origin: 'https://site.test', purpose: 'password' as const, fieldId: 'pw', previous: crypto.randomUUID(), next: crypto.randomUUID() }
  remote.entries[0]!.siteRotation = rotation
  const merged = mergeVaultDocuments(base, local, remote)
  expect(merged.hasConflicts).toBe(false)
  expect(merged.document.entries[0]!.siteRotation?.next === rotation.next).toBe(true)
  local.entries[0]!.siteRotation = { ...rotation, id: crypto.randomUUID(), next: crypto.randomUUID() }
  expect(mergeVaultDocuments(base, local, remote).hasConflicts).toBe(true)
})

describe('a chosen icon in the three-way merge', () => {
  it('keeps an icon chosen on one device while another device renames the entry', () => {
    const base = doc([entry('a', 'A')])
    const local = structuredClone(base)
    local.entries[0] = { ...local.entries[0]!, title: 'Renamed', revision: 2 }
    const remote = structuredClone(base)
    remote.entries[0] = { ...remote.entries[0]!, icon: 'server', revision: 2 }
    const result = mergeVaultDocuments(base, local, remote)
    expect(result.hasConflicts).toBe(false)
    expect(result.document.entries[0]).toMatchObject({ title: 'Renamed', icon: 'server' })
  })

  it('reports different icons chosen on two devices as a conflict instead of dropping one silently', () => {
    const base = doc([entry('a', 'A')])
    const local = structuredClone(base)
    local.entries[0] = { ...local.entries[0]!, icon: 'house', revision: 2 }
    const remote = structuredClone(base)
    remote.entries[0] = { ...remote.entries[0]!, icon: 'server', revision: 2 }
    expect(mergeVaultDocuments(base, local, remote).hasConflicts).toBe(true)
  })
})

describe('the password update deadline in the three-way merge', () => {
  it('keeps the change day and the deadline written on one device while another device renames the entry', () => {
    const base = doc([entry('a', 'A')])
    const local = structuredClone(base)
    local.entries[0] = { ...local.entries[0]!, title: 'Renamed', revision: 2 }
    const remote = structuredClone(base)
    remote.entries[0] = { ...remote.entries[0]!, passwordChangedAt: '2026-11-30T10:00:00.000Z', passwordMaxAgeDays: 180, revision: 2 }
    const result = mergeVaultDocuments(base, local, remote)
    expect(result.hasConflicts).toBe(false)
    expect(result.document.entries[0]).toMatchObject({ title: 'Renamed', passwordChangedAt: '2026-11-30T10:00:00.000Z', passwordMaxAgeDays: 180 })
  })
})
