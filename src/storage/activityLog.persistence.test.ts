import { expect, it } from 'vitest'
import { decryptVaultEnvelope, encryptVaultDocument, generateSpaceDek, type VaultDocument } from '../core'
import { activityLogFromSettings, appendActivityLog, type ActivityRecord } from '../features/vault/activityLog'
import { activityForSave, documentFor, viewEntriesFromDocument } from './vaultPersistence'

const at = '2026-12-02T01:00:00.000Z'
const author = { deviceId: 'device-activity', deviceName: '検査端末' }
const kdf = { name: 'argon2id', salt: 'salt', userKekSalt: 'user-salt', memoryKiB: 8, iterations: 1, parallelism: 1 } as const

function emptyDocument(space: 'shared' | 'personal'): VaultDocument {
  return {
    schemaVersion: 1, vaultId: 'vault-activity', spaceId: `space-${space}`, name: space === 'shared' ? '共有保管庫' : '個人保管庫',
    createdAt: at, updatedAt: at, entries: [], tombstones: [], changes: [], settings: {},
  }
}

function secrets() {
  return { password: crypto.randomUUID(), totp: crypto.randomUUID().replace(/-/g, ''), note: crypto.randomUUID(), custom: crypto.randomUUID() }
}

function sharedWith(values: ReturnType<typeof secrets>): VaultDocument {
  return {
    ...emptyDocument('shared'),
    entries: [
      { id: 'kept', parentId: null, kind: 'login', environment: 'other', title: '共有の窓口', urls: [], tags: [], favorite: false,
        fields: [
          { id: 'f-password', label: 'パスワード', purpose: 'password', value: values.password, sensitive: true, autofill: true },
          { id: 'f-totp', label: '確認コード', purpose: 'otp-secret', value: values.totp, sensitive: true, autofill: false },
          { id: 'f-note', label: 'メモ', purpose: 'text', value: values.note, sensitive: false, autofill: false },
          { id: 'f-custom', label: '合言葉', purpose: 'secret', value: values.custom, sensitive: true, autofill: false },
        ],
        createdAt: at, updatedAt: at, updatedByDeviceId: 'device-activity', revision: 1 },
      { id: 'gone', parentId: null, kind: 'login', environment: 'other', title: '消す項目', urls: [], tags: [], favorite: false,
        fields: [{ id: 'g-password', label: 'パスワード', purpose: 'password', value: values.password, sensitive: true, autofill: true }],
        createdAt: at, updatedAt: at, updatedByDeviceId: 'device-activity', revision: 1 },
      { id: 'shelved', parentId: null, kind: 'login', environment: 'other', title: 'しまう項目', urls: [], tags: [], favorite: false,
        fields: [], createdAt: at, updatedAt: at, updatedByDeviceId: 'device-activity', revision: 1 },
    ],
  }
}

it('records create, update, delete and archive of a shared item in the personal document without any value', async () => {
  const before = secrets()
  const after = secrets()
  const shared = sharedWith(before)
  const personal = emptyDocument('personal')
  const view = viewEntriesFromDocument(shared, 'shared')
  const edited = view.filter(entry => entry.id !== 'gone').map(entry => entry.id === 'kept'
    ? { ...entry, fields: entry.fields.map(field => field.purpose === 'password' ? { ...field, value: after.password } : field) }
    : entry.id === 'shelved' ? { ...entry, archived: true } : entry)
  const added = { ...edited[0]!, id: 'added', title: '新しい項目', fields: [
    { id: 'a-password', label: 'パスワード', purpose: 'password' as const, value: after.custom, sensitive: true, autofill: true },
    { id: 'a-note', label: 'メモ', purpose: 'text' as const, value: after.note, sensitive: false, autofill: false },
  ] }
  const nextShared = documentFor('shared', [...edited, added], shared.spaceId, shared, undefined, author)
  const nextPersonalBase = documentFor('personal', [...edited, added], personal.spaceId, personal, undefined, author)

  const copied = secrets()
  const pending: ActivityRecord[] = [
    { id: 'pending-copy', at, kind: 'copy', space: 'shared', entryId: 'kept', entryTitle: '共有の窓口', field: 'password', ...({ value: copied.password } as object) },
  ]
  const records = activityForSave({ shared, personal }, { shared: nextShared, personal: nextPersonalBase }, pending, at)
  const kinds = records.map(record => `${record.kind}:${record.entryId ?? ''}`).sort()
  expect(kinds).toEqual(['archive:shelved', 'copy:kept', 'create:added', 'delete:gone', 'update:kept'])
  expect(records.find(record => record.kind === 'delete')?.entryTitle).toBe('消す項目')
  expect(records.every(record => record.at === at)).toBe(true)

  const personalSaved = documentFor('personal', [...edited, added], personal.spaceId, personal, appendActivityLog(personal.settings, records), author)
  const dek = generateSpaceDek()
  const envelope = await encryptVaultDocument(personalSaved, dek, [], kdf)
  const readBack = await decryptVaultEnvelope(envelope, dek)
  const stored = JSON.stringify(readBack)
  for (const value of [...Object.values(before), ...Object.values(after), ...Object.values(copied)]) expect(stored).not.toContain(value)
  expect(activityLogFromSettings(readBack.settings)).toHaveLength(5)
  // The shared document carries no activity rows: other members never see this person's log.
  expect(JSON.stringify(nextShared.settings)).not.toContain('activityLog')
})

it('records a restore from the trash and an unarchive', () => {
  const shared = sharedWith(secrets())
  const view = viewEntriesFromDocument(shared, 'shared')
  const removed = documentFor('shared', view.filter(entry => entry.id !== 'gone').map(entry => entry.id === 'shelved' ? { ...entry, archived: true } : entry), shared.spaceId, shared, undefined, author)
  const back = documentFor('shared', viewEntriesFromDocument(removed, 'shared').map(entry => entry.id === 'shelved' ? { ...entry, archived: false } : entry)
    .concat(view.filter(entry => entry.id === 'gone')), shared.spaceId, removed, undefined, author)
  const personal = emptyDocument('personal')
  const records = activityForSave({ shared: removed, personal }, { shared: back, personal }, [], at)
  expect(records.map(record => `${record.kind}:${record.entryId}`).sort()).toEqual(['restore:gone', 'unarchive:shelved'])
})

it('writes one import row instead of a create row per imported item', () => {
  const shared = emptyDocument('shared')
  const personal = emptyDocument('personal')
  const imported = viewEntriesFromDocument(sharedWith(secrets()), 'shared')
  const next = documentFor('shared', imported, shared.spaceId, shared, undefined, author)
  const pending: ActivityRecord[] = [{ id: 'import-1', at, kind: 'import', space: 'shared', count: 3 }]
  const records = activityForSave({ shared, personal }, { shared: next, personal }, pending, at)
  expect(records).toEqual([{ id: 'import-1', at, kind: 'import', space: 'shared', count: 3 }])
})

it('records nothing for a save that changes no item and has nothing pending', () => {
  const shared = sharedWith(secrets())
  const personal = emptyDocument('personal')
  const same = documentFor('shared', viewEntriesFromDocument(shared, 'shared'), shared.spaceId, shared, undefined, author)
  expect(activityForSave({ shared, personal }, { shared: same, personal }, [], at)).toEqual([])
})
