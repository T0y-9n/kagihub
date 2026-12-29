import { expect, it } from 'vitest'
import { decryptVaultEnvelope, encryptVaultDocument, generateSpaceDek, type VaultDocument } from '../core'
import { documentFor, viewEntriesFromDocument } from './vaultPersistence'

it('writes related ids into the encrypted document and reads them back while old entries stay empty', async () => {
  const at = '2026-12-02T01:00:00.000Z'
  const document: VaultDocument = {
    schemaVersion: 1, vaultId: 'vault-related', spaceId: 'space-related', name: '個人保管庫', createdAt: at, updatedAt: at,
    entries: [
      { id: 'server', parentId: null, kind: 'login', title: '運用サーバー', urls: [], fields: [], tags: [], favorite: false,
        createdAt: at, updatedAt: at, updatedByDeviceId: 'device-related', revision: 1, relatedIds: ['admin'] },
      { id: 'admin', parentId: null, kind: 'login', title: '管理画面', urls: [{ id: 'admin-url', url: 'https://admin.example.test', mode: 'exact' }],
        fields: [], tags: [], favorite: false, createdAt: at, updatedAt: at, updatedByDeviceId: 'device-related', revision: 1 },
    ],
    tombstones: [], changes: [], settings: {},
  }
  const dek = generateSpaceDek()
  const encrypted = await encryptVaultDocument(document, dek, [], { name: 'argon2id', salt: 'salt', userKekSalt: 'user-salt', memoryKiB: 8, iterations: 1, parallelism: 1 })
  const read = viewEntriesFromDocument(await decryptVaultEnvelope(encrypted, dek), 'personal')

  expect(read.find((item) => item.id === 'server')?.relatedIds).toEqual(['admin'])
  expect(read.find((item) => item.id === 'admin')?.relatedIds ?? []).toEqual([])

  const written = documentFor('personal', read, document.spaceId, document, undefined,
    { deviceId: 'device-related', deviceName: '検査端末' })
  expect(written.entries.find((item) => item.id === 'server')?.relatedIds).toEqual(['admin'])
})

it('drops malformed and duplicate related values while reading an encrypted document', () => {
  const at = '2026-12-02T01:00:00.000Z'
  const document: VaultDocument = {
    schemaVersion: 1, vaultId: 'vault-related', spaceId: 'space-related', name: '個人保管庫', createdAt: at, updatedAt: at,
    entries: [{ id: 'server', parentId: null, kind: 'login', title: '運用サーバー', urls: [], fields: [], tags: [], favorite: false,
      createdAt: at, updatedAt: at, updatedByDeviceId: 'device-related', revision: 1,
      relatedIds: ['admin', '', 'admin', 4] as unknown as string[] }],
    tombstones: [], changes: [], settings: {},
  }

  expect(viewEntriesFromDocument(document, 'personal')[0]?.relatedIds).toEqual(['admin'])
})
