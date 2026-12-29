import { expect, it } from 'vitest'
import { decryptVaultEnvelope, encryptVaultDocument, generateSpaceDek, type VaultDocument } from '../core'
import { documentFor, restoreEntryView, viewEntriesFromDocument } from './vaultPersistence'

const at = '2026-12-02T01:00:00.000Z'
const author = { deviceId: 'device-color', deviceName: '検査端末' }

function colorDocument(): VaultDocument {
  return {
    schemaVersion: 1, vaultId: 'vault-color', spaceId: 'space-color', name: '個人保管庫', createdAt: at, updatedAt: at,
    entries: [
      { id: 'colored', parentId: null, kind: 'login', environment: 'other', title: '色の項目', urls: [], fields: [], tags: [], favorite: false,
        createdAt: at, updatedAt: at, updatedByDeviceId: 'device-color', revision: 1, color: 'blue' },
      { id: 'plain', parentId: null, kind: 'login', environment: 'other', title: '色なし', urls: [], fields: [], tags: [], favorite: false,
        createdAt: at, updatedAt: at, updatedByDeviceId: 'device-color', revision: 1 },
    ],
    tombstones: [], changes: [], settings: {},
  }
}

it('keeps the item color through a real encrypted document and back', async () => {
  const document = colorDocument()
  const dek = generateSpaceDek()
  const encrypted = await encryptVaultDocument(document, dek, [], { name: 'argon2id', salt: 'salt', userKekSalt: 'user-salt', memoryKiB: 8, iterations: 1, parallelism: 1 })
  const read = viewEntriesFromDocument(await decryptVaultEnvelope(encrypted, dek), 'personal')

  expect(read.find((item) => item.id === 'colored')?.color).toBe('blue')
  expect(read.find((item) => item.id === 'plain')?.color).toBeUndefined()

  const written = documentFor('personal', read, document.spaceId, document, undefined, author)
  expect(written.entries.find((item) => item.id === 'colored')?.color).toBe('blue')
  expect(written.entries.find((item) => item.id === 'colored')?.revision).toBe(1)
})

it('counts a color change as an edit and restores the color from an older version', () => {
  const document = colorDocument()
  const read = viewEntriesFromDocument(document, 'personal')
  const recolored = read.map((item) => item.id === 'colored' ? { ...item, color: 'red' } : item)
  const written = documentFor('personal', recolored, document.spaceId, document, undefined, author)
  const saved = written.entries.find((item) => item.id === 'colored')!
  expect(saved.color).toBe('red')
  expect(saved.revision).toBe(2)

  const current = viewEntriesFromDocument(written, 'personal').find((item) => item.id === 'colored')!
  const restored = restoreEntryView(current, document.entries[0]!)
  expect(restored.color).toBe('blue')
  const plainVersion = restoreEntryView(current, document.entries[1]!)
  expect(plainVersion.color).toBeUndefined()
})
