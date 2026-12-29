import { expect, it } from 'vitest'
import { decryptVaultEnvelope, encryptVaultDocument, generateSpaceDek, type VaultDocument } from '../core'
import { documentFor, viewEntriesFromDocument } from './vaultPersistence'

const at = '2026-12-28T03:00:00.000Z'
const author = { deviceId: 'device-older', deviceName: 'Test device' }

/** What a later version of the app may have written: members this version has never heard of. */
function fromNewerVersion(): VaultDocument {
  const entry = (id: string) => ({
    id, parentId: null, kind: 'login' as const, title: id, urls: [], fields: [], tags: [], favorite: false, environment: 'other' as const,
    createdAt: at, updatedAt: at, updatedByDeviceId: 'device-newer', revision: 4, laterMember: { note: id },
  })
  const document = {
    schemaVersion: 1 as const, vaultId: 'vault-newer', spaceId: 'space-newer', name: 'Personal', createdAt: at, updatedAt: at,
    entries: [entry('edited'), entry('untouched')], tombstones: [], changes: [], settings: {}, laterDocumentMember: ['kept'],
  }
  return document
}

async function reopen(document: VaultDocument): Promise<VaultDocument> {
  const dek = generateSpaceDek()
  const envelope = await encryptVaultDocument(document, dek, [], {
    name: 'argon2id', salt: 'salt', userKekSalt: 'user-salt', memoryKiB: 8, iterations: 1, parallelism: 1,
  })
  return decryptVaultEnvelope(envelope, dek)
}

it('keeps what a newer version of the app stored when this one saves', async () => {
  const previous = await reopen(fromNewerVersion())
  const views = viewEntriesFromDocument(previous, 'personal')
  const edited = views.map(view => view.id === 'edited' ? { ...view, title: 'renamed here' } : view)
  const saved = await reopen(documentFor('personal', edited, previous.spaceId, previous, undefined, author))

  expect(saved).toHaveProperty('laterDocumentMember', ['kept'])
  expect(saved.entries[0]).toMatchObject({ title: 'renamed here', revision: 5, laterMember: { note: 'edited' } })
  expect(saved.entries[1]).toMatchObject({ title: 'untouched', revision: 4, laterMember: { note: 'untouched' } })
})

it('still removes a member this version knows when it is cleared', async () => {
  const previous = await reopen(fromNewerVersion())
  previous.entries[0]!.expiresAt = '2027-03-31'
  const views = viewEntriesFromDocument(previous, 'personal').map(view => ({ ...view, expiresAt: undefined }))
  const saved = await reopen(documentFor('personal', views, previous.spaceId, previous, undefined, author))
  expect(saved.entries[0]).not.toHaveProperty('expiresAt')
})
