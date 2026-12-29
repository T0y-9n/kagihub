import { expect, it } from 'vitest'
import { decryptVaultEnvelope, encryptVaultDocument, generateSpaceDek, type VaultDocument } from '../core'
import { documentFor, restoreEntryView, viewEntriesFromDocument } from './vaultPersistence'

const at = '2026-12-02T03:00:00.000Z'
const author = { deviceId: 'device-expiry', deviceName: 'Test device' }

function emptyDocument(): VaultDocument {
  return {
    schemaVersion: 1, vaultId: 'vault-expiry', spaceId: 'space-expiry', name: 'Personal', createdAt: at, updatedAt: at,
    entries: [{
      id: 'contract', parentId: null, kind: 'login', title: 'Contract', urls: [], fields: [], tags: [], favorite: false,
      createdAt: at, updatedAt: at, updatedByDeviceId: author.deviceId, revision: 1,
    }],
    tombstones: [], changes: [], settings: {},
  }
}

async function reopen(document: VaultDocument): Promise<VaultDocument> {
  const dek = generateSpaceDek()
  const envelope = await encryptVaultDocument(document, dek, [], {
    name: 'argon2id', salt: 'salt', userKekSalt: 'user-salt', memoryKiB: 8, iterations: 1, parallelism: 1,
  })
  return decryptVaultEnvelope(envelope, dek)
}

it('keeps the expiry date of an item after the vault is written and opened again', async () => {
  const previous = emptyDocument()
  const [view] = viewEntriesFromDocument(previous, 'personal')
  const saved = await reopen(documentFor('personal', [{ ...view!, expiresAt: '2027-03-31' }], previous.spaceId, previous, undefined, author))

  expect(viewEntriesFromDocument(saved, 'personal')[0]?.expiresAt).toBe('2027-03-31')
  // Setting only the date is a real change of the item, so another device takes it over.
  expect(saved.entries[0]?.revision).toBe(2)
})

it('clears the expiry date when it is removed and when an older version without one is restored', async () => {
  const previous = emptyDocument()
  const [view] = viewEntriesFromDocument(previous, 'personal')
  const dated = await reopen(documentFor('personal', [{ ...view!, expiresAt: '2027-03-31' }], previous.spaceId, previous, undefined, author))
  const [datedView] = viewEntriesFromDocument(dated, 'personal')

  const cleared = await reopen(documentFor('personal', [{ ...datedView!, expiresAt: undefined }], previous.spaceId, dated, undefined, author))
  expect(cleared.entries[0]).not.toHaveProperty('expiresAt')
  expect(restoreEntryView(datedView!, previous.entries[0]!).expiresAt).toBeUndefined()
})
