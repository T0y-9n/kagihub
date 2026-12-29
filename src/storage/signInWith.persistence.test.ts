import { expect, it } from 'vitest'
import { decryptVaultEnvelope, encryptVaultDocument, generateSpaceDek, type VaultDocument } from '../core'
import { documentFor, viewEntriesFromDocument } from './vaultPersistence'

const at = '2026-12-02T03:00:00.000Z'

function oldDocument(): VaultDocument {
  return {
    schemaVersion: 1, vaultId: 'vault-sso', spaceId: 'space-sso', name: '個人保管庫', createdAt: at, updatedAt: at,
    entries: [{
      id: 'account', parentId: null, kind: 'login', title: '会社のアカウント', urls: [], fields: [], tags: [], favorite: false,
      createdAt: at, updatedAt: at, updatedByDeviceId: 'device-sso', revision: 1,
    }],
    tombstones: [], changes: [], settings: {},
  }
}

it('writes sign-in-with through the real encrypted document and reads an old entry unchanged', async () => {
  const previous = oldDocument()
  const oldView = viewEntriesFromDocument(previous, 'personal')
  expect(oldView[0]?.signInWith).toBeUndefined()

  const site = {
    ...oldView[0]!, id: 'site', title: '文書サービス',
    signInWith: { provider: 'google' as const, accountEntryId: 'account', accountLabel: '仕事用' },
  }
  const written = documentFor('personal', [oldView[0]!, site], previous.spaceId, previous, undefined,
    { deviceId: 'device-sso', deviceName: '検査端末' })
  const dek = generateSpaceDek()
  const envelope = await encryptVaultDocument(written, dek, [], {
    name: 'argon2id', salt: 'salt', userKekSalt: 'user-salt', memoryKiB: 8, iterations: 1, parallelism: 1,
  })
  const read = viewEntriesFromDocument(await decryptVaultEnvelope(envelope, dek), 'personal')

  expect(read.find((entry) => entry.id === 'site')?.signInWith).toEqual(site.signInWith)
  expect(read.find((entry) => entry.id === 'account')?.signInWith).toBeUndefined()
})
