import 'fake-indexeddb/auto'
import { beforeEach, expect, it } from 'vitest'
import {
  deriveUserKek, encryptVaultDocument, generateDeviceToken, generateKeyFile, generateOrganizationManagementKey, generateSpaceDek,
  readKeyFileSecret, wrapOrganizationManagementKey, wrapSpaceKey, type DeviceTransferV1, type SpaceKind,
} from '../core'
import { isIdentityUuid } from '../core/identityUuid'
import { indexedDbEncryptedVaultStore as store } from './encryptedVaultStore'
import { buildEncryptedVaultBackup, isBackupOfVault } from './vaultBackup'
import {
  createLocalVault, documentFor, installPairedDeviceTransfer, unlockLocalManagementKey, unlockLocalVault, unlockPairedDeviceTransfer,
  type VaultIdentity,
} from './vaultPersistence'

const passphrase = `vault ids ${crypto.randomUUID()}`
const emptyDevice = () => new Promise<void>((resolve, reject) => {
  const request = indexedDB.deleteDatabase('key-vault')
  request.onsuccess = () => resolve()
  request.onerror = () => reject(request.error)
})
const idsOf = ({ organizationId, userId, spaceIds }: VaultIdentity) => [organizationId, userId, spaceIds.shared, spaceIds.personal]
const saved = async () => {
  const metadata = (await store.getMetadata())!
  return { metadata, shared: (await store.get(metadata.spaceIds.shared))!, personal: (await store.get(metadata.spaceIds.personal))! }
}
const backup = async () => {
  const { metadata, shared, personal } = await saved()
  return buildEncryptedVaultBackup(metadata, shared, personal, new Date())
}

/** Writes a vault the way releases before per-vault ids did: every one of them carried the same four ids. */
async function createAsEarlierRelease(keyFile: unknown): Promise<VaultIdentity> {
  const id = (tail: string) => ['0'.repeat(8), '0000', '4000', '8000', tail.padStart(12, '0')].join('-')
  const identity: VaultIdentity = {
    organizationId: id('1'), userId: id('2'), ownerUserId: id('2'), role: 'owner', spaceIds: { shared: id('101'), personal: id('102') },
  }
  const { key, kdf } = await deriveUserKek(passphrase, await readKeyFileSecret(keyFile))
  const omk = generateOrganizationManagementKey()
  for (const space of ['shared', 'personal'] as SpaceKind[]) {
    const dek = generateSpaceDek(), document = documentFor(space, [], identity.spaceIds[space])
    const envelope = await encryptVaultDocument(document, dek, [
      await wrapSpaceKey(dek, key, 'user', identity.userId, document.vaultId),
      await wrapSpaceKey(dek, omk, 'organization-management', identity.organizationId, document.vaultId),
    ], kdf)
    await store.put({ spaceId: identity.spaceIds[space], revision: 1, envelope, savedAt: new Date().toISOString() })
  }
  await store.putMetadata({
    id: 'organization', ...identity, savedAt: new Date().toISOString(),
    wrappedManagementKey: await wrapOrganizationManagementKey(omk, key, identity.userId, identity.organizationId),
  })
  return identity
}

beforeEach(emptyDevice)

it('gives every new vault its own ids, and opens it with them', async () => {
  const keyFile = await generateKeyFile()
  const first = await createLocalVault(passphrase, keyFile)
  await emptyDevice()
  const second = await createLocalVault(passphrase, keyFile)
  const ids = [...idsOf(first.identity), ...idsOf(second.identity)]
  expect(new Set(ids).size).toBe(8)
  expect(ids.every(isIdentityUuid)).toBe(true)
  expect(second.identity.ownerUserId).toBe(second.identity.userId)

  const { session } = await unlockLocalVault(passphrase, keyFile)
  expect(session.identity).toEqual(second.identity)
  await expect(unlockLocalManagementKey(passphrase, keyFile)).resolves.toHaveLength(32)
}, 60_000)

it('refuses to add a device over the vault of someone else', async () => {
  const keyFile = await generateKeyFile()
  await createLocalVault(passphrase, keyFile)
  const { metadata, shared, personal } = await saved(), now = Date.now()
  const space = ({ spaceId, revision, envelope }: typeof shared) => ({ spaceId, revision, envelope })
  const transfer: DeviceTransferV1 = {
    format: 'key-vault-device-transfer-plaintext', version: 1, syncBaseUrl: 'https://vault.example.com/api',
    organizationId: metadata.organizationId, userId: metadata.userId, ownerUserId: metadata.ownerUserId, role: metadata.role,
    deviceId: crypto.randomUUID(), deviceToken: generateDeviceToken(),
    spaces: { shared: space(shared), personal: space(personal) }, wrappedManagementKey: metadata.wrappedManagementKey!,
    issuedAt: new Date(now).toISOString(), expiresAt: new Date(now + 15 * 60 * 1000).toISOString(),
  }
  await emptyDevice()
  await createLocalVault(passphrase, await generateKeyFile())
  const before = await saved()
  await expect(unlockPairedDeviceTransfer(transfer, passphrase, keyFile)).rejects.toThrow('別の利用者の金庫')
  await expect(installPairedDeviceTransfer(transfer)).rejects.toThrow('別の利用者の金庫')
  expect(await saved()).toEqual(before)
}, 60_000)

it('keeps the ids of a vault an earlier release made', async () => {
  const keyFile = await generateKeyFile()
  const identity = await createAsEarlierRelease(keyFile)
  const { session } = await unlockLocalVault(passphrase, keyFile)
  expect(session.identity).toEqual(identity)
  expect(isBackupOfVault(await backup(), session)).toBe(true)
}, 60_000)

it('tells the backup of the open vault from the backup of another one, even when both carry the old shared ids', async () => {
  const keyFile = await generateKeyFile()
  await createAsEarlierRelease(keyFile)
  const olderBackup = await backup()
  await emptyDevice()
  await createAsEarlierRelease(keyFile)
  const older = (await unlockLocalVault(passphrase, keyFile)).session
  expect(isBackupOfVault(olderBackup, older)).toBe(false)
  await emptyDevice()
  const current = await createLocalVault(passphrase, keyFile)
  expect(isBackupOfVault(olderBackup, current)).toBe(false)
  expect(isBackupOfVault(await backup(), current)).toBe(true)
}, 60_000)

it('leaves nothing of an earlier attempt behind, since no later vault would overwrite it', async () => {
  const keyFile = await generateKeyFile()
  const earlier = await createLocalVault(passphrase, keyFile)
  await createLocalVault(passphrase, keyFile)
  expect(await store.get(earlier.identity.spaceIds.shared)).toBeUndefined()
  expect(await store.get(earlier.identity.spaceIds.personal)).toBeUndefined()
}, 60_000)
