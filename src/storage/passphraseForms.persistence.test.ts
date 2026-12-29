import 'fake-indexeddb/auto'
import { expect, it } from 'vitest'
import {
  deriveUserKekFromMetadata, generateDeviceToken, generateKeyFile, readKeyFileSecret, unwrapSpaceKey, userKdfForEnvelope, wrapOrganizationManagementKey, wrapSpaceKey,
  type DeviceTransferV1,
} from '../core'
import { verifyVaultExportCredential } from '../features/export/vaultExport'
import { assertUnlockKeyChanges, changeUnlockKey } from '../features/security/changeUnlockKey'
import { indexedDbEncryptedVaultStore as store } from './encryptedVaultStore'
import { createLocalVault, deriveVerifiedLocalUserKek, unlockLocalManagementKey, unlockLocalVault, unlockPairedDeviceTransfer } from './vaultPersistence'

/** The same visible text as a Windows keyboard (composed) and a decomposing input method (decomposed) deliver it. */
function visiblySame() {
  const text = `がぎぐげご-パスワード-café-${crypto.randomUUID()}`
  const composed = text.normalize('NFC'), decomposed = text.normalize('NFD')
  expect(composed).not.toBe(decomposed)
  return { composed, decomposed }
}

/** Rewraps the stored vault under exactly the bytes given, which is how earlier releases derived the key. */
async function rewrapAsEarlierRelease(passphrase: string, keyFile: unknown, earlier: string) {
  const { userKek } = await deriveVerifiedLocalUserKek(passphrase, keyFile)
  const omk = await unlockLocalManagementKey(passphrase, keyFile)
  const metadata = (await store.getMetadata())!
  const shared = (await store.get(metadata.spaceIds.shared))!
  const kek = await deriveUserKekFromMetadata(earlier, await readKeyFileSecret(keyFile), userKdfForEnvelope(shared.envelope, metadata.userId))
  for (const spaceId of Object.values(metadata.spaceIds)) {
    const record = (await store.get(spaceId))!
    const wrappedKeys = await Promise.all(record.envelope.wrappedKeys.map(async (wrap) => wrap.recipientType === 'user'
      ? wrapSpaceKey(await unwrapSpaceKey(wrap, userKek, record.envelope.vaultId), kek, 'user', wrap.recipientId, record.envelope.vaultId)
      : wrap))
    await store.put({ ...record, envelope: { ...record.envelope, wrappedKeys } })
  }
  await store.putMetadata({ ...metadata,
    wrappedManagementKey: await wrapOrganizationManagementKey(omk, kek, metadata.userId, metadata.organizationId) })
}

async function expectOpens(passphrase: string, keyFile: unknown) {
  const { session } = await unlockLocalVault(passphrase, keyFile)
  await expect(unlockLocalManagementKey(passphrase, keyFile)).resolves.toHaveLength(32)
  await expect(deriveVerifiedLocalUserKek(passphrase, keyFile)).resolves.toMatchObject({ target: { userId: session.identity.userId } })
  await expect(verifyVaultExportCredential(passphrase, keyFile, session.shared.envelope, session.identity.userId)).resolves.toBeDefined()
}

it('opens a new vault however the device composes the passphrase', async () => {
  const { composed, decomposed } = visiblySame(), keyFile = await generateKeyFile()
  await createLocalVault(decomposed, keyFile)
  await expectOpens(composed, keyFile)
  await expectOpens(decomposed, keyFile)
}, 60_000)

it('makes a new vault that an earlier release opens with the composed passphrase', async () => {
  const { composed, decomposed } = visiblySame(), keyFile = await generateKeyFile()
  const { shared, identity } = await createLocalVault(decomposed, keyFile)
  const exact = await deriveUserKekFromMetadata(composed, await readKeyFileSecret(keyFile), userKdfForEnvelope(shared.envelope, identity.userId))
  const wrap = shared.envelope.wrappedKeys.find(({ recipientType }) => recipientType === 'user')!
  await expect(unwrapSpaceKey(wrap, exact, shared.envelope.vaultId)).resolves.toEqual(shared.dek)
}, 60_000)

it('still opens a vault an earlier release made from the decomposed text, and moves it over on the next key change', async () => {
  const { composed, decomposed } = visiblySame(), keyFile = await generateKeyFile()
  await createLocalVault(composed, keyFile)
  await rewrapAsEarlierRelease(composed, keyFile, decomposed)
  await expectOpens(decomposed, keyFile)
  await expectOpens(composed, keyFile)
  const next = visiblySame(), nextKeyFile = await generateKeyFile()
  await changeUnlockKey({ currentPassphrase: composed, currentKeyFile: keyFile, newPassphrase: next.decomposed, newKeyFile: nextKeyFile })
  await expectOpens(next.composed, nextKeyFile)
  await expect(unlockLocalVault(composed, keyFile)).rejects.toThrow()
}, 60_000)

it('lets an added device open the transferred vault with its own spelling', async () => {
  const { composed, decomposed } = visiblySame(), keyFile = await generateKeyFile()
  await createLocalVault(composed, keyFile)
  await rewrapAsEarlierRelease(composed, keyFile, decomposed)
  const metadata = (await store.getMetadata())!, now = Date.now()
  const space = async (kind: 'shared' | 'personal') => {
    const { spaceId, revision, envelope } = (await store.get(metadata.spaceIds[kind]))!
    return { spaceId, revision, envelope }
  }
  const transfer: DeviceTransferV1 = {
    format: 'key-vault-device-transfer-plaintext', version: 1, syncBaseUrl: 'https://vault.example.com/api',
    organizationId: metadata.organizationId, userId: metadata.userId, ownerUserId: metadata.ownerUserId, role: metadata.role,
    deviceId: crypto.randomUUID(), deviceToken: generateDeviceToken(),
    spaces: { shared: await space('shared'), personal: await space('personal') },
    wrappedManagementKey: metadata.wrappedManagementKey!,
    issuedAt: new Date(now).toISOString(), expiresAt: new Date(now + 15 * 60 * 1000).toISOString(),
  }
  const { session } = await unlockPairedDeviceTransfer(transfer, composed, keyFile)
  expect(session.identity.userId).toBe(metadata.userId)
  await expect(unlockPairedDeviceTransfer(transfer, `${composed}x`, keyFile)).rejects.toThrow('元の金庫と同じ金庫パスフレーズ')
}, 60_000)

it('keeps visibly different passphrases different, and reports a wrong one as before', async () => {
  const { composed, decomposed } = visiblySame(), keyFile = await generateKeyFile()
  await createLocalVault(composed, keyFile)
  const wrong = await unlockLocalVault('wrong-passphrase-1', keyFile).catch((error: unknown) => error)
  expect(wrong).toBeInstanceOf(Error)
  for (const other of [composed.normalize('NFKC').replace('-', '－'), `${decomposed} `]) {
    await expect(unlockLocalVault(other, keyFile)).rejects.toThrow((wrong as Error).message)
  }
}, 60_000)

it('treats another spelling of the current passphrase as the same one', async () => {
  const { composed, decomposed } = visiblySame(), keyFile = await generateKeyFile()
  await expect(assertUnlockKeyChanges({ currentPassphrase: composed, currentKeyFile: keyFile, newPassphrase: decomposed, newKeyFile: keyFile }))
    .rejects.toThrow('今と同じ金庫パスフレーズには変更できません。')
})
