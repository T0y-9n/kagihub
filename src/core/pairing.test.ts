import { describe, expect, it } from 'vitest'
import {
  decryptConfirmedDeviceTransfer,
  encryptConfirmedDeviceTransfer,
  decryptDeviceTransfer,
  encryptDeviceTransfer,
  generateDeviceToken,
  generatePairingKeyPair,
  hashDeviceToken,
  pairingFingerprintPhrase,
  validateDeviceTransfer,
  type DeviceTransferV1,
} from './pairing'
import { createTransferInviteSecret, signTransferConfirmation, type TransferTranscript } from './transferAuthentication'
import { generateKeyFile, validateKeyFile } from './key-file'
import { toBase64Url, type VaultEnvelope, type WrappedSpaceKey } from './index'

const b64 = (bytes: number) => toBase64Url(new Uint8Array(bytes).fill(7))
const wrappedKey = (recipientId = 'owner'): WrappedSpaceKey => ({
  recipientType: 'user', recipientId, algorithm: 'AES-GCM', iv: b64(12), ciphertext: b64(48),
})
const envelope = (spaceId: string, userId = 'owner'): VaultEnvelope => ({
  format: 'key-vault-envelope', formatVersion: 1, vaultId: `vault-${spaceId}`, spaceId,
  kdf: { name: 'argon2id', salt: b64(16), userKekSalt: b64(32), memoryKiB: 65_536, iterations: 3, parallelism: 1 },
  wrappedKeys: [
    wrappedKey(userId),
    { recipientType: 'organization-management', recipientId: 'organization', algorithm: 'AES-GCM', iv: b64(12), ciphertext: b64(48) },
  ],
  payload: { algorithm: 'AES-GCM', iv: b64(12), ciphertext: b64(48) }, payloadHash: b64(32),
})

describe('new-device pairing cryptography', () => {
  it('keeps the ephemeral private key non-extractable while exporting the public key', async () => {
    const { privateKey, publicKey } = await generatePairingKeyPair()

    expect(privateKey.extractable).toBe(false)
    expect(publicKey).toMatch(/^[A-Za-z0-9_-]+$/)
  })

  it('encrypts a device-only transfer with ephemeral ECDH and rejects another device', async () => {
    const approver = await generatePairingKeyPair()
    const newDevice = await generatePairingKeyPair()
    const attacker = await generatePairingKeyPair()
    const now = Date.now()
    const userId = crypto.randomUUID()
    const transfer: DeviceTransferV1 = {
      format: 'key-vault-device-transfer-plaintext', version: 1,
      syncBaseUrl: 'https://vault.example.com/api', organizationId: crypto.randomUUID(),
      userId, ownerUserId: userId, role: 'owner',
      deviceId: crypto.randomUUID(), deviceToken: generateDeviceToken(),
      spaces: {
        shared: { spaceId: 'shared', revision: 1, envelope: envelope('shared', userId) },
        personal: { spaceId: 'personal', revision: 1, envelope: envelope('personal', userId) },
      },
      wrappedManagementKey: wrappedKey(userId),
      issuedAt: new Date(now).toISOString(), expiresAt: new Date(now + 15 * 60 * 1000).toISOString(),
    }
    const pairingId = crypto.randomUUID()
    const encrypted = await encryptDeviceTransfer(transfer, pairingId, approver, newDevice.publicKey)
    expect(JSON.stringify(encrypted)).not.toContain(transfer.deviceToken)
    const expected = { organizationId: transfer.organizationId, userId: transfer.userId, deviceId: transfer.deviceId }
    await expect(decryptDeviceTransfer(encrypted, pairingId, newDevice, expected)).resolves.toEqual(transfer)
    await expect(decryptDeviceTransfer(encrypted, pairingId, newDevice, { ...expected, deviceId: 'wrong' })).rejects.toThrow(/modified/)
    await expect(decryptDeviceTransfer(encrypted, pairingId, attacker, expected)).rejects.toThrow(/modified/)
  })

  it('binds ciphertext and fingerprint to the pairing and both ephemeral public keys', async () => {
    const approver = await generatePairingKeyPair()
    const newDevice = await generatePairingKeyPair()
    const token = generateDeviceToken()
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(await hashDeviceToken(token)).toMatch(/^[A-Za-z0-9_-]{43}$/)
    const first = await pairingFingerprintPhrase('pair-a', approver.publicKey, newDevice.publicKey)
    const same = await pairingFingerprintPhrase('pair-a', approver.publicKey, newDevice.publicKey)
    const changed = await pairingFingerprintPhrase('pair-b', approver.publicKey, newDevice.publicKey)
    expect(first).toBe(same)
    expect(first).not.toBe(changed)
    expect(first.split(' ')).toHaveLength(4)
  })
  it('accepts a server clock a few seconds ahead of this device, but not a longer lifetime', async () => {
    const approver = await generatePairingKeyPair(); const newDevice = await generatePairingKeyPair()
    const now = Date.now(); const userId = crypto.randomUUID()
    const transfer = (lifetime: number): DeviceTransferV1 => ({
      format: 'key-vault-device-transfer-plaintext', version: 1,
      syncBaseUrl: 'https://vault.example.com/api', organizationId: crypto.randomUUID(),
      userId, ownerUserId: userId, role: 'owner',
      deviceId: crypto.randomUUID(), deviceToken: generateDeviceToken(),
      spaces: {
        shared: { spaceId: 'shared', revision: 1, envelope: envelope('shared', userId) },
        personal: { spaceId: 'personal', revision: 1, envelope: envelope('personal', userId) },
      },
      wrappedManagementKey: wrappedKey(userId),
      issuedAt: new Date(now).toISOString(), expiresAt: new Date(now + lifetime).toISOString(),
    })
    const skewed = transfer(15 * 60 * 1000 + 6_000); const pairingId = crypto.randomUUID()
    const encrypted = await encryptDeviceTransfer(skewed, pairingId, approver, newDevice.publicKey)
    await expect(decryptDeviceTransfer(encrypted, pairingId, newDevice,
      { organizationId: skewed.organizationId, userId: skewed.userId, deviceId: skewed.deviceId })).resolves.toEqual(skewed)
    await expect(encryptDeviceTransfer(transfer(15 * 60 * 1000 + 6 * 60_000), pairingId, approver, newDevice.publicKey))
      .rejects.toThrow(/expiry is invalid/)
  })
})

describe('a key file sent along with the device transfer', () => {
  const transferFor = (userId: string, now: number): DeviceTransferV1 => ({
    format: 'key-vault-device-transfer-plaintext', version: 1,
    syncBaseUrl: 'https://vault.example.com/api', organizationId: crypto.randomUUID(),
    userId, ownerUserId: userId, role: 'owner',
    deviceId: crypto.randomUUID(), deviceToken: generateDeviceToken(),
    spaces: {
      shared: { spaceId: 'shared', revision: 1, envelope: envelope('shared', userId) },
      personal: { spaceId: 'personal', revision: 1, envelope: envelope('personal', userId) },
    },
    wrappedManagementKey: wrappedKey(userId),
    issuedAt: new Date(now).toISOString(), expiresAt: new Date(now + 15 * 60 * 1000).toISOString(),
  })

  it('seals a confirmed transfer as version 2 and opens it with the same transaction', async () => {
    const sender = await generatePairingKeyPair()
    const recipient = await generatePairingKeyPair()
    const transfer = transferFor(crypto.randomUUID(), Date.now())
    const transcript: TransferTranscript = {
      version: 2, purpose: 'device-pairing', pairingMode: 'new-device', syncBaseUrl: transfer.syncBaseUrl,
      transferId: crypto.randomUUID(), organizationId: transfer.organizationId,
      sender: { userId: transfer.userId, role: transfer.role, publicKey: sender.publicKey },
      recipient: { userId: transfer.userId, role: transfer.role, publicKey: recipient.publicKey, deviceId: transfer.deviceId },
      recipientDeviceName: 'New device', expiresAt: Date.parse(transfer.expiresAt),
    }
    const secret = createTransferInviteSecret()
    const recipientConfirmation = await signTransferConfirmation(secret, 'recipient', transcript)
    const senderConfirmation = await signTransferConfirmation(secret, 'sender', transcript)
    const sealed = await encryptConfirmedDeviceTransfer(transfer, sender, transcript, secret, recipientConfirmation)

    expect(sealed.version).toBe(2)
    await expect(decryptConfirmedDeviceTransfer(sealed, recipient, transcript, secret, senderConfirmation))
      .resolves.toEqual(transfer)
    await expect(encryptConfirmedDeviceTransfer(transfer, sender, transcript, secret, senderConfirmation))
      .rejects.toThrow(/recipient confirmation/)
    await expect(decryptConfirmedDeviceTransfer(sealed, recipient, transcript, secret, recipientConfirmation))
      .rejects.toThrow(/modified/)

    const legacy = await encryptDeviceTransfer(transfer, transcript.transferId, sender, recipient.publicKey)
    await expect(decryptConfirmedDeviceTransfer(legacy, recipient, transcript, secret, senderConfirmation))
      .rejects.toThrow(/modified/)

    const withHead = { ...transfer, revocationHistoryHead: {
      organizationId: transfer.organizationId, revision: 3, hash: 'f'.repeat(64),
    } }
    const withHeadSealed = await encryptConfirmedDeviceTransfer(withHead, sender, transcript, secret, recipientConfirmation)
    await expect(decryptConfirmedDeviceTransfer(withHeadSealed, recipient, transcript, secret, senderConfirmation))
      .resolves.toEqual(withHead)
    await expect(encryptConfirmedDeviceTransfer({ ...withHead, revocationHistoryHead: {
      ...withHead.revocationHistoryHead, organizationId: crypto.randomUUID(),
    } }, sender, transcript, secret, recipientConfirmation)).rejects.toThrow(/revocation history/u)
    await expect(encryptDeviceTransfer(withHead, transcript.transferId, sender, recipient.publicKey))
      .rejects.toThrow(/confirmed pairing/u)

    const shared = transfer.spaces.shared
    shared.revision = 2
    shared.envelope = { ...shared.envelope, formatVersion: 2, syncRevision: { revision: 2, mac: b64(32) } }
    const mixed = await encryptConfirmedDeviceTransfer(transfer, sender, transcript, secret, recipientConfirmation)
    await expect(decryptConfirmedDeviceTransfer(mixed, recipient, transcript, secret, senderConfirmation))
      .resolves.toEqual(transfer)
    await expect(encryptDeviceTransfer(transfer, transcript.transferId, sender, recipient.publicKey)).rejects.toThrow()
  })

  it('reaches only the new device, inside the ciphertext, and comes out unchanged', async () => {
    const approver = await generatePairingKeyPair(); const newDevice = await generatePairingKeyPair()
    const attacker = await generatePairingKeyPair()
    const keyFile = await generateKeyFile()
    const transfer = { ...transferFor(crypto.randomUUID(), Date.now()), keyFile }
    const pairingId = crypto.randomUUID()
    const encrypted = await encryptDeviceTransfer(transfer, pairingId, approver, newDevice.publicKey)
    expect(JSON.stringify(encrypted)).not.toContain(keyFile.keyData)
    const expected = { organizationId: transfer.organizationId, userId: transfer.userId, deviceId: transfer.deviceId }
    const received = await decryptDeviceTransfer(encrypted, pairingId, newDevice, expected)
    expect(received.keyFile).toEqual(keyFile)
    await expect(validateKeyFile(received.keyFile)).resolves.toEqual(keyFile)
    await expect(decryptDeviceTransfer(encrypted, pairingId, attacker, expected)).rejects.toThrow(/modified/)
  })

  it('refuses a transfer whose key file is malformed or carries extra fields', async () => {
    const keyFile = await generateKeyFile()
    const base = transferFor(crypto.randomUUID(), Date.now())
    expect(() => validateDeviceTransfer({ ...base, keyFile })).not.toThrow()
    expect(() => validateDeviceTransfer({ ...base, keyFile: { ...keyFile, keyData: 'short' } })).toThrow(/key file/)
    expect(() => validateDeviceTransfer({ ...base, keyFile: { ...keyFile, format: 'other' } })).toThrow(/key file/)
    expect(() => validateDeviceTransfer({ ...base, keyFile: { ...keyFile, passphrase: 'x' } })).toThrow(/key file/)
    expect(() => validateDeviceTransfer({ ...base, keyFile: 'not-an-object' })).toThrow(/key file/)
  })
})
