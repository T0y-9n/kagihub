import { describe, expect, it } from 'vitest'
import { toBase64Url } from './encoding'
import { generatePairingKeyPair } from './pairing'
import {
  createTransferInviteSecret,
  signTransferConfirmation,
  transferConfirmationCode,
  verifyTransferConfirmation,
  type TransferTranscript,
} from './transferAuthentication'

async function transcript(): Promise<TransferTranscript> {
  const [sender, recipient] = await Promise.all([generatePairingKeyPair(), generatePairingKeyPair()])
  return {
    version: 2,
    purpose: 'device-pairing',
    pairingMode: 'new-device',
    syncBaseUrl: 'https://vault.example/api',
    transferId: 'transfer',
    organizationId: 'organization',
    sender: { userId: 'owner', role: 'owner', publicKey: sender.publicKey },
    recipient: { userId: 'owner', role: 'owner', publicKey: recipient.publicKey, deviceId: 'device' },
    recipientDeviceName: 'Notebook',
    expiresAt: Date.now() + 60_000,
  }
}

describe('key transfer confirmation', () => {
  it('authenticates both directions independently using the invitation secret', async () => {
    const transfer = await transcript()
    const secret = createTransferInviteSecret()
    const otherSecret = createTransferInviteSecret()
    const senderTag = await signTransferConfirmation(secret, 'sender', transfer)
    const recipientTag = await signTransferConfirmation(secret, 'recipient', transfer)

    expect(secret).toHaveLength(16)
    await expect(verifyTransferConfirmation(secret, 'sender', transfer, senderTag)).resolves.toBe(true)
    await expect(verifyTransferConfirmation(secret, 'recipient', transfer, recipientTag)).resolves.toBe(true)
    await expect(verifyTransferConfirmation(secret, 'sender', transfer, recipientTag)).resolves.toBe(false)
    await expect(verifyTransferConfirmation(otherSecret, 'recipient', transfer, recipientTag)).resolves.toBe(false)
    await expect(verifyTransferConfirmation(secret, 'recipient', transfer, 'invalid')).resolves.toBe(false)
  })

  it('rejects changes to the authenticated transaction fields', async () => {
    const transfer = await transcript()
    const secret = createTransferInviteSecret()
    const tag = await signTransferConfirmation(secret, 'recipient', transfer)
    const key = await generatePairingKeyPair()
    const others: TransferTranscript[] = [
      { ...transfer, recipient: { ...transfer.recipient, publicKey: key.publicKey } },
      { ...transfer, sender: { ...transfer.sender, publicKey: key.publicKey } },
      { ...transfer, transferId: 'another-transfer' },
      { ...transfer, syncBaseUrl: 'https://other.example/api' },
      { ...transfer, organizationId: 'another-organization' },
      { ...transfer, recipient: { ...transfer.recipient, deviceId: 'another-device' } },
      { ...transfer, recipient: { ...transfer.recipient, userId: 'another-user' } },
      { ...transfer, recipient: { ...transfer.recipient, role: 'member' } },
      { ...transfer, recipientDeviceName: 'Another notebook' },
      { ...transfer, pairingMode: 'reconnect-current' },
      { ...transfer, purpose: 'owner-transfer' },
      { ...transfer, expiresAt: transfer.expiresAt + 1000 },
    ]

    for (const other of others) {
      await expect(verifyTransferConfirmation(secret, 'recipient', other, tag)).resolves.toBe(false)
    }
  })

  it('binds the recipient signing key and its generation to the existing confirmation', async () => {
    const transfer = await transcript()
    const secret = createTransferInviteSecret()
    const signing = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify'])
    const signingPublicKey = toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', signing.publicKey)))
    const recipientSigningKey = { publicKey: signingPublicKey, generation: 1 }
    const enrolled = { ...transfer, recipientSigningKey }
    const tag = await signTransferConfirmation(secret, 'recipient', enrolled)

    await expect(verifyTransferConfirmation(secret, 'recipient', enrolled, tag)).resolves.toBe(true)
    await expect(verifyTransferConfirmation(secret, 'recipient', transfer, tag)).resolves.toBe(false)
    await expect(verifyTransferConfirmation(secret, 'recipient', {
      ...enrolled, recipientSigningKey: { ...recipientSigningKey, generation: 2 },
    }, tag)).resolves.toBe(false)
    await expect(signTransferConfirmation(secret, 'recipient', {
      ...enrolled, recipientSigningKey: { ...recipientSigningKey, publicKey: 'invalid' },
    })).rejects.toThrow()
  })

  it('rejects legacy and expired transcripts', async () => {
    const transfer = await transcript()
    const secret = createTransferInviteSecret()
    const tag = await signTransferConfirmation(secret, 'recipient', transfer)

    for (const invalid of [{ ...transfer, version: 1 }, { ...transfer, expiresAt: Date.now() - 1 }]) {
      await expect(signTransferConfirmation(secret, 'recipient', invalid)).rejects.toThrow()
      await expect(verifyTransferConfirmation(secret, 'recipient', invalid, tag)).resolves.toBe(false)
    }
  })

  it('binds the successor signing key identifier to the Owner transfer confirmation', async () => {
    const transfer = { ...await transcript(), purpose: 'owner-transfer' as const }
    const pair = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify'])
    const publicKey = toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey)))
    const recipientSigningKey = { publicKey, generation: 1, keyId: crypto.randomUUID() }
    const enrolled = { ...transfer, recipientSigningKey }
    const secret = createTransferInviteSecret()
    const tag = await signTransferConfirmation(secret, 'recipient', enrolled)

    await expect(transferConfirmationCode(transfer)).rejects.toThrow('Invalid successor signing key identifier')
    await expect(verifyTransferConfirmation(secret, 'recipient', enrolled, tag)).resolves.toBe(true)
    await expect(verifyTransferConfirmation(secret, 'recipient', transfer, tag)).resolves.toBe(false)
    await expect(verifyTransferConfirmation(secret, 'recipient', {
      ...enrolled, recipientSigningKey: { ...recipientSigningKey, keyId: crypto.randomUUID() },
    }, tag)).resolves.toBe(false)
  })

  it('gives both participants the same six-digit code regardless of field order', async () => {
    const transfer = await transcript()
    const reordered = { ...transfer, recipient: {
      publicKey: transfer.recipient.publicKey, deviceId: transfer.recipient.deviceId,
      role: transfer.recipient.role, userId: transfer.recipient.userId,
    } }
    const code = await transferConfirmationCode(transfer)

    expect(code).toMatch(/^\d{6}$/)
    await expect(transferConfirmationCode(reordered)).resolves.toBe(code)
  })
})
