import { describe, expect, it } from 'vitest'
import { toBase64Url } from './encoding'
import { decryptConfirmedOwnerTransferBundle, encryptConfirmedOwnerTransferBundle,
  validateOwnerTransferBundle } from './ownerTransfer'
import { generatePairingKeyPair } from './pairing'
import { createTransferInviteSecret, signTransferConfirmation, type TransferTranscript } from './transferAuthentication'

describe('Owner transfer E2E bundle', () => {
  it('binds the encrypted OMK to both devices and the one-time transfer', async () => {
    const owner = await generatePairingKeyPair(); const target = await generatePairingKeyPair()
    const signing = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify'])
    const attacker = await generatePairingKeyPair(); const now = Date.now()
    const bundle = {
      format: 'key-vault-owner-transfer-plaintext' as const, version: 1 as const,
      organizationId: 'org-a', oldOwnerUserId: 'owner-a', targetUserId: 'staff-a',
      organizationManagementKey: toBase64Url(crypto.getRandomValues(new Uint8Array(32))),
      issuedAt: new Date(now).toISOString(), expiresAt: new Date(now + 15 * 60_000).toISOString(),
    }
    const transcript: TransferTranscript = {
      version: 2, purpose: 'owner-transfer', syncBaseUrl: 'https://vault.example.test/api',
      transferId: 'transfer-a', organizationId: bundle.organizationId, expiresAt: Date.parse(bundle.expiresAt),
      sender: { userId: bundle.oldOwnerUserId, role: 'owner', publicKey: owner.publicKey },
      recipient: { userId: bundle.targetUserId, role: 'new-owner', publicKey: target.publicKey, deviceId: 'notebook' },
      recipientDeviceName: 'Notebook',
      recipientSigningKey: { keyId: crypto.randomUUID(), generation: 1,
        publicKey: toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', signing.publicKey))) },
    }
    const secret = createTransferInviteSecret()
    const targetTag = await signTransferConfirmation(secret, 'recipient', transcript)
    const ownerTag = await signTransferConfirmation(secret, 'sender', transcript)
    const otherTarget = { ...transcript, recipient: { ...transcript.recipient, publicKey: attacker.publicKey } }
    const malformed = { ...bundle, organizationManagementKey: '' }
    await expect(encryptConfirmedOwnerTransferBundle(malformed, owner, otherTarget, secret, targetTag))
      .rejects.toThrow(/confirmation/)
    await expect(encryptConfirmedOwnerTransferBundle(malformed, owner, transcript, secret, targetTag))
      .rejects.toThrow(/data is invalid/)
    const confirmed = await encryptConfirmedOwnerTransferBundle(bundle, owner, transcript, secret, targetTag)
    expect(confirmed.version).toBe(2)
    expect(JSON.stringify(confirmed)).not.toContain(bundle.organizationManagementKey)
    await expect(decryptConfirmedOwnerTransferBundle(confirmed, target, transcript, secret, ownerTag)).resolves.toEqual(bundle)
    await expect(decryptConfirmedOwnerTransferBundle(confirmed, attacker, transcript, secret, ownerTag)).rejects.toThrow(/modified/)
    await expect(decryptConfirmedOwnerTransferBundle(confirmed, target, transcript, secret, targetTag)).rejects.toThrow(/modified/)
    await expect(decryptConfirmedOwnerTransferBundle({ ...confirmed, version: 1 }, target, transcript, secret, ownerTag))
      .rejects.toThrow(/modified/)
    const renamed = { ...transcript, recipientDeviceName: 'Another notebook' }
    const renamedTag = await signTransferConfirmation(secret, 'sender', renamed)
    await expect(decryptConfirmedOwnerTransferBundle(confirmed, target, renamed, secret, renamedTag)).rejects.toThrow(/modified/)
  })
  it('accepts a server clock a few seconds ahead of this device, but not a longer lifetime', () => {
    const now = Date.now()
    const bundle = (lifetime: number) => ({
      format: 'key-vault-owner-transfer-plaintext' as const, version: 1 as const,
      organizationId: 'org-a', oldOwnerUserId: 'owner-a', targetUserId: 'staff-a',
      organizationManagementKey: toBase64Url(crypto.getRandomValues(new Uint8Array(32))),
      issuedAt: new Date(now).toISOString(), expiresAt: new Date(now + lifetime).toISOString(),
    })
    expect(() => validateOwnerTransferBundle(bundle(15 * 60_000 + 6_000))).not.toThrow()
    expect(() => validateOwnerTransferBundle(bundle(15 * 60_000 + 6 * 60_000))).toThrow(/expiry is invalid/)
  })
})
