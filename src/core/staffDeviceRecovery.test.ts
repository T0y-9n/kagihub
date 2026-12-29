import { describe, expect, it } from 'vitest'
import { recoveryApprovalBytes, recoveryDeviceKey, recoveryTransferKeyFingerprint, type StaffDeviceRecoveryApproval } from './staffDeviceRecovery'
import { decodeUtf8, toBase64Url } from './encoding'

describe('staff device recovery approval', () => {
  it('uses the decoded new-device public key for both its fingerprint and its six-digit code', async () => {
    const publicKey = toBase64Url(Uint8Array.from({ length: 32 }, (_, index) => index))
    expect(await recoveryDeviceKey(publicKey)).toEqual({
      fingerprint: '630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd',
      comparisonCode: '848873',
    })
    await expect(recoveryDeviceKey(toBase64Url(new Uint8Array(31)))).rejects.toThrow()
  })

  it('fingerprints the canonical P-256 public key for the recovery approval', async () => {
    const keys = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
    const raw = await crypto.subtle.exportKey('raw', keys.publicKey)
    const publicKey = toBase64Url(new Uint8Array(raw))
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', raw))
    expect(await recoveryTransferKeyFingerprint(publicKey)).toBe(Buffer.from(digest).toString('hex'))
    await expect(recoveryTransferKeyFingerprint(publicKey + '=')).rejects.toThrow()
  })

  it('binds the organization, recovery request, staff member, new key and expiration to the Owner signature', async () => {
    const approval: StaffDeviceRecoveryApproval = {
      organizationId: 'organization',
      pairingId: 'pairing',
      userId: 'staff',
      devicePublicKeyFingerprint: '630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd',
      transferPublicKeyFingerprint: 'b'.repeat(64),
      expiresAt: 1796842200000,
      sharedSpace: { id: 'shared', revision: 2 },
    }
    const key = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify'])
    const bytes = recoveryApprovalBytes(approval)
    expect(JSON.parse(decodeUtf8(bytes))).toEqual([
      'key-vault/staff-device-recovery/v1', approval.organizationId, approval.pairingId,
      approval.userId, approval.devicePublicKeyFingerprint, approval.transferPublicKeyFingerprint, approval.expiresAt,
      ['shared', 2],
    ])
    const signature = await crypto.subtle.sign('Ed25519', key.privateKey, bytes as BufferSource)
    expect(await crypto.subtle.verify('Ed25519', key.publicKey, signature, bytes as BufferSource)).toBe(true)

    const changes: Partial<StaffDeviceRecoveryApproval>[] = [
      { organizationId: 'other-organization' },
      { pairingId: 'other-pairing' },
      { userId: 'other-staff' },
      { devicePublicKeyFingerprint: 'a'.repeat(64) },
      { transferPublicKeyFingerprint: 'c'.repeat(64) },
      { expiresAt: approval.expiresAt + 1 },
      { sharedSpace: { id: 'shared', revision: 1 } },
    ]
    for (const change of changes) {
      const altered = recoveryApprovalBytes({ ...approval, ...change })
      expect(await crypto.subtle.verify('Ed25519', key.publicKey, signature, altered as BufferSource)).toBe(false)
    }
  })
})
