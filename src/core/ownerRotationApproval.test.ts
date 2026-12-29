import { describe, expect, it } from 'vitest'
import { toBase64Url } from './encoding'
import { ownerRotationApprovalBytes, verifyOwnerRotationApprovals, type OwnerRotationApproval } from './ownerRotationApproval'
import { vaultRotationHash, vaultRotationRecordBytes, type VaultRotationRecord } from './vaultRotationRecord'

describe('Owner rotation approvals', () => {
  it('reaches the current Owner from the local key and rejects a gap, changed approval or changed record', async () => {
    const organizationId = crypto.randomUUID()
    async function owner() {
      const pair = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify'])
      return {
        privateKey: pair.privateKey,
        signer: {
          organizationId, ownerUserId: crypto.randomUUID(), deviceId: crypto.randomUUID(),
          keyId: crypto.randomUUID(), generation: 1,
          publicKey: toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))),
        },
      }
    }
    const [first, second, third] = await Promise.all([owner(), owner(), owner()])
    const record = {
      organizationId, operationId: crypto.randomUUID(), signer: third.signer,
      management: [2, 3, toBase64Url(new Uint8Array(32))], trust: null, spaces: [],
    } satisfies VaultRotationRecord
    async function approval(from: typeof first, to: typeof first, rotationRecord: VaultRotationRecord) {
      const recordBytes = vaultRotationRecordBytes(rotationRecord)
      const transferId = rotationRecord.operationId
      const rotationDigest = await vaultRotationHash(recordBytes)
      const payload = { transferId, organizationId, from: from.signer, to: to.signer, rotationDigest }
      const signature = await crypto.subtle.sign('Ed25519', from.privateKey, ownerRotationApprovalBytes(payload) as BufferSource)
      const successorSignature = await crypto.subtle.sign('Ed25519', to.privateKey, recordBytes as BufferSource)
      return { ...payload, signature: toBase64Url(new Uint8Array(signature)),
        rotation: { record: rotationRecord, signature: toBase64Url(new Uint8Array(successorSignature)) },
      } satisfies OwnerRotationApproval
    }
    const firstRecord: VaultRotationRecord = { ...record, operationId: crypto.randomUUID(), signer: second.signer }
    const firstApproval = await approval(first, second, firstRecord)
    const currentApproval = await approval(second, third, record)
    await expect(verifyOwnerRotationApprovals(first.signer, [firstApproval, currentApproval], record)).resolves.toEqual(third.signer)
    await expect(verifyOwnerRotationApprovals(second.signer, [currentApproval], record)).resolves.toEqual(third.signer)
    await expect(verifyOwnerRotationApprovals(second.signer, [firstApproval, currentApproval], record)).resolves.toEqual(third.signer)
    await expect(verifyOwnerRotationApprovals(first.signer, [currentApproval], record)).rejects.toThrow('VAULT_ROTATION_OWNER_APPROVAL_INVALID')
    await expect(verifyOwnerRotationApprovals(first.signer, [{
      ...firstApproval, rotation: { ...firstApproval.rotation, record: { ...firstRecord, management: [1, 2, record.management[2]] } },
    }, currentApproval], record)).rejects.toThrow('VAULT_ROTATION_OWNER_APPROVAL_INVALID')
    await expect(verifyOwnerRotationApprovals(first.signer, [{
      ...firstApproval, rotation: { ...firstApproval.rotation, signature: currentApproval.rotation.signature },
    }, currentApproval], record)).rejects.toThrow('VAULT_ROTATION_OWNER_APPROVAL_INVALID')
    await expect(verifyOwnerRotationApprovals(first.signer, [firstApproval, {
      ...currentApproval, to: { ...third.signer, keyId: crypto.randomUUID() },
    }], record)).rejects.toThrow('VAULT_ROTATION_OWNER_APPROVAL_INVALID')
    await expect(verifyOwnerRotationApprovals(first.signer, [firstApproval, currentApproval], {
      ...record, management: [3, 4, record.management[2]],
    })).rejects.toThrow('VAULT_ROTATION_OWNER_APPROVAL_INVALID')
  })
})
