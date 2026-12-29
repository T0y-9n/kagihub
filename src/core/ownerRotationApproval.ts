import { fromBase64Url, toBase64Url, utf8 } from './encoding'
import { isIdentityUuid } from './identityUuid'
import { verifyUseOnlyDeviceSignature } from './useOnlyRecipientTrust'
import {
  assertOwnerRotationSigner, sameVaultRotationSigner, vaultRotationHash, vaultRotationRecordBytes,
  type VaultRotationRecord, type VerifiedOwnerRotationSigner,
} from './vaultRotationRecord'

export interface OwnerRotationApproval {
  transferId: string
  organizationId: string
  from: VerifiedOwnerRotationSigner
  to: VerifiedOwnerRotationSigner
  rotationDigest: string
  signature: string
  rotation: { record: VaultRotationRecord; signature: string }
}

type ApprovalPayload = Omit<OwnerRotationApproval, 'signature' | 'rotation'>

function signerFields(signer: VerifiedOwnerRotationSigner) {
  return [signer.ownerUserId, signer.deviceId, signer.keyId, signer.generation, signer.publicKey]
}

export function ownerRotationApprovalBytes(approval: ApprovalPayload): Uint8Array {
  return utf8(JSON.stringify([
    'key-vault/owner-rotation-approval/v1', approval.organizationId, approval.transferId,
    signerFields(approval.from), signerFields(approval.to), approval.rotationDigest,
  ]))
}

function isDigest(value: unknown): value is string {
  return typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/u.test(value) &&
    toBase64Url(fromBase64Url(value)) === value
}

/** Resolve the current verifier from locally trusted material and ordered, signed approvals. */
export async function verifyOwnerRotationApprovals(
  trusted: VerifiedOwnerRotationSigner, approvals: readonly OwnerRotationApproval[], record: VaultRotationRecord,
): Promise<VerifiedOwnerRotationSigner> {
  const invalid = () => new Error('VAULT_ROTATION_OWNER_APPROVAL_INVALID')
  if (!Array.isArray(approvals) || record.organizationId !== trusted.organizationId) throw invalid()
  // Servers keep the full history. The locally stored key is the starting point for verification.
  const previous = approvals.findIndex(approval => approval?.to?.ownerUserId === trusted.ownerUserId &&
    approval.to.organizationId === trusted.organizationId && sameVaultRotationSigner(trusted, approval.to))
  // A delivery for the rotation that set the current pin still has to match that approval.
  if (previous >= 0 && approvals[previous]?.transferId === record.operationId &&
      approvals[previous]?.rotationDigest !== await vaultRotationHash(vaultRotationRecordBytes(record))) throw invalid()
  let current = trusted
  const seenTransfers = new Set<string>()
  const seenKeys = new Set([current.publicKey])
  for (const approval of approvals.slice(previous + 1)) {
    if (!approval || approval.organizationId !== current.organizationId || !isIdentityUuid(approval.transferId) ||
        seenTransfers.has(approval.transferId) || !approval.from || !approval.to || !isDigest(approval.rotationDigest) ||
        approval.from.organizationId !== current.organizationId || approval.from.ownerUserId !== current.ownerUserId ||
        !sameVaultRotationSigner(current, approval.from) || approval.to.ownerUserId === current.ownerUserId ||
        seenKeys.has(approval.to.publicKey)) throw invalid()
    const previousRotation = approval.rotation?.record
    if (!previousRotation || previousRotation.operationId !== approval.transferId ||
        previousRotation.organizationId !== current.organizationId ||
        previousRotation.signer?.deviceId !== approval.to.deviceId ||
        previousRotation.signer.keyId !== approval.to.keyId ||
        previousRotation.signer.generation !== approval.to.generation) throw invalid()
    let recordBytes: Uint8Array
    try {
      assertOwnerRotationSigner(approval.to, { organizationId: current.organizationId, ownerUserId: approval.to.ownerUserId })
      recordBytes = vaultRotationRecordBytes(previousRotation)
    } catch {
      throw invalid()
    }
    if (!await verifyUseOnlyDeviceSignature(current.publicKey, ownerRotationApprovalBytes(approval), approval.signature)) throw invalid()
    if (approval.rotationDigest !== await vaultRotationHash(recordBytes) ||
        !await verifyUseOnlyDeviceSignature(approval.to.publicKey, recordBytes, approval.rotation.signature)) throw invalid()
    if (approval.transferId === record.operationId &&
        approval.rotationDigest !== await vaultRotationHash(vaultRotationRecordBytes(record))) throw invalid()
    seenTransfers.add(approval.transferId)
    seenKeys.add(approval.to.publicKey)
    current = approval.to
  }
  if (record.signer.deviceId !== current.deviceId || record.signer.keyId !== current.keyId ||
      record.signer.generation !== current.generation) throw invalid()
  return current
}
