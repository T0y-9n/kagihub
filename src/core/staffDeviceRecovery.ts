import { fromBase64Url, sha256, toBase64Url, utf8 } from './encoding'
import type { DeviceTransferV1 } from './pairing'
import type { VaultEnvelope } from './types'
import type { VaultRotationDestination } from './vaultRotationEnvelope'

export interface StaffDeviceRecoveryApproval {
  organizationId: string
  pairingId: string
  userId: string
  devicePublicKeyFingerprint: string
  transferPublicKeyFingerprint: string
  expiresAt: number
  sharedSpace?: { id: string; revision: number }
}

export async function recoveryDeviceKey(publicKey: string): Promise<{ fingerprint: string; comparisonCode: string }> {
  const bytes = fromBase64Url(publicKey)
  if (bytes.length !== 32 || toBase64Url(bytes) !== publicKey) {
    throw new Error('Invalid staff device recovery public key')
  }
  const digest = await sha256(bytes)
  const fingerprint = hex(digest)
  const prefix = new DataView(digest.buffer, digest.byteOffset, digest.byteLength).getUint32(0)
  return { fingerprint, comparisonCode: String(prefix % 1_000_000).padStart(6, '0') }
}

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('')
}

export async function recoveryTransferKeyFingerprint(publicKey: string): Promise<string> {
  const bytes = fromBase64Url(publicKey)
  if (bytes.length !== 65 || bytes[0] !== 4 || toBase64Url(bytes) !== publicKey) {
    throw new Error('Invalid staff device recovery transfer key')
  }
  return hex(await sha256(bytes))
}

export function recoveryApprovalBytes(approval: StaffDeviceRecoveryApproval): Uint8Array {
  return utf8(JSON.stringify([
    'key-vault/staff-device-recovery/v1',
    approval.organizationId,
    approval.pairingId,
    approval.userId,
    approval.devicePublicKeyFingerprint,
    approval.transferPublicKeyFingerprint,
    approval.expiresAt,
    ...(approval.sharedSpace ? [[approval.sharedSpace.id, approval.sharedSpace.revision]] : []),
  ]))
}

export function recoverySharedDestination(transfer: DeviceTransferV1): VaultRotationDestination {
  return {
    organizationId: transfer.organizationId, userId: transfer.userId, deviceId: transfer.deviceId,
    spaceId: transfer.spaces.shared.spaceId, revision: transfer.spaces.shared.revision, recipientGeneration: 1,
  }
}

/** The preceding personal DEK proves the old user wrap without preserving the DEK itself. */
export async function derivePersonalRecoverySecret(
  dek: Uint8Array,
  envelope: Pick<VaultEnvelope, 'vaultId' | 'spaceId'>,
  userId: string,
): Promise<Uint8Array> {
  const material = await crypto.subtle.importKey('raw', dek as BufferSource, 'HKDF', false, ['deriveBits'])
  const info = utf8(JSON.stringify(['key-vault/staff-personal-credential/v1', envelope.vaultId, envelope.spaceId, userId]))
  const bits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: info as BufferSource }, material, 256,
  )
  return new Uint8Array(bits)
}

/** Bind the inner key wrap to the personal Space and the approved new device. */
export function personalRecoveryWrapContext(transfer: DeviceTransferV1): string {
  const { envelope, revision } = transfer.spaces.personal
  return JSON.stringify(['key-vault/staff-personal-recovery/v1', transfer.organizationId, envelope.vaultId,
    envelope.spaceId, revision, transfer.deviceId])
}
