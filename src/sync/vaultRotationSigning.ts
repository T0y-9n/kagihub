import { projectVerifiedEd25519Raw32, signWithEnrolledDeviceKey, type PreparedDeviceSigner } from '../core/deviceSigningKey'
import { verifyUseOnlyDeviceSignature } from '../core/useOnlyRecipientTrust'
import { vaultRotationRecordBytes, type VaultRotationRecord } from '../core/vaultRotationRecord'
import { indexedDbDeviceLocalStore } from '../storage/deviceLocalStore'

export async function signVaultRotationRecord(
  record: VaultRotationRecord,
  prepared: PreparedDeviceSigner,
  personalDek: Uint8Array,
  signal: AbortSignal,
): Promise<{ record: VaultRotationRecord; signature: string }> {
  signal.throwIfAborted()
  const snapshot = structuredClone(record)
  const signer = snapshot.signer
  if (prepared.deviceId !== signer.deviceId || prepared.signingKeyId !== signer.keyId ||
      prepared.keyGeneration !== signer.generation) throw new Error('VAULT_ROTATION_SIGNER_CHANGED')

  const bytes = vaultRotationRecordBytes(snapshot)
  const signature = await signWithEnrolledDeviceKey(indexedDbDeviceLocalStore, personalDek, signer.deviceId, generation => {
    if (generation !== signer.generation) throw new Error('VAULT_ROTATION_SIGNER_CHANGED')
    return bytes
  })
  if (!signature || !await verifyUseOnlyDeviceSignature(
    projectVerifiedEd25519Raw32(prepared.publicKeyBase64Url), bytes, signature,
  )) throw new Error('VAULT_ROTATION_SIGNER_CHANGED')
  signal.throwIfAborted()
  return { record: snapshot, signature }
}
