import { invoke, isTauri } from '@tauri-apps/api/core'
import { projectVerifiedEd25519Raw32, signWithEnrolledDeviceKey, type PreparedDeviceSigner } from '../core/deviceSigningKey'
import { vaultRecipientKeyProofBytes, verifyVaultRecipientKeyProof, type VaultRecipientKeyClaim } from '../core/vaultRecipientKeyProof'
import { indexedDbDeviceLocalStore } from '../storage/deviceLocalStore'
import type { VaultSession } from '../storage/vaultPersistence'
import { ensureVaultRecipientPublicKey } from '../storage/vaultRecipientKey'
import { HttpEncryptedSyncTransport } from './syncClient'
import { readVaultSyncConfig } from './vaultSync'

export async function registerVaultRecipientKey(
  session: VaultSession,
  prepared: Pick<PreparedDeviceSigner, 'deviceId' | 'signingKeyId' | 'keyGeneration' | 'publicKeyBase64Url'>,
  signal: AbortSignal,
): Promise<void> {
  if (prepared.keyGeneration !== 1) return
  signal.throwIfAborted()
  const config = await readVaultSyncConfig(session)
  if (!config) return
  signal.throwIfAborted()
  const { organizationId } = session.identity
  const recipientPublicKey = isTauri()
    ? await invoke<string>('vault_recipient_public_key', { organizationId, deviceId: prepared.deviceId })
    : await ensureVaultRecipientPublicKey(organizationId, prepared.deviceId)
  signal.throwIfAborted()
  const claim: VaultRecipientKeyClaim = {
    organizationId: session.identity.organizationId,
    userId: session.identity.userId,
    deviceId: prepared.deviceId,
    signingKeyId: prepared.signingKeyId,
    signingGeneration: prepared.keyGeneration,
    recipientGeneration: 1,
    recipientPublicKey,
  }
  const signature = await signWithEnrolledDeviceKey(indexedDbDeviceLocalStore, session.personal.dek, claim.deviceId, generation => {
    if (generation !== claim.signingGeneration) throw new Error('VAULT_RECIPIENT_SIGNER_CHANGED')
    return vaultRecipientKeyProofBytes(claim)
  })
  if (!signature || !await verifyVaultRecipientKeyProof(claim, signature, projectVerifiedEd25519Raw32(prepared.publicKeyBase64Url))) {
    throw new Error('VAULT_RECIPIENT_SIGNER_CHANGED')
  }
  signal.throwIfAborted()
  await new HttpEncryptedSyncTransport(config.baseUrl).registerVaultRecipientKey(config.deviceToken, claim, signature, signal)
}
