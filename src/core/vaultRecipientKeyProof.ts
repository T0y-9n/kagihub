import { fromBase64Url, toBase64Url, utf8 } from './encoding'
import { isIdentityUuid } from './identityUuid'
import { verifyUseOnlyDeviceSignature as verifyDeviceSignature } from './useOnlyRecipientTrust'

export interface VaultRecipientKeyClaim {
  organizationId: string
  userId: string
  deviceId: string
  signingKeyId: string
  signingGeneration: number
  recipientGeneration: number
  recipientPublicKey: string
}

export function vaultRecipientKeyProofBytes(claim: VaultRecipientKeyClaim): Uint8Array {
  return utf8(JSON.stringify([
    'key-vault/vault-recipient-key/v1',
    claim.organizationId, claim.userId, claim.deviceId, claim.signingKeyId,
    claim.signingGeneration, claim.recipientGeneration, claim.recipientPublicKey,
  ]))
}

export async function verifyVaultRecipientKeyProof(
  claim: VaultRecipientKeyClaim,
  signature: unknown,
  trustedSigningPublicKey: string,
): Promise<boolean> {
  if (!isIdentityUuid(claim.organizationId) || !isIdentityUuid(claim.userId) ||
      !isIdentityUuid(claim.deviceId) || !isIdentityUuid(claim.signingKeyId) ||
      !Number.isSafeInteger(claim.signingGeneration) || claim.signingGeneration < 1 ||
      !Number.isSafeInteger(claim.recipientGeneration) || claim.recipientGeneration < 1 ||
      typeof claim.recipientPublicKey !== 'string' || claim.recipientPublicKey.length !== 87) return false
  try {
    const point = fromBase64Url(claim.recipientPublicKey)
    if (point.length !== 65 || point[0] !== 4 || toBase64Url(point) !== claim.recipientPublicKey) return false
    if (!await verifyDeviceSignature(trustedSigningPublicKey, vaultRecipientKeyProofBytes(claim), signature)) return false
    await crypto.subtle.importKey('raw', point as BufferSource, { name: 'ECDH', namedCurve: 'P-256' }, false, [])
    return true
  } catch {
    return false
  }
}
