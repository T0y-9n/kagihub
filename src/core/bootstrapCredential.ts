export interface BootstrapCredentialReplacement {
  organizationId: string
  userId: string
  deviceId: string
  signingKeyId: string
  signingGeneration: number
  operationId: string
  previousTokenHash: string
  replacementTokenHash: string
  expiresAt: number
}

export function bootstrapCredentialReplacementBytes(claim: BootstrapCredentialReplacement): Uint8Array {
  return new TextEncoder().encode(JSON.stringify([
    'key-vault/bootstrap-credential-replacement/v1',
    claim.organizationId, claim.userId, claim.deviceId, claim.signingKeyId, claim.signingGeneration,
    claim.operationId, claim.previousTokenHash, claim.replacementTokenHash, claim.expiresAt,
  ]))
}
