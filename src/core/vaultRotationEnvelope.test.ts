import { describe, expect, it } from 'vitest'
import { generatePairingKeyPair } from './pairing'
import { openVaultRotationEnvelope, sealVaultRotationEnvelope } from './vaultRotationEnvelope'

describe('vault rotation envelope', () => {
  it('authenticates the destination, revision, sender and ciphertext', async () => {
    const recipient = await generatePairingKeyPair()
    const context = {
      organizationId: crypto.randomUUID(),
      spaceId: crypto.randomUUID(),
      revision: 8,
      userId: crypto.randomUUID(),
      deviceId: crypto.randomUUID(),
      recipientGeneration: 2,
    }
    const dek = crypto.getRandomValues(new Uint8Array(32))
    const envelope = await sealVaultRotationEnvelope(dek, context, recipient.publicKey)
    await expect(openVaultRotationEnvelope(envelope, context, recipient)).resolves.toEqual(dek)
    const other = await generatePairingKeyPair()
    for (const field of ['organizationId', 'spaceId', 'userId', 'deviceId'] as const) {
      await expect(openVaultRotationEnvelope(envelope, { ...context, [field]: crypto.randomUUID() }, recipient))
        .rejects.toThrow()
    }
    for (const change of [{ revision: 7 }, { recipientGeneration: 1 }]) {
      await expect(openVaultRotationEnvelope(envelope, { ...context, ...change }, recipient)).rejects.toThrow()
    }
    await expect(openVaultRotationEnvelope(envelope, context, other)).rejects.toThrow()
    await expect(openVaultRotationEnvelope({ ...envelope, senderPublicKey: other.publicKey }, context, recipient))
      .rejects.toThrow()
    await expect(openVaultRotationEnvelope({ ...envelope, ciphertext: 'A'.repeat(64) }, context, recipient))
      .rejects.toThrow()
  })
})
