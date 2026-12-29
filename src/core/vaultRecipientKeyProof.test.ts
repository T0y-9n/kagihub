import { describe, expect, it } from 'vitest'
import { toBase64Url, utf8 } from './encoding'
import { vaultRecipientKeyProofBytes, verifyVaultRecipientKeyProof } from './vaultRecipientKeyProof'

async function fixture() {
  const signer = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify'])
  const receiver = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
  const rawPublicKey = async (key: CryptoKey) => toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', key)))
  const claim = {
    organizationId: crypto.randomUUID(),
    userId: crypto.randomUUID(),
    deviceId: crypto.randomUUID(),
    signingKeyId: crypto.randomUUID(),
    signingGeneration: 2,
    recipientGeneration: 1,
    recipientPublicKey: await rawPublicKey(receiver.publicKey),
  }
  const signature = async (bytes: Uint8Array) =>
    toBase64Url(new Uint8Array(await crypto.subtle.sign('Ed25519', signer.privateKey, bytes as BufferSource)))
  const signingPublicKey = await rawPublicKey(signer.publicKey)
  return { claim, signature, signingPublicKey }
}

describe('vault recipient key registration proof', () => {
  it('binds the recipient and signer generations to the organization, user and device', async () => {
    const { claim, signature, signingPublicKey } = await fixture()
    const bytes = vaultRecipientKeyProofBytes(claim)
    expect(bytes).toEqual(utf8(JSON.stringify([
      'key-vault/vault-recipient-key/v1', claim.organizationId, claim.userId, claim.deviceId,
      claim.signingKeyId, 2, 1, claim.recipientPublicKey,
    ])))
    const proof = await signature(bytes)
    await expect(verifyVaultRecipientKeyProof(claim, proof, signingPublicKey)).resolves.toBe(true)
    const other = await fixture()
    for (const field of Object.keys(claim) as Array<keyof typeof claim>) {
      const changed = typeof claim[field] === 'number' ? 3 : other.claim[field]
      await expect(verifyVaultRecipientKeyProof({ ...claim, [field]: changed }, proof, signingPublicKey)).resolves.toBe(false)
    }
    await expect(verifyVaultRecipientKeyProof(claim, proof, other.signingPublicKey)).resolves.toBe(false)
  })

  it('rejects a different proof purpose and a signed invalid curve point', async () => {
    const { claim, signature, signingPublicKey } = await fixture()
    const oldPurpose = await signature(utf8(JSON.stringify([
      'key-vault/use-only-fill-key/v1', claim.organizationId, claim.userId, claim.deviceId,
      claim.signingKeyId, 2, 1, claim.recipientPublicKey,
    ])))
    await expect(verifyVaultRecipientKeyProof(claim, oldPurpose, signingPublicKey)).resolves.toBe(false)
    const invalid = { ...claim, recipientPublicKey: toBase64Url(Uint8Array.of(4, ...new Uint8Array(64))) }
    await expect(verifyVaultRecipientKeyProof(invalid, await signature(vaultRecipientKeyProofBytes(invalid)), signingPublicKey))
      .resolves.toBe(false)
  })
})
