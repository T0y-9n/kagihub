import { describe, expect, it } from 'vitest'
import { toBase64Url, utf8 } from './encoding'
import { selectTrustedRecipientFillKeys } from './useOnlyRecipientTrust'

async function enrollment() {
  const organizationId = crypto.randomUUID()
  const userId = crypto.randomUUID()
  const signer = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify'])
  const fillKey = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
  const candidate = {
    device_id: crypto.randomUUID(),
    device_fill_key_id: crypto.randomUUID(),
    key_generation: 2,
    public_key_base64url: toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', fillKey.publicKey))),
  }
  const signed = utf8(JSON.stringify(['key-vault/use-only-fill-key/v1', organizationId, userId,
    candidate.device_id, candidate.device_fill_key_id, candidate.key_generation, candidate.public_key_base64url]))
  const proof = { ...candidate, signature: toBase64Url(new Uint8Array(await crypto.subtle.sign('Ed25519', signer.privateKey, signed as BufferSource))) }
  const trusted = {
    organizationId, userId, deviceId: candidate.device_id, minimumFillKeyGeneration: 2, revoked: false,
    signingPublicKey: toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', signer.publicKey))),
  }
  return { organizationId, userId, candidate, proof, trusted }
}

describe('使うだけ共有の受取鍵の照合', () => {
  it('照合済み端末の署名が通った鍵を一度だけ採用する', async () => {
    const { organizationId, userId, candidate, proof, trusted } = await enrollment()
    await expect(selectTrustedRecipientFillKeys({ organizationId, userId, candidates: [proof, proof], trustedDevices: [trusted] }))
      .resolves.toEqual([candidate])
  })

  it('登録待ち、署名なし、対象の違い、古い世代、取消し済みの鍵を保留する', async () => {
    const { organizationId, userId, candidate, proof, trusted } = await enrollment()
    const request = { organizationId, userId, candidates: [proof], trustedDevices: [trusted] }
    for (const pending of [
      { ...request, trustedDevices: [] },
      { ...request, candidates: [candidate] },
      { ...request, userId: crypto.randomUUID() },
      { ...request, organizationId: crypto.randomUUID() },
      { ...request, trustedDevices: [{ ...trusted, minimumFillKeyGeneration: 3 }] },
      { ...request, trustedDevices: [{ ...trusted, revoked: true }] },
    ]) {
      await expect(selectTrustedRecipientFillKeys(pending)).resolves.toEqual([])
    }
  })
})
