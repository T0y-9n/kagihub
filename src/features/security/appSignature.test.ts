import { createHash, createPublicKey, verify } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { signAppMessage } from './appSignature'

const requestId = '11111111-2222-4333-8444-555555555555'
const dek = () => new Uint8Array(32).map((_, index) => index + 1)
const input = (overrides: Partial<Parameters<typeof signAppMessage>[0]> = {}) => ({
  personalDek: dek(), appId: 'sample-app', requestId, message: '注文 42 を確定する', now: 1_800_000_000_000, ...overrides,
})

/** What an app does with the reply, written from the README and not from the signing code. */
function accepted(reply: { publicKey: string; signedAt: number; value: string }, appId: string, id: string, message: string) {
  const digest = createHash('sha256').update(message, 'utf8').digest('hex')
  const bytes = Buffer.from(`key-vault-app-signature-v1\n${appId}\n${id}\n${reply.signedAt}\n${digest}\n`, 'utf8')
  const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: reply.publicKey }, format: 'jwk' })
  return verify(null, bytes, key, Buffer.from(reply.value, 'base64url'))
}

describe('signAppMessage', () => {
  it('returns a signature the app can check with standard Ed25519', async () => {
    const reply = await signAppMessage(input())
    expect(Object.keys(reply).sort()).toEqual(['algorithm', 'messageSha256', 'publicKey', 'signedAt', 'value'])
    expect(reply.algorithm).toBe('Ed25519')
    expect(reply.signedAt).toBe(1_800_000_000_000)
    expect(reply.messageSha256).toBe(createHash('sha256').update('注文 42 を確定する').digest('hex'))
    expect(accepted(reply, 'sample-app', requestId, '注文 42 を確定する')).toBe(true)
    expect(accepted(reply, 'sample-app', requestId, '注文 43 を確定する')).toBe(false)
    expect(accepted(reply, 'other-app', requestId, '注文 42 を確定する')).toBe(false)
    expect(accepted(reply, 'sample-app', requestId.replace('1', '2'), '注文 42 を確定する')).toBe(false)
    expect(accepted({ ...reply, signedAt: reply.signedAt + 1 }, 'sample-app', requestId, '注文 42 を確定する')).toBe(false)
  })

  it('keeps one key per app and per vault', async () => {
    const first = await signAppMessage(input())
    expect((await signAppMessage(input({ message: '別の文', now: 1 }))).publicKey).toBe(first.publicKey)
    expect((await signAppMessage(input({ appId: 'other-app' }))).publicKey).not.toBe(first.publicKey)
    expect((await signAppMessage(input({ personalDek: dek().reverse() }))).publicKey).not.toBe(first.publicKey)
  })

  it('refuses a locked vault, even when the lock comes while signing', async () => {
    await expect(signAppMessage(input({ personalDek: new Uint8Array(32) }))).rejects.toThrow('APP_SIGNATURE_VAULT_LOCKED')
    const live = dek()
    const pending = signAppMessage(input({ personalDek: live }))
    live.fill(0)
    await expect(pending).rejects.toThrow('APP_SIGNATURE_VAULT_LOCKED')
  })

  it('refuses text or names that could change the signed layout', async () => {
    await expect(signAppMessage(input({ message: '見えない\u200b字' }))).rejects.toThrow('APP_SIGNATURE_REQUEST_INVALID')
    await expect(signAppMessage(input({ appId: 'sample\napp' }))).rejects.toThrow('APP_SIGNATURE_REQUEST_INVALID')
    await expect(signAppMessage(input({ requestId: 'x\ny' }))).rejects.toThrow('APP_SIGNATURE_REQUEST_INVALID')
  })
})
