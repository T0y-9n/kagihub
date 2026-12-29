import { describe, expect, it } from 'vitest'
import { generateFillKeyPair, openUseOnlyCapsule, type UseOnlyCapsuleFields } from '../../broker/src/fill-crypto'
import { sealUseOnlyCapsuleWeb, fromB64url } from './useOnlyCapsule'

const ids = {
  share_id: '11111111-1111-4111-8111-111111111111',
  entry_ref: '22222222-2222-4222-8222-222222222222',
  recipient_device_id: '33333333-3333-4333-8333-333333333333',
  device_fill_key_id: '44444444-4444-4444-8444-444444444444',
}

describe('use_only WebCrypto to Native capsule', () => {
  it('opens a browser-sealed capsule with the Node host key', async () => {
    const recipient = generateFillKeyPair(ids.device_fill_key_id)
    const origins = ['https://portal.example.test']
    const sealed = await sealUseOnlyCapsuleWeb({
      ...ids,
      capsule_revision: 1,
      allowed_origins: origins,
      recipientPublicKey: new Uint8Array(recipient.publicKeyUncompressed),
      plaintext: { fields: [{ purpose: 'username', value: 'alice' }, { purpose: 'password', value: 's3cret' }], macro_id: null },
    })
    expect(JSON.stringify(sealed)).not.toMatch(/alice|s3cret/u)
    const opened = openUseOnlyCapsule(sealed as unknown as UseOnlyCapsuleFields, recipient.privateKey, origins)
    expect(opened.fields).toEqual([
      { purpose: 'username', value: 'alice' },
      { purpose: 'password', value: 's3cret' },
    ])
    expect(fromB64url(String(sealed.sender_public_key)).length).toBe(65)
  })
  // 2026-12-04 19:3x: the desktop seals the whole unlocked vault for the extension in one capsule.
  // With the user's real vault the ciphertext passed ~200 KB and spreading it into
  // String.fromCharCode threw RangeError, so the desktop never answered the extension.
  it("seals a capsule larger than the engine's argument limit", async () => {
    const recipient = generateFillKeyPair(ids.device_fill_key_id)
    const big = "x".repeat(1_000_000)
    const sealed = await sealUseOnlyCapsuleWeb({
      ...ids, capsule_revision: 1, allowed_origins: [],
      recipientPublicKey: new Uint8Array(recipient.publicKeyUncompressed),
      plaintext: { fields: [{ purpose: "password", label: "vault-session-v1", value: big }], macro_id: null },
    })
    const opened = openUseOnlyCapsule(sealed as unknown as UseOnlyCapsuleFields, recipient.privateKey, [])
    expect(opened.fields[0].value.length).toBe(1_000_000)
  })
})
