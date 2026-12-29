import { describe, expect, it } from 'vitest'
import { generateFillKeyPair, openUseOnlyCapsule, sealUseOnlyCapsule } from '../src/fill-crypto.js'

const ids = {
  share_id: '11111111-1111-4111-8111-111111111111',
  entry_ref: '22222222-2222-4222-8222-222222222222',
  recipient_device_id: '33333333-3333-4333-8333-333333333333',
  device_fill_key_id: '44444444-4444-4444-8444-444444444444',
}

describe('use_only capsule crypto', () => {
  it('generates fixed-width keys that round-trip capsules across 2000 real pairs', () => {
    const origins = ['https://portal.example.test']
    const plaintext = { fields: [{ purpose: 'password' as const, value: 'temporary' }], macro_id: null }
    for (let index = 0; index < 2000; index += 1) {
      const recipient = generateFillKeyPair(ids.device_fill_key_id)
      expect(recipient.privateKey.length === 32).toBe(true)
      const capsule = sealUseOnlyCapsule({ ...ids, capsule_revision: 1, allowed_origins: origins, recipientPublicKey: recipient.publicKeyUncompressed, plaintext })
      expect(JSON.stringify(openUseOnlyCapsule(capsule, recipient.privateKey, origins)) === JSON.stringify(plaintext)).toBe(true)
      recipient.privateKey.fill(0)
    }
  })
  it('round-trips username and password inside process memory and binds AAD origins', () => {
    const recipient = generateFillKeyPair(ids.device_fill_key_id)
    const origins = ['https://portal.example.test']
    const capsule = sealUseOnlyCapsule({
      ...ids,
      capsule_revision: 1,
      allowed_origins: origins,
      recipientPublicKey: recipient.publicKeyUncompressed,
      plaintext: { fields: [{ purpose: 'username', value: 'alice' }, { purpose: 'password', value: 's3cret' }], macro_id: null },
    })
    expect(capsule.algorithm).toBe('ECDH-P256+HKDF-SHA256+AES-256-GCM')
    expect(JSON.stringify(capsule)).not.toMatch(/alice|s3cret/u)
    const opened = openUseOnlyCapsule(capsule, recipient.privateKey, origins)
    expect(opened.fields).toEqual([
      { purpose: 'username', value: 'alice' },
      { purpose: 'password', value: 's3cret' },
    ])
    expect(() => openUseOnlyCapsule(capsule, recipient.privateKey, ['https://other.example.test'])).toThrow(/INVALID_CAPSULE/u)
  })
})
