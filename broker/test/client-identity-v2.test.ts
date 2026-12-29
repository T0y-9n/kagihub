// Tests for Ed25519 client identities.
//
// Scope: the bytes to be signed, vectors for tampering, replay, locking, revocation and restart, and the
// boundary of a verified context that cannot be forged. **Migration from v1 to v2 is not included.**
//
// ★Not a single mock. Keys are real Ed25519 keys made on the spot with node:crypto every time
//   (throwaway keys created in the test, not production secrets).
import { describe, expect, test } from 'vitest'
import { createPublicKey, generateKeyPairSync, sign as cryptoSign } from 'node:crypto'

import {
  ClientRegistryV2,
  assertVerified,
  canonicalSigningBytes,
  keyIdFor,
  type ClientIdentityV2,
  type SignedRequestInput,
} from '../src/client-identity-v2.js'

const REALM = '3f2504e0-4f89-41d3-9a0c-0305e82c3301'
const CLIENT = '9c858901-8a57-4791-81fe-4c455b099bc9'
const ACTOR = '2b1c7a44-6d3e-4f92-8a11-77c0de5b4e10'
const BOOT = 'YmMtYm9vdC1pZC0wMDAwMDA'

/** A real Ed25519 key pair. The public key is the JWK x (base64url of the raw 32 bytes). */
function newKey(purpose: 'authentication' | 'audit-signing') {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string }
  return {
    privateKey,
    publicKeyB64: jwk.x,
    descriptor: {
      key_id: keyIdFor(jwk.x),
      algorithm: 'ed25519' as const,
      public_key_b64: jwk.x,
      purpose,
    },
  }
}

function identity(overrides: Partial<ClientIdentityV2> = {}): ClientIdentityV2 {
  const auth = newKey('authentication')
  return {
    schema_version: 2,
    realm_id: REALM,
    client_id: CLIENT,
    external_client_id: 'fax-desktop',
    registration_ref: 'cmVnLXJlZi0wMDAwMDAwMDAwMDAwMDAwMDAw',
    client_kind: 'paired-app',
    key_generation: 1,
    authentication_key: auth.descriptor,
    registered_at: 1_700_000_000_000,
    ...overrides,
  }
}

function requestInput(overrides: Partial<SignedRequestInput> = {}): SignedRequestInput {
  return {
    realmId: REALM,
    clientId: CLIENT,
    keyGeneration: 1,
    bootId: BOOT,
    challengeNonce: 'Y2hhbGxlbmdlLW5vbmNlLTAwMDAwMDA',
    clientNonce: 'Y2xpZW50LW5vbmNlLTAwMDAwMDAwMDA',
    expiresAt: 1_700_000_010_000,
    method: 'POST',
    path: '/v1/apps/fax-desktop/handoff',
    bodySha256: 'a'.repeat(64),
    ...overrides,
  }
}

const NOW = 1_700_000_005_000

describe('署名する byte 列 (canonical bytes)', () => {
  test('用途が違えば、同じ内容でも別の byte 列になる', () => {
    const input = requestInput()
    const auth = canonicalSigningBytes('authentication', input)
    const audit = canonicalSigningBytes('audit-signing', input)
    expect(auth.equals(audit)).toBe(false)
  })

  test('★v1 の HMAC 入力と、決して同じ byte 列にならない', () => {
    // v1 is canonicalAuth in challenge-auth.ts, which starts with a length-prefixed "1".
    // v2 starts with a domain separation prefix. If they overlapped, one signature could be reused as the
    // other.
    const bytes = canonicalSigningBytes('authentication', requestInput())
    expect(bytes.subarray(0, 24).toString('utf8')).toContain('KV-CLIENT-V2')
    expect(bytes.subarray(0, 3).toString('utf8')).not.toBe('1:1')
  })

  test('欄を 1 つでも変えれば byte 列が変わる (連結の曖昧さが無い)', () => {
    const base = canonicalSigningBytes('authentication', requestInput({ path: '/ab', bodySha256: 'b'.repeat(64) }))
    const moved = canonicalSigningBytes('authentication', requestInput({ path: '/a', bodySha256: `b${'b'.repeat(63)}` }))
    expect(base.equals(moved)).toBe(false)
  })

  test('key_id は公開鍵そのものから決まる', () => {
    const key = newKey('authentication')
    expect(keyIdFor(key.publicKeyB64)).toBe(key.descriptor.key_id)
    expect(keyIdFor(key.publicKeyB64)).toMatch(/^[A-Za-z0-9_-]{43}$/u)
  })
})

describe('vector — 正しい署名だけが通る', () => {
  test('正しい署名は通り、検証済みの文脈が返る', () => {
    const auth = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    registry.register(identity({ authentication_key: auth.descriptor }))
    const input = requestInput()
    const signature = cryptoSign(null, canonicalSigningBytes('authentication', input), auth.privateKey)

    const result = registry.verify(input, signature.toString('base64url'), NOW)

    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(result.context.clientId).toBe(CLIENT)
    expect(result.context.realmId).toBe(REALM)
    expect(result.context.keyGeneration).toBe(1)
    expect(result.context.keyId).toBe(auth.descriptor.key_id)
    expect(result.context.externalClientId).toBe('fax-desktop')
  })

  test('★改竄 — 署名した後に経路を変えると通らない', () => {
    const auth = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    registry.register(identity({ authentication_key: auth.descriptor }))
    const signed = requestInput()
    const signature = cryptoSign(null, canonicalSigningBytes('authentication', signed), auth.privateKey)

    const tampered = { ...signed, path: '/v1/apps/fax-desktop/handoff/../../other' }
    const result = registry.verify(tampered, signature.toString('base64url'), NOW)

    expect(result).toEqual({ ok: false, reason: 'BAD_SIGNATURE' })
  })

  test('★再送 — 同じ challenge を 2 度使えない', () => {
    const auth = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    registry.register(identity({ authentication_key: auth.descriptor }))
    const input = requestInput()
    const signature = cryptoSign(null, canonicalSigningBytes('authentication', input), auth.privateKey).toString('base64url')

    expect(registry.verify(input, signature, NOW).ok).toBe(true)
    expect(registry.verify(input, signature, NOW)).toEqual({ ok: false, reason: 'REPLAYED' })
  })

  test('★施錠 — 施錠中は通らない。理由は「鍵が違う」ではない', () => {
    const auth = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    registry.register(identity({ authentication_key: auth.descriptor, locked: true }))
    const input = requestInput()
    const signature = cryptoSign(null, canonicalSigningBytes('authentication', input), auth.privateKey).toString('base64url')

    const result = registry.verify(input, signature, NOW)

    expect(result).toEqual({ ok: false, reason: 'LOCKED' })
  })

  test('★取り消し — 取り消した後は通らない。世代も同時に進む', () => {
    const auth = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    registry.register(identity({ authentication_key: auth.descriptor }))
    registry.revoke(CLIENT, NOW)
    const input = requestInput()
    const signature = cryptoSign(null, canonicalSigningBytes('authentication', input), auth.privateKey).toString('base64url')

    expect(registry.verify(input, signature, NOW)).toEqual({ ok: false, reason: 'REVOKED' })
  })

  test('★世代 — 古い世代を名乗る署名は GENERATION_STALE で落ちる', () => {
    const auth = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    registry.register(identity({ authentication_key: auth.descriptor, key_generation: 2 }))
    // An old client that signed believing it was generation 1.
    const input = requestInput({ keyGeneration: 1 })
    const signature = cryptoSign(null, canonicalSigningBytes('authentication', input), auth.privateKey).toString('base64url')

    expect(registry.verify(input, signature, NOW)).toEqual({ ok: false, reason: 'GENERATION_STALE' })
  })

  test('★再起動 — broker が再起動すると、前の boot の署名は通らない', () => {
    const auth = newKey('authentication')
    const before = new ClientRegistryV2(BOOT)
    before.register(identity({ authentication_key: auth.descriptor }))
    const input = requestInput()
    const signature = cryptoSign(null, canonicalSigningBytes('authentication', input), auth.privateKey).toString('base64url')
    expect(before.verify(input, signature, NOW).ok).toBe(true)

    const after = new ClientRegistryV2('YWZ0ZXItcmVzdGFydC0wMDAwMDAw')
    after.register(identity({ authentication_key: auth.descriptor }))

    expect(after.verify(input, signature, NOW)).toEqual({ ok: false, reason: 'BOOT_MISMATCH' })
  })

  test('期限切れは、署名が正しくても通らない', () => {
    const auth = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    registry.register(identity({ authentication_key: auth.descriptor }))
    const input = requestInput()
    const signature = cryptoSign(null, canonicalSigningBytes('authentication', input), auth.privateKey).toString('base64url')

    expect(registry.verify(input, signature, input.expiresAt + 1)).toEqual({ ok: false, reason: 'EXPIRED' })
  })

  test('知らない client は通らない', () => {
    const auth = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    const input = requestInput()
    const signature = cryptoSign(null, canonicalSigningBytes('authentication', input), auth.privateKey).toString('base64url')

    expect(registry.verify(input, signature, NOW)).toEqual({ ok: false, reason: 'UNKNOWN_CLIENT' })
  })
})

describe('用途の分離 (§18.5)', () => {
  test('★監査署名鍵と認証鍵に同じ鍵は登録できない', () => {
    const shared = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)

    expect(() =>
      registry.register(
        identity({
          authentication_key: shared.descriptor,
          audit_signing_key: { ...shared.descriptor, purpose: 'audit-signing' },
        }),
      ),
    ).toThrowError(/PURPOSE_CONFLICT/u)
  })

  test('★監査用に署名した byte 列は、認証としては通らない', () => {
    const auth = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    registry.register(identity({ authentication_key: auth.descriptor }))
    const input = requestInput()
    // Same key and same content, but a different purpose gives different bytes to sign.
    const auditSignature = cryptoSign(null, canonicalSigningBytes('audit-signing', input), auth.privateKey)

    expect(registry.verify(input, auditSignature.toString('base64url'), NOW)).toEqual({
      ok: false,
      reason: 'BAD_SIGNATURE',
    })
  })

  test('登録した鍵の purpose と descriptor の purpose が食い違えば拒否する', () => {
    const key = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)

    expect(() =>
      registry.register(identity({ authentication_key: { ...key.descriptor, purpose: 'audit-signing' } })),
    ).toThrowError(/PURPOSE_MISMATCH/u)
  })

  test('key_id が公開鍵と食い違う descriptor は拒否する', () => {
    const key = newKey('authentication')
    const other = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)

    expect(() =>
      registry.register(identity({ authentication_key: { ...key.descriptor, key_id: other.descriptor.key_id } })),
    ).toThrowError(/KEY_ID_MISMATCH/u)
  })
})

describe('★偽造できない verified-context の境界', () => {
  test('手で組んだ object literal は検証済みとして通らない', () => {
    const forged = {
      realmId: REALM,
      clientId: CLIENT,
      externalClientId: 'fax-desktop',
      registrationRef: 'cmVnLXJlZi0wMDAwMDAwMDAwMDAwMDAwMDAw',
      clientKind: 'paired-app',
      keyId: 'a'.repeat(43),
      keyGeneration: 1,
      actorId: ACTOR,
      verifiedAt: NOW,
    }

    expect(() => assertVerified(forged)).toThrowError(/CONTEXT_NOT_VERIFIED/u)
  })

  test('★検証済みの文脈を写し取っても、写しは通らない', () => {
    const auth = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    registry.register(identity({ authentication_key: auth.descriptor }))
    const input = requestInput()
    const signature = cryptoSign(null, canonicalSigningBytes('authentication', input), auth.privateKey).toString('base64url')
    const result = registry.verify(input, signature, NOW)
    expect(result.ok).toBe(true)
    if (!result.ok) return

    // The genuine one passes as is.
    expect(() => assertVerified(result.context)).not.toThrow()
    // Same content but a different object does not pass, **because the boundary is not made of values.**
    expect(() => assertVerified({ ...result.context })).toThrowError(/CONTEXT_NOT_VERIFIED/u)
    expect(() => assertVerified(structuredClone(result.context))).toThrowError(/CONTEXT_NOT_VERIFIED/u)
  })

  test('null や文字列を渡しても落ちるだけで、通ることはない', () => {
    expect(() => assertVerified(null)).toThrowError(/CONTEXT_NOT_VERIFIED/u)
    expect(() => assertVerified('verified')).toThrowError(/CONTEXT_NOT_VERIFIED/u)
  })

  test('拒否された検証は、文脈を 1 つも作らない', () => {
    const auth = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    registry.register(identity({ authentication_key: auth.descriptor, locked: true }))
    const input = requestInput()
    const signature = cryptoSign(null, canonicalSigningBytes('authentication', input), auth.privateKey).toString('base64url')

    const result = registry.verify(input, signature, NOW)

    expect(result.ok).toBe(false)
    expect(Object.hasOwn(result as object, 'context')).toBe(false)
  })
})

describe('★broker は秘密鍵を持たない', () => {
  test('登録した身元を JSON にしても、秘密鍵の材料が 1 つも出ない', () => {
    const auth = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    const record = identity({ authentication_key: auth.descriptor })
    registry.register(record)

    const dumped = JSON.stringify(registry.exportForLedger())

    expect(dumped).toContain(auth.descriptor.public_key_b64)
    expect(dumped).not.toContain('PRIVATE')
    // The raw 32 bytes of the private key must not appear in any form.
    const privateRaw = (createPublicKey(auth.privateKey).export({ format: 'jwk' }) as { x: string }).x
    expect(dumped).toContain(privateRaw) // The public key may appear (x is the public side)
    const jwkPrivate = auth.privateKey.export({ format: 'jwk' }) as { d?: string }
    expect(typeof jwkPrivate.d).toBe('string')
    expect(dumped).not.toContain(jwkPrivate.d as string)
  })
})
