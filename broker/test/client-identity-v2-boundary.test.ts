// Failing tests written after an independent probe (18 of 49 checks failed). All six problems were real.
//
// Only the permission boundary is measured here. The first tests (client-identity-v2.test.ts) measure the
// signature itself, so these are in a separate file.
import { describe, expect, test } from 'vitest'
import { generateKeyPairSync, sign as cryptoSign } from 'node:crypto'

import {
  ClientRegistryV2,
  assertVerified,
  canonicalSigningBytes,
  keyIdFor,
  v1MayUse,
  type ClientIdentityV2,
  type SignedRequestInput,
} from '../src/client-identity-v2.js'

const REALM = '3f2504e0-4f89-41d3-9a0c-0305e82c3301'
const CLIENT = '9c858901-8a57-4791-81fe-4c455b099bc9'
const OTHER_CLIENT = '7d1f0a52-3b8c-4e61-9f02-1a2b3c4d5e6f'
const ACTOR = '2b1c7a44-6d3e-4f92-8a11-77c0de5b4e10'
const OTHER_ACTOR = '11111111-2222-4333-8444-555555555555'
const NIL_UUID = '00000000-0000-0000-0000-000000000000'
const BOOT = 'YmMtYm9vdC1pZC0wMDAwMDA'
const NOW = 1_700_000_005_000

function newKey(purpose: 'authentication' | 'audit-signing') {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519')
  const jwk = publicKey.export({ format: 'jwk' }) as { x: string }
  return {
    privateKey,
    descriptor: { key_id: keyIdFor(jwk.x), algorithm: 'ed25519' as const, public_key_b64: jwk.x, purpose },
  }
}

function identity(overrides: Partial<ClientIdentityV2> = {}): ClientIdentityV2 {
  return {
    schema_version: 2,
    realm_id: REALM,
    client_id: CLIENT,
    external_client_id: 'fax-desktop',
    registration_ref: 'cmVnLXJlZi0wMDAwMDAwMDAwMDAwMDAwMDAw',
    client_kind: 'paired-app',
    key_generation: 1,
    authentication_key: newKey('authentication').descriptor,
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

function signFor(key: ReturnType<typeof newKey>, input: SignedRequestInput): string {
  return cryptoSign(null, canonicalSigningBytes('authentication', input), key.privateKey).toString('base64url')
}

describe('★差戻し (1) — 入口の runtime 検証と、後から書き換えられない保存', () => {
  test('知らない欄を持つ record は登録できない', () => {
    const registry = new ClientRegistryV2(BOOT)
    const bad = { ...identity(), surprise: 'unknown field' } as unknown as ClientIdentityV2
    expect(() => registry.register(bad)).toThrowError(/UNKNOWN_FIELD/u)
  })

  test('★秘密の材料らしき欄は、名前だけで拒否する', () => {
    const key = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    const leaky = identity({
      authentication_key: { ...key.descriptor, d: 'c2VjcmV0' } as never,
    }) as unknown as ClientIdentityV2
    expect(() => registry.register(leaky)).toThrowError(/UNKNOWN_FIELD|SECRET_FIELD/u)
  })

  test('★登録に渡した object を後から書き換えても、台帳は動かない', () => {
    const registry = new ClientRegistryV2(BOOT)
    const record = identity()
    registry.register(record)
    record.key_generation = 99
    record.authentication_key.key_id = 'x'.repeat(43)
    expect(registry.exportForLedger()[0]?.key_generation).toBe(1)
    expect(registry.exportForLedger()[0]?.authentication_key.key_id).not.toBe('x'.repeat(43))
  })

  test('★書き出した object を書き換えても、台帳は動かない', () => {
    const registry = new ClientRegistryV2(BOOT)
    registry.register(identity())
    const dumped = registry.exportForLedger()
    dumped[0]!.authentication_key.public_key_b64 = 'y'.repeat(43)
    expect(registry.exportForLedger()[0]?.authentication_key.public_key_b64).not.toBe('y'.repeat(43))
  })

  test('realm_id が nil UUID の record は登録できない', () => {
    const registry = new ClientRegistryV2(BOOT)
    expect(() => registry.register(identity({ realm_id: NIL_UUID }))).toThrowError(/NIL_UUID|BAD_UUID/u)
  })
})

describe('★差戻し (2) — 署名された actor と、登録された actor の照合', () => {
  test('署名した actor_id が台帳と違えば通らない', () => {
    const key = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    registry.register(identity({ authentication_key: key.descriptor, actor_id: ACTOR }))
    const input = requestInput({ actorId: OTHER_ACTOR })
    expect(registry.verify(input, signFor(key, input), NOW)).toEqual({ ok: false, reason: 'ACTOR_MISMATCH' })
  })

  test('★有無まで一致していなければ通らない (台帳に在り、署名に無い)', () => {
    const key = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    registry.register(identity({ authentication_key: key.descriptor, actor_id: ACTOR }))
    const input = requestInput()
    expect(registry.verify(input, signFor(key, input), NOW)).toEqual({ ok: false, reason: 'ACTOR_MISMATCH' })
  })

  test('★有無まで一致していなければ通らない (台帳に無く、署名に在り)', () => {
    const key = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    registry.register(identity({ authentication_key: key.descriptor }))
    const input = requestInput({ actorId: ACTOR })
    expect(registry.verify(input, signFor(key, input), NOW)).toEqual({ ok: false, reason: 'ACTOR_MISMATCH' })
  })
})

describe('★差戻し (3) — 再登録で失効が解けない', () => {
  test('★取り消した client を登録し直しても、失効は解けない', () => {
    const key = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    registry.register(identity({ authentication_key: key.descriptor }))
    registry.revoke(CLIENT, NOW)

    expect(() => registry.register(identity({ authentication_key: key.descriptor }))).toThrowError(/CONFLICT/u)
    const input = requestInput()
    expect(registry.verify(input, signFor(key, input), NOW)).toEqual({ ok: false, reason: 'REVOKED' })
  })

  test('★世代を巻き戻す再登録は拒否する', () => {
    const key = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    registry.register(identity({ authentication_key: key.descriptor, key_generation: 5 }))

    expect(() => registry.register(identity({ authentication_key: key.descriptor, key_generation: 2 })))
      .toThrowError(/CONFLICT/u)
    expect(registry.exportForLedger()[0]?.key_generation).toBe(5)
  })

  test('中身を差し替える再登録は拒否する', () => {
    const key = newKey('authentication')
    const other = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    registry.register(identity({ authentication_key: key.descriptor }))

    expect(() => registry.register(identity({ authentication_key: other.descriptor }))).toThrowError(/CONFLICT/u)
  })

  test('完全に同じ内容の再送だけは、そのまま受ける (冪等)', () => {
    const key = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    const record = identity({ authentication_key: key.descriptor })
    registry.register(record)
    expect(() => registry.register(identity({ authentication_key: key.descriptor }))).not.toThrow()
    expect(registry.exportForLedger()).toHaveLength(1)
  })

  test('★同じ公開鍵を別の client へ登録できない', () => {
    const key = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    registry.register(identity({ authentication_key: key.descriptor }))

    expect(() =>
      registry.register(
        identity({ authentication_key: key.descriptor, client_id: OTHER_CLIENT, external_client_id: 'other-app' }),
      ),
    ).toThrowError(/KEY_ALREADY_BOUND/u)
  })
})

describe('★差戻し (4) — 期限の境界', () => {
  test('expires_at と now がちょうど同じなら、もう通らない', () => {
    const key = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    registry.register(identity({ authentication_key: key.descriptor }))
    const input = requestInput()
    expect(registry.verify(input, signFor(key, input), input.expiresAt)).toEqual({ ok: false, reason: 'EXPIRED' })
  })
})

describe('★差戻し (5) — 発行済みの文脈も、使うたびに今の台帳と突き合わせる', () => {
  function issued() {
    const key = newKey('authentication')
    const registry = new ClientRegistryV2(BOOT)
    registry.register(identity({ authentication_key: key.descriptor }))
    const input = requestInput()
    const result = registry.verify(input, signFor(key, input), NOW)
    if (!result.ok) throw new Error(`setup failed: ${result.reason}`)
    return { registry, context: result.context }
  }

  test('★発行した後に取り消されたら、その文脈はもう使えない', () => {
    const { registry, context } = issued()
    expect(() => assertVerified(context)).not.toThrow()
    registry.revoke(CLIENT, NOW)
    expect(() => assertVerified(context)).toThrowError(/CONTEXT_STALE/u)
  })

  test('★発行した後に施錠されたら、その文脈はもう使えない', () => {
    const { registry, context } = issued()
    registry.setLocked(CLIENT, true)
    expect(() => assertVerified(context)).toThrowError(/CONTEXT_STALE/u)
  })

  test('★発行した後に世代が進んだら、その文脈はもう使えない', () => {
    const { registry, context } = issued()
    registry.bumpGeneration(CLIENT)
    expect(() => assertVerified(context)).toThrowError(/CONTEXT_STALE/u)
  })
})

describe('★差戻し (6) — v1 の能力表は fail-closed', () => {
  test('知らない能力は、許さない側に倒す', () => {
    expect(v1MayUse('commander-root-grant')).toBe(false)
    expect(v1MayUse('something-nobody-listed')).toBe(false)
    expect(v1MayUse('')).toBe(false)
  })

  test('明示的に許した能力だけが true になる', () => {
    expect(v1MayUse('read-request-status')).toBe(true)
  })
})
