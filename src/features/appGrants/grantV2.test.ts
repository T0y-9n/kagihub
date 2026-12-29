/**
 * Shape and checks of Grant v2. **Nothing is saved at this stage**, so only the decisions are tested.
 *
 * The policy JSON is read from the real file (the bundled `grantPolicy.v1.json`),
 * with no substitute configuration layer.
 */
import { describe, expect, it } from 'vitest'
import policy from './grantPolicy.v1.json'
import {
  decideIssue,
  isRfc3339Instant,
  readGrantPolicy,
  readLegacyTerminal,
  subjectIsComplete,
  type GrantSubject,
} from './grantV2'

function registeredClient(overrides: Partial<Record<string, unknown>> = {}): GrantSubject {
  return {
    kind: 'registered_client',
    clientId: '3f2a1c8e-5b47-4d90-9c21-7e6f0a8b4d12',
    keyId: 'key-1',
    keyGeneration: 3,
    registrationRef: 'reg-1',
    realm: 'shared',
    intentId: 'intent-1',
    purpose: 'site_login',
    ...overrides,
  } as GrantSubject
}

function nativeApp(overrides: Partial<Record<string, unknown>> = {}): GrantSubject {
  return {
    kind: 'executable',
    binaryPath: 'C:/apps/mail-thunder.exe',
    binarySha256: 'a'.repeat(64),
    realm: 'shared',
    intentId: 'intent-1',
    purpose: 'mail_account',
    ...overrides,
  } as GrantSubject
}

describe('身元は相手によって示し方が違う', () => {
  /**
 * **Does not break existing native app identities.** Peers identified by their executable stay as they
 * are.
 */
  it('実行ファイルで示す形が、そのまま通る', () => {
    expect(subjectIsComplete(nativeApp())).toBe(true)
    expect(subjectIsComplete(nativeApp({ binarySha256: '' }))).toBe(false)
    expect(subjectIsComplete(nativeApp({ binaryPath: '   ' }))).toBe(false)
    // A fingerprint is exactly 64 lowercase hex digits. Too short, uppercase or non-hex is rejected.
    expect(subjectIsComplete(nativeApp({ binarySha256: 'a'.repeat(63) }))).toBe(false)
    expect(subjectIsComplete(nativeApp({ binarySha256: 'a'.repeat(65) }))).toBe(false)
    expect(subjectIsComplete(nativeApp({ binarySha256: 'A'.repeat(64) }))).toBe(false)
    expect(subjectIsComplete(nativeApp({ binarySha256: 'g'.repeat(64) }))).toBe(false)
  })

  /** Code:Rei's executable cannot be pinned, so it is identified by registration and key epoch. */
  it('登録で示す形は、鍵世代まで揃って初めて通る', () => {
    expect(subjectIsComplete(registeredClient())).toBe(true)
    expect(subjectIsComplete(registeredClient({ registrationRef: '' }))).toBe(false)
    expect(subjectIsComplete(registeredClient({ keyId: '' }))).toBe(false)
    expect(subjectIsComplete(registeredClient({ keyGeneration: -1 }))).toBe(false)
    expect(subjectIsComplete(registeredClient({ keyGeneration: 1.5 }))).toBe(false)
    // Epochs start at 1. 0 means "not registered yet", not registered.
    expect(subjectIsComplete(registeredClient({ keyGeneration: 0 }))).toBe(false)
    expect(subjectIsComplete(registeredClient({ keyGeneration: 1 }))).toBe(true)
  })

  /**
   * clientId is matched against the client_id of a signed registration,
   * so it is not the same thing as the existing appId slug.
   */
  it('clientId はスラッグではなく UUID でなければ通らない', () => {
    expect(subjectIsComplete(registeredClient({ clientId: 'code-rei' }))).toBe(false)
    expect(subjectIsComplete(registeredClient({ clientId: '3F2A1C8E-5B47-4D90-9C21-7E6F0A8B4D12' }))).toBe(false)
    expect(subjectIsComplete(registeredClient({ clientId: '3f2a1c8e5b474d909c217e6f0a8b4d12' }))).toBe(false)
    expect(subjectIsComplete(registeredClient({ clientId: '00000000-0000-0000-0000-000000000000' }))).toBe(false)
  })

  /** The 3 common fields are required for both shapes. **No grant without a purpose.** */
  it('realm・intent・purpose が欠けたら、どちらの形でも通らない', () => {
    for (const make of [nativeApp, registeredClient]) {
      expect(subjectIsComplete(make({ realm: '' }))).toBe(false)
      expect(subjectIsComplete(make({ intentId: '' }))).toBe(false)
      expect(subjectIsComplete(make({ purpose: '' }))).toBe(false)
    }
    expect(subjectIsComplete(null)).toBe(false)
    expect(subjectIsComplete(undefined)).toBe(false)
  })
})

describe('方針が読めなければ、許可を出さない', () => {
  /** The bundled real file must be readable as a policy. */
  it('同梱の設定が読める', () => {
    const read = readGrantPolicy(policy)
    expect(read).not.toBeNull()
    expect(read?.appGrant.defaultTtlSeconds).toBeGreaterThan(0)
    expect(read?.appGrant.defaultTtlSeconds).toBeLessThanOrEqual(read!.appGrant.maxTtlSeconds)
  })

  /** **Do not issue with unreadable settings.** No falling back to "the default is probably fine". */
  it('欠けた設定・壊れた設定は読めないものとして扱う', () => {
    expect(readGrantPolicy(null)).toBeNull()
    expect(readGrantPolicy({})).toBeNull()
    expect(readGrantPolicy({ ...policy, configVersion: 0 })).toBeNull()
    // Unknown versions are not readable. No guessing at compatibility.
    expect(readGrantPolicy({ ...policy, configVersion: 2 })).toBeNull()
    expect(readGrantPolicy({ ...policy, configVersion: 1.5 })).toBeNull()
    expect(readGrantPolicy({ ...policy, configVersion: '1' })).toBeNull()
    expect(
      readGrantPolicy({ ...policy, appGrant: { defaultTtlSeconds: 10, maxTtlSeconds: 5 } }),
    ).toBeNull()
    expect(readGrantPolicy({ ...policy, credentialCapability: { ttlSeconds: 60 } })).toBeNull()
  })

  it('設定が読めないときは発行を断る', () => {
    expect(decideIssue(registeredClient(), undefined, {})).toEqual({
      refused: 'POLICY_UNREADABLE',
    })
  })
})

describe('発行は、揃っているときだけ', () => {
  it('既定の長さで通る', () => {
    const decided = decideIssue(registeredClient())
    expect(decided).toEqual({ ttlSeconds: policy.appGrant.defaultTtlSeconds })
  })

  it('上限を超える長さは断る', () => {
    expect(decideIssue(registeredClient(), policy.appGrant.maxTtlSeconds + 1)).toEqual({
      refused: 'TTL_ABOVE_MAX',
    })
  })

  it('長さとして読めない値は断る', () => {
    expect(decideIssue(registeredClient(), 0)).toEqual({ refused: 'TTL_MISSING' })
    expect(decideIssue(registeredClient(), -1)).toEqual({ refused: 'TTL_MISSING' })
    expect(decideIssue(registeredClient(), 1.5)).toEqual({ refused: 'TTL_MISSING' })
  })

  it('身元が欠けていれば、長さが正しくても断る', () => {
    expect(decideIssue(registeredClient({ clientId: '' }))).toEqual({
      refused: 'SUBJECT_INCOMPLETE',
    })
  })
})

describe('古い許可は、使えないものとして読む', () => {
  /**
   * **Do not let it through silently.** Passing a record with no expiry and no identity
   * would leave permanent full authority alive.
   */
  it('期限の無い記録は LEGACY_DISABLED', () => {
    expect(readLegacyTerminal({ id: 'g1', purpose: 'site_login' })).toBe('LEGACY_DISABLED')
    expect(readLegacyTerminal({ id: 'g1', subject: registeredClient() })).toBe('LEGACY_DISABLED')
  })

  it('身元の無い記録は LEGACY_DISABLED', () => {
    expect(readLegacyTerminal({ id: 'g1', expiresAt: '2026-12-01T00:00:00Z' })).toBe(
      'LEGACY_DISABLED',
    )
  })

  /**
 * An expiry that cannot be read as a date **is still handled here.** Passing it would count as having
 * one.
 */
  it('壊れた期限は、使えないものとして断る', () => {
    for (const broken of [
      'まだ',
      '2026-13-45T99:99:99Z',
      'yesterday',
      '   ',
      '2026-12-01',
      '2026-12-01 00:00:00Z',
      'December 1, 2026',
      '2026-12-01T00:00:00',
      '2026-12-01T00:00:00+25:00',
      '2026-02-30T00:00:00Z',
      '2026-02-29T00:00:00Z', // 2026 is not a leap year
      '2026-12-01T00:00:60Z',
    ]) {
      expect(
        readLegacyTerminal({ id: 'g1', expiresAt: broken, subject: registeredClient() }),
      ).toBe('LEGACY_DISABLED')
    }
  })

  it('RFC3339 として正しい期限は受ける', () => {
    for (const good of [
      '2026-12-01T00:00:00Z',
      '2026-12-01T00:00:00.123Z',
      '2026-12-01T09:00:00+09:00',
      '2028-02-29T00:00:00Z', // 2028 is a leap year. 2026 is not, so it is rejected
    ]) {
      expect(isRfc3339Instant(good)).toBe(true)
    }
  })

  /** A revoked grant is read as revoked. **Do not override that.** */
  it('取り消し済みの記録は REVOKED のまま', () => {
    expect(readLegacyTerminal({ id: 'g1', revokedAt: '2026-08-01T00:00:00Z' })).toBe('REVOKED')
  })

  it('欄が揃っている記録は、この写像の管轄ではない', () => {
    expect(
      readLegacyTerminal({
        id: 'g1',
        expiresAt: '2026-12-01T00:00:00Z',
        subject: registeredClient(),
      }),
    ).toBeNull()
  })

  /** This is a read-side mapping and **never touches storage.** */
  it('写像は入力を書き換えない', () => {
    const stored = { id: 'g1', purpose: 'site_login' }
    const copy = JSON.parse(JSON.stringify(stored))
    readLegacyTerminal(stored)
    expect(stored).toEqual(copy)
  })
})
