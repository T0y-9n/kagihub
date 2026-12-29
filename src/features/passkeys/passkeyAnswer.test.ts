import { describe, expect, it } from 'vitest'
import { answerPasskeyCreate, answerPasskeyGet, isExcludedByVault, needsLocalVerification } from './passkeyAnswer'
import type { NativePasskeyCreateRequest, WindowsPasskeyCreateRequest, WindowsPasskeyGetRequest } from './nativePasskey'

const b64 = (value: Uint8Array) => Buffer.from(value).toString('base64url')
const fromB64 = (value: string) => Uint8Array.from(Buffer.from(value, 'base64url'))
const bytes = (length: number) => crypto.getRandomValues(new Uint8Array(length))
const rpId = 'bank.example.test'

function windowsCreate(overrides: Partial<WindowsPasskeyCreateRequest> = {}): WindowsPasskeyCreateRequest {
  return {
    schema_version: 1, request_id: crypto.randomUUID(), expires_at_ms: Date.now() + 60_000, source: 'windows',
    type: 'passkey.create', rp_id: rpId, rp_name: 'Example Bank', client_data_hash: b64(bytes(32)), user_verification: true,
    username: 'alice@example.test', user_handle: b64(bytes(16)), exclude_credentials: [], ...overrides,
  }
}

describe('answering passkey requests from the browser bridge and from the Windows plugin', () => {
  it('answers a Windows create with the CTAP pieces the plugin encodes, not WebAuthn JSON', async () => {
    const request = windowsCreate()
    const answer = await answerPasskeyCreate(request)
    expect(answer.response).toMatchObject({ kind: 'ctap', credential_id: answer.created.credentialId })
    if (!('kind' in answer.response) || answer.response.kind !== 'ctap' || !('attestation_object' in answer.response)) throw new Error('not a CTAP create answer')
    expect(fromB64(answer.response.authenticator_data)[32]).toBe(0x45)
    expect(fromB64(answer.response.attestation_object).length).toBeGreaterThan(fromB64(answer.response.authenticator_data).length)
    expect(answer.created.privateKeyPem).toMatch(/^-----BEGIN PRIVATE KEY-----/u)
  })

  it('keeps answering a browser create with WebAuthn JSON', async () => {
    const request: NativePasskeyCreateRequest = {
      schema_version: 1, request_id: crypto.randomUUID(), expires_at_ms: Date.now() + 60_000, type: 'passkey.create',
      origin: `https://${rpId}`, rp_id: rpId, challenge: b64(bytes(32)), user_verification: true,
      username: 'alice@example.test', user_handle: b64(bytes(16)),
    }
    const answer = await answerPasskeyCreate(request, true)
    expect(answer.response).toMatchObject({ type: 'public-key', id: answer.created.credentialId })
  })

  it('answers a Windows get by signing over the given clientDataHash', async () => {
    const created = await answerPasskeyCreate(windowsCreate())
    const userHandle = b64(bytes(16))
    const hash = bytes(32)
    const request: WindowsPasskeyGetRequest = {
      schema_version: 1, request_id: crypto.randomUUID(), expires_at_ms: Date.now() + 60_000, source: 'windows',
      type: 'passkey.get', rp_id: rpId, client_data_hash: b64(hash), user_verification: true, allow_credentials: [],
    }
    const answer = await answerPasskeyGet(request, {
      credentialId: created.created.credentialId, userHandle, privateKeyPem: created.created.privateKeyPem, signCount: 0,
    })
    expect(answer.signCount).toBe(0)
    if (!('kind' in answer.response) || answer.response.kind !== 'ctap' || !('signature' in answer.response)) throw new Error('not a CTAP get answer')
    expect(answer.response.user_handle).toBe(userHandle)
    expect(answer.response.credential_id).toBe(created.created.credentialId)
    expect(fromB64(answer.response.authenticator_data)[32]).toBe(0x05)
  })

  it('requires a locally verified user when a browser requests verification', async () => {
    const request: NativePasskeyCreateRequest = {
      schema_version: 1, request_id: crypto.randomUUID(), expires_at_ms: Date.now() + 60_000, type: 'passkey.create',
      origin: `https://${rpId}`, rp_id: rpId, challenge: b64(bytes(32)), user_verification: true,
      username: 'alice@example.test', user_handle: b64(bytes(16)),
    }
    await expect(answerPasskeyCreate(request)).rejects.toThrow('user verification required')
  })

  it('asks for a local check only when a browser request demands one', () => {
    const browser: NativePasskeyCreateRequest = {
      schema_version: 1, request_id: crypto.randomUUID(), expires_at_ms: Date.now() + 60_000, type: 'passkey.create',
      origin: `https://${rpId}`, rp_id: rpId, challenge: b64(bytes(32)), user_verification: true,
      username: 'alice@example.test', user_handle: b64(bytes(16)),
    }
    expect(needsLocalVerification(browser)).toBe(true)
    expect(needsLocalVerification({ ...browser, user_verification: false })).toBe(false)
    expect(needsLocalVerification(windowsCreate())).toBe(false)
  })

  it('refuses an expired request before touching any key', async () => {
    await expect(answerPasskeyCreate(windowsCreate({ expires_at_ms: Date.now() - 1 }))).rejects.toThrow('expired')
  })

  it('reports a create whose exclude list names a passkey already in the vault', () => {
    const existing = b64(bytes(32))
    expect(isExcludedByVault(windowsCreate({ exclude_credentials: [b64(bytes(32)), existing] }), [existing])).toBe(true)
    expect(isExcludedByVault(windowsCreate({ exclude_credentials: [b64(bytes(32))] }), [existing])).toBe(false)
    expect(isExcludedByVault(windowsCreate(), [existing])).toBe(false)
  })
})
