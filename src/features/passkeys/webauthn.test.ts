import { describe, expect, it } from 'vitest'
import {
  createPasskeyCredential, createPasskeyForClientDataHash, getPasskeyAssertion, getPasskeyAssertionForClientDataHash, rpIdMatchesOrigin,
} from './webauthn'

const rpId = 'login.example.test'
const origin = `https://${rpId}`
const bytes = (length: number) => crypto.getRandomValues(new Uint8Array(length))
const b64 = (value: Uint8Array) => Buffer.from(value).toString('base64url')
const fromB64 = (value: string) => Uint8Array.from(Buffer.from(value, 'base64url'))

function readCborLength(data: Uint8Array, offset: number): { value: number; next: number } {
  const info = data[offset]! & 31
  if (info < 24) return { value: info, next: offset + 1 }
  if (info === 24) return { value: data[offset + 1]!, next: offset + 2 }
  if (info === 25) return { value: (data[offset + 1]! << 8) | data[offset + 2]!, next: offset + 3 }
  throw new Error('unsupported CBOR length')
}

function attestationAuthData(attestation: Uint8Array): Uint8Array {
  let offset = 1
  const mapLength = attestation[0]! & 31
  for (let index = 0; index < mapLength; index += 1) {
    const keyLength = readCborLength(attestation, offset)
    const key = new TextDecoder().decode(attestation.slice(keyLength.next, keyLength.next + keyLength.value))
    offset = keyLength.next + keyLength.value
    const major = attestation[offset]! >> 5
    const length = readCborLength(attestation, offset)
    if (key === 'authData' && major === 2) return attestation.slice(length.next, length.next + length.value)
    offset = length.next + length.value
  }
  throw new Error('authData was not found')
}

function cosePublicKey(authenticatorData: Uint8Array): JsonWebKey {
  const credentialLengthOffset = 32 + 1 + 4 + 16
  const credentialLength = (authenticatorData[credentialLengthOffset]! << 8) | authenticatorData[credentialLengthOffset + 1]!
  const cose = authenticatorData.slice(credentialLengthOffset + 2 + credentialLength)
  const coordinates: Uint8Array[] = []
  for (let index = 0; index < cose.length - 34; index += 1) {
    if (cose[index] === 0x21 && cose[index + 1] === 0x58 && cose[index + 2] === 0x20) coordinates.push(cose.slice(index + 3, index + 35))
    if (cose[index] === 0x22 && cose[index + 1] === 0x58 && cose[index + 2] === 0x20) coordinates.push(cose.slice(index + 3, index + 35))
  }
  if (coordinates.length !== 2) throw new Error('COSE coordinates were not found')
  return { kty: 'EC', crv: 'P-256', x: b64(coordinates[0]!), y: b64(coordinates[1]!), ext: true }
}

function derToRaw(signature: Uint8Array): Uint8Array {
  if (signature[0] !== 0x30) return signature
  let offset = 2
  const integer = () => {
    if (signature[offset++] !== 0x02) throw new Error('invalid DER integer')
    const length = signature[offset++]!
    let value = signature.slice(offset, offset + length)
    offset += length
    while (value.length > 32 && value[0] === 0) value = value.slice(1)
    const padded = new Uint8Array(32)
    padded.set(value, 32 - value.length)
    return padded
  }
  const raw = new Uint8Array(64)
  raw.set(integer(), 0)
  raw.set(integer(), 32)
  return raw
}

describe('passkey WebAuthn responses', () => {
  it('creates none attestation with a real ES256 key, rpId hash, and UP/UV flags', async () => {
    const challenge = b64(bytes(32))
    const userHandle = b64(bytes(16))
    const created = await createPasskeyCredential({ rpId, origin, challenge, userHandle, username: '利用者', userVerification: true })
    const attestation = fromB64(created.response.response.attestationObject)
    const authenticatorData = attestationAuthData(attestation)
    const expectedHash = new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(rpId)))

    expect(authenticatorData.slice(0, 32)).toEqual(expectedHash)
    expect(authenticatorData[32]! & 0x01).toBe(0x01)
    expect(authenticatorData[32]! & 0x04).toBe(0x04)
    expect(authenticatorData[32]! & 0x40).toBe(0x40)
    expect(new TextDecoder().decode(fromB64(created.response.response.clientDataJSON))).toContain('webauthn.create')
    expect(created.privateKeyPem).toMatch(/^-----BEGIN PRIVATE KEY-----/u)
  })

  it('signs a real assertion that verifies with the attested public key and increments the counter', async () => {
    const userHandle = b64(bytes(16))
    const created = await createPasskeyCredential({ rpId, origin, challenge: b64(bytes(32)), userHandle, username: '利用者', userVerification: true })
    const creationAuthData = attestationAuthData(fromB64(created.response.response.attestationObject))
    const publicKey = await crypto.subtle.importKey('jwk', cosePublicKey(creationAuthData), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
    const assertion = await getPasskeyAssertion({ rpId, origin, challenge: b64(bytes(32)), userVerification: true }, {
      credentialId: created.credentialId, userHandle, privateKeyPem: created.privateKeyPem, signCount: 6,
    })
    const authenticatorData = fromB64(assertion.response.response.authenticatorData)
    const clientData = fromB64(assertion.response.response.clientDataJSON)
    const clientHash = new Uint8Array(await crypto.subtle.digest('SHA-256', clientData))
    const signed = new Uint8Array(authenticatorData.length + clientHash.length)
    signed.set(authenticatorData); signed.set(clientHash, authenticatorData.length)

    expect(authenticatorData.slice(0, 32)).toEqual(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(rpId))))
    expect(authenticatorData[32]! & 0x05).toBe(0x05)
    expect(new DataView(authenticatorData.buffer, authenticatorData.byteOffset + 33, 4).getUint32(0)).toBe(7)
    expect(assertion.signCount).toBe(7)
    expect(assertion.response.response.userHandle).toBe(userHandle)
    expect(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, publicKey,
      derToRaw(fromB64(assertion.response.response.signature)).slice().buffer as ArrayBuffer,
      signed.slice().buffer as ArrayBuffer)).toBe(true)
  })

  it('keeps a counter that never left zero at zero, so two devices holding the same passkey never disagree', async () => {
    const userHandle = b64(bytes(16))
    const created = await createPasskeyCredential({ rpId, origin, challenge: b64(bytes(32)), userHandle, username: 'alice', userVerification: false })
    const stored = { credentialId: created.credentialId, userHandle, privateKeyPem: created.privateKeyPem, signCount: 0 }
    for (let use = 0; use < 2; use += 1) {
      const assertion = await getPasskeyAssertion({ rpId, origin, challenge: b64(bytes(32)), userVerification: false }, stored)
      expect(assertion.signCount).toBe(0)
      expect([...fromB64(assertion.response.response.authenticatorData).slice(33, 37)]).toEqual([0, 0, 0, 0])
    }
  })

  it('accepts an rpId suffix of the caller host and rejects unrelated or insecure origins', () => {
    expect(rpIdMatchesOrigin('example.test', 'https://login.example.test')).toBe(true)
    expect(rpIdMatchesOrigin('login.example.test', origin)).toBe(true)
    expect(rpIdMatchesOrigin('example.test', 'https://example.test.evil.invalid')).toBe(false)
    expect(rpIdMatchesOrigin('example.test', 'http://example.test')).toBe(false)
    // A top-level label is not a site: a page must not claim "test" or "com" as its relying party.
    expect(rpIdMatchesOrigin('test', 'https://login.example.test')).toBe(false)
    expect(rpIdMatchesOrigin('com', 'https://bank.com')).toBe(false)
    expect(rpIdMatchesOrigin('intranet', 'https://intranet')).toBe(true)
    expect(rpIdMatchesOrigin('co.jp', 'https://co.jp')).toBe(false)
    expect(rpIdMatchesOrigin('github.io', 'https://github.io')).toBe(false)
    expect(rpIdMatchesOrigin('tenant.github.io', 'https://login.tenant.github.io')).toBe(true)
  })
})

// The Windows passkey plugin gets rpId and clientDataHash from the OS. The browser and Windows have
// already bound the origin into that hash, so the authenticator must sign the given hash as-is.
describe('passkeys for the Windows plugin, signing the clientDataHash Windows gives', () => {
  const sha256 = async (value: string) => new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)))
  const verify = async (key: CryptoKey, signature: string, data: Uint8Array) => crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key,
    derToRaw(fromB64(signature)).slice().buffer as ArrayBuffer, data.slice().buffer as ArrayBuffer)

  it('creates a credential from rpId and a 32-byte hash, returning authData separately for the CTAP response', async () => {
    const created = await createPasskeyForClientDataHash({
      rpId, clientDataHash: b64(bytes(32)), userHandle: b64(bytes(16)), username: 'alice', userVerification: true,
    })
    const authData = attestationAuthData(fromB64(created.attestationObject))
    expect(fromB64(created.authenticatorData)).toEqual(authData)
    expect(authData.slice(0, 32)).toEqual(await sha256(rpId))
    expect(authData[32]).toBe(0x45)
    expect(created.privateKeyPem).toMatch(/^-----BEGIN PRIVATE KEY-----/u)
    expect(fromB64(created.credentialId)).toHaveLength(32)
  })

  it('signs authenticatorData followed by exactly the given hash, and counts up', async () => {
    const userHandle = b64(bytes(16))
    const created = await createPasskeyForClientDataHash({ rpId, clientDataHash: b64(bytes(32)), userHandle, username: 'bob', userVerification: false })
    expect(fromB64(created.authenticatorData)[32]).toBe(0x41)
    const publicKey = await crypto.subtle.importKey('jwk', cosePublicKey(fromB64(created.authenticatorData)), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify'])
    const hash = bytes(32)
    const assertion = await getPasskeyAssertionForClientDataHash({ rpId, clientDataHash: b64(hash), userVerification: true },
      { credentialId: created.credentialId, userHandle, privateKeyPem: created.privateKeyPem, signCount: 2 })
    const authData = fromB64(assertion.authenticatorData)
    expect(authData.slice(0, 32)).toEqual(await sha256(rpId))
    expect(authData[32]).toBe(0x05)
    expect(assertion.signCount).toBe(3)
    expect(assertion.credentialId).toBe(created.credentialId)
    expect(assertion.userHandle).toBe(userHandle)
    const signed = new Uint8Array(authData.length + 32)
    signed.set(authData)
    signed.set(hash, authData.length)
    expect(await verify(publicKey, assertion.signature, signed)).toBe(true)
    signed.set(bytes(32), authData.length)
    expect(await verify(publicKey, assertion.signature, signed)).toBe(false)
  })

  it('refuses a hash that is not 32 bytes and an rpId that is not a host name', async () => {
    const base = { rpId, clientDataHash: b64(bytes(32)), userHandle: b64(bytes(16)), username: 'carol', userVerification: true }
    await expect(createPasskeyForClientDataHash({ ...base, clientDataHash: b64(bytes(31)) })).rejects.toThrow(TypeError)
    await expect(createPasskeyForClientDataHash({ ...base, rpId: 'https://login.example.test' })).rejects.toThrow(TypeError)
    await expect(createPasskeyForClientDataHash({ ...base, rpId: '' })).rejects.toThrow(TypeError)
    const created = await createPasskeyForClientDataHash(base)
    await expect(getPasskeyAssertionForClientDataHash({ rpId, clientDataHash: b64(bytes(33)), userVerification: true },
      { credentialId: created.credentialId, userHandle: base.userHandle, privateKeyPem: created.privateKeyPem, signCount: 0 }))
      .rejects.toThrow(TypeError)
  })
})
