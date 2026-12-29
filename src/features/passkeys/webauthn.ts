import { parse } from 'tldts'
import { toBase64Url } from '../../core/encoding'

export interface CreatePasskeyRequest {
  rpId: string
  origin: string
  challenge: string
  userHandle: string
  username: string
  userVerification: boolean
}

export interface GetPasskeyRequest {
  rpId: string
  origin: string
  challenge: string
  userVerification: boolean
}

export interface StoredPasskey {
  credentialId: string
  userHandle: string
  privateKeyPem: string
  signCount: number
}

export interface WebAuthnCreateResponseJson {
  id: string
  rawId: string
  type: 'public-key'
  authenticatorAttachment: 'platform'
  response: { clientDataJSON: string; attestationObject: string; transports: string[] }
  clientExtensionResults: Record<string, never>
}

export interface WebAuthnGetResponseJson {
  id: string
  rawId: string
  type: 'public-key'
  authenticatorAttachment: 'platform'
  response: { clientDataJSON: string; authenticatorData: string; signature: string; userHandle: string }
  clientExtensionResults: Record<string, never>
}

export async function createPasskeyCredential(_request: CreatePasskeyRequest): Promise<{
  response: WebAuthnCreateResponseJson
  privateKeyPem: string
  credentialId: string
}> {
  const request = assertCreateRequest(_request)
  const made = await makeCredential(request.rpId, request.userVerification)
  const clientDataJSON = clientData('webauthn.create', request.challenge, request.origin)
  return {
    response: {
      id: made.credentialId, rawId: made.credentialId, type: 'public-key', authenticatorAttachment: 'platform',
      response: { clientDataJSON: base64url(clientDataJSON), attestationObject: base64url(made.attestationObject), transports: ['internal'] },
      clientExtensionResults: {},
    },
    privateKeyPem: made.privateKeyPem, credentialId: made.credentialId,
  }
}

export interface ClientDataHashCreateRequest {
  rpId: string
  /** base64url SHA-256 of the clientDataJSON the browser built; Windows passes it to the plugin. */
  clientDataHash: string
  userHandle: string
  username: string
  userVerification: boolean
}

export interface ClientDataHashGetRequest {
  rpId: string
  clientDataHash: string
  userVerification: boolean
}

/**
 * Windows passkey plugin path: the OS has already checked the origin against rpId and hashed the
 * client data, so this signs over the given hash and never builds clientDataJSON itself.
 */
export async function createPasskeyForClientDataHash(request: ClientDataHashCreateRequest): Promise<{
  credentialId: string
  privateKeyPem: string
  authenticatorData: string
  attestationObject: string
}> {
  assertClientDataHashRequest(request.rpId, request.clientDataHash)
  if (!request.username || fromBase64url(request.userHandle).length === 0) throw new TypeError('invalid passkey creation request')
  const made = await makeCredential(request.rpId, request.userVerification)
  return {
    credentialId: made.credentialId, privateKeyPem: made.privateKeyPem,
    authenticatorData: base64url(made.authenticatorData), attestationObject: base64url(made.attestationObject),
  }
}

export async function getPasskeyAssertionForClientDataHash(request: ClientDataHashGetRequest, stored: StoredPasskey): Promise<{
  credentialId: string
  userHandle: string
  authenticatorData: string
  signature: string
  signCount: number
}> {
  const clientHash = assertClientDataHashRequest(request.rpId, request.clientDataHash)
  const signed = await signAssertion(request.rpId, request.userVerification, stored, clientHash)
  return {
    credentialId: stored.credentialId, userHandle: stored.userHandle,
    authenticatorData: base64url(signed.authenticatorData), signature: base64url(signed.signature), signCount: signed.signCount,
  }
}

/** A bare host name: no scheme, port, path or empty label. Windows already matched it to the caller's origin. */
function assertClientDataHashRequest(rpId: string, clientDataHash: string): Uint8Array {
  const labels = rpId.split('.')
  if (!rpId || rpId !== rpId.trim() || /[/:@\s]/u.test(rpId) || labels.some(label => label.length === 0)) throw new TypeError('invalid rpId')
  const hash = fromBase64url(clientDataHash)
  if (hash.length !== 32) throw new TypeError('clientDataHash must be 32 bytes')
  return hash
}

async function makeCredential(rpId: string, userVerification: boolean): Promise<{
  credentialId: string
  privateKeyPem: string
  authenticatorData: Uint8Array
  attestationObject: Uint8Array
}> {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const [jwk, pkcs8] = await Promise.all([
    crypto.subtle.exportKey('jwk', pair.publicKey), crypto.subtle.exportKey('pkcs8', pair.privateKey),
  ])
  if (!jwk.x || !jwk.y) throw new Error('ES256 public key could not be exported')
  const credentialId = base64url(crypto.getRandomValues(new Uint8Array(32)))
  const credentialBytes = fromBase64url(credentialId)
  const coseKey = cborMap([
    [cborUnsigned(1), cborUnsigned(2)],
    [cborUnsigned(3), cborNegative(-7)],
    [cborNegative(-1), cborUnsigned(1)],
    [cborNegative(-2), cborBytes(fromBase64url(jwk.x))],
    [cborNegative(-3), cborBytes(fromBase64url(jwk.y))],
  ])
  const rpIdHash = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(rpId)))
  const authenticatorData = concat(
    rpIdHash, Uint8Array.of(userVerification ? 0x45 : 0x41), uint32(0), new Uint8Array(16),
    Uint8Array.of(credentialBytes.length >> 8, credentialBytes.length & 0xff), credentialBytes, coseKey,
  )
  const attestationObject = cborMap([
    [cborText('fmt'), cborText('none')],
    [cborText('attStmt'), cborMap([])],
    [cborText('authData'), cborBytes(authenticatorData)],
  ])
  return { credentialId, privateKeyPem: pem(pkcs8), authenticatorData, attestationObject }
}

export async function getPasskeyAssertion(_request: GetPasskeyRequest, _stored: StoredPasskey): Promise<{
  response: WebAuthnGetResponseJson
  signCount: number
}> {
  const request = assertGetRequest(_request)
  const clientDataJSON = clientData('webauthn.get', request.challenge, request.origin)
  const clientHash = new Uint8Array(await crypto.subtle.digest('SHA-256', arrayBuffer(clientDataJSON)))
  const signed = await signAssertion(request.rpId, request.userVerification, _stored, clientHash)
  return {
    response: {
      id: _stored.credentialId, rawId: _stored.credentialId, type: 'public-key', authenticatorAttachment: 'platform',
      response: { clientDataJSON: base64url(clientDataJSON), authenticatorData: base64url(signed.authenticatorData),
        signature: base64url(signed.signature), userHandle: _stored.userHandle },
      clientExtensionResults: {},
    },
    signCount: signed.signCount,
  }
}

/** Signs authenticatorData || clientDataHash (WebAuthn §6.3.3) and returns a DER signature. */
async function signAssertion(rpId: string, userVerification: boolean, stored: StoredPasskey, clientHash: Uint8Array): Promise<{
  authenticatorData: Uint8Array
  signature: Uint8Array
  signCount: number
}> {
  if (!Number.isSafeInteger(stored.signCount) || stored.signCount < 0 || stored.signCount >= 0xffff_ffff) throw new TypeError('invalid signature counter')
  const privateKey = await crypto.subtle.importKey('pkcs8', pemBytes(stored.privateKeyPem), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign'])
  // A synced passkey cannot keep one counter across devices, and WebAuthn §7.2 skips the clone check while both
  // sides are zero. A site that has already seen a higher count would treat a drop to zero as a cloned key, so
  // only a counter that never moved stays at zero.
  const signCount = stored.signCount === 0 ? 0 : stored.signCount + 1
  const rpIdHash = new Uint8Array(await crypto.subtle.digest('SHA-256', utf8(rpId)))
  const authenticatorData = concat(rpIdHash, Uint8Array.of(userVerification ? 0x05 : 0x01), uint32(signCount))
  const rawSignature = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, arrayBuffer(concat(authenticatorData, clientHash))))
  return { authenticatorData, signature: rawToDer(rawSignature), signCount }
}

export function rpIdMatchesOrigin(_rpId: string, _origin: string): boolean {
  const rpId = _rpId.trim().toLowerCase().replace(/\.$/u, '')
  if (!rpId || rpId.includes('/') || rpId.includes(':')) return false
  try {
    const origin = new URL(_origin)
    const host = origin.hostname.toLowerCase().replace(/\.$/u, '')
    if (origin.protocol !== 'https:' || origin.origin !== _origin) return false
    const domain = parse(rpId, { allowPrivateDomains: true, extractHostname: false })
    if (domain.isIp || ((domain.isIcann || domain.isPrivate) && !domain.domain)) return false
    return host === rpId || (rpId.includes('.') && host.endsWith(`.${rpId}`))
  } catch {
    return false
  }
}

function assertCreateRequest(request: CreatePasskeyRequest): CreatePasskeyRequest {
  if (!rpIdMatchesOrigin(request.rpId, request.origin) || !request.username || fromBase64url(request.challenge).length === 0 || fromBase64url(request.userHandle).length === 0) {
    throw new TypeError('invalid passkey creation request')
  }
  return request
}

function assertGetRequest(request: GetPasskeyRequest): GetPasskeyRequest {
  if (!rpIdMatchesOrigin(request.rpId, request.origin) || fromBase64url(request.challenge).length === 0) throw new TypeError('invalid passkey request')
  return request
}

const utf8 = (value: string) => new TextEncoder().encode(value)
const arrayBuffer = (value: Uint8Array): ArrayBuffer => value.slice().buffer as ArrayBuffer

function base64url(value: ArrayBuffer | Uint8Array): string {
  return toBase64Url(value instanceof Uint8Array ? value : new Uint8Array(value))
}

function fromBase64url(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/u.test(value)) throw new TypeError('invalid base64url')
  const padded = value.replace(/-/gu, '+').replace(/_/gu, '/') + '='.repeat((4 - value.length % 4) % 4)
  const binary = atob(padded)
  return Uint8Array.from(binary, character => character.charCodeAt(0))
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(parts.reduce((total, part) => total + part.length, 0))
  let offset = 0
  for (const part of parts) { result.set(part, offset); offset += part.length }
  return result
}

function uint32(value: number): Uint8Array {
  const result = new Uint8Array(4)
  new DataView(result.buffer).setUint32(0, value)
  return result
}

function cborHead(major: number, length: number): Uint8Array {
  if (length < 24) return Uint8Array.of((major << 5) | length)
  if (length < 0x100) return Uint8Array.of((major << 5) | 24, length)
  if (length < 0x1_0000) return Uint8Array.of((major << 5) | 25, length >> 8, length & 0xff)
  return concat(Uint8Array.of((major << 5) | 26), uint32(length))
}

const cborUnsigned = (value: number) => cborHead(0, value)
const cborNegative = (value: number) => cborHead(1, -1 - value)
const cborBytes = (value: Uint8Array) => concat(cborHead(2, value.length), value)
const cborText = (value: string) => { const data = utf8(value); return concat(cborHead(3, data.length), data) }
const cborMap = (entries: Array<[Uint8Array, Uint8Array]>) => concat(cborHead(5, entries.length), ...entries.flat())

function clientData(type: 'webauthn.create' | 'webauthn.get', challenge: string, origin: string): Uint8Array {
  return utf8(JSON.stringify({ type, challenge, origin, crossOrigin: false }))
}

function pem(pkcs8: ArrayBuffer): string {
  const body = btoa(String.fromCharCode(...new Uint8Array(pkcs8))).match(/.{1,64}/gu)?.join('\n') ?? ''
  return `-----BEGIN PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----`
}

function pemBytes(value: string): ArrayBuffer {
  const body = value.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/gu, '')
  if (!body) throw new TypeError('invalid PKCS#8 PEM')
  const bytes = Uint8Array.from(atob(body), character => character.charCodeAt(0))
  return bytes.buffer
}

/** WebAuthn transports ECDSA signatures as ASN.1 DER while WebCrypto returns IEEE P1363. */
function rawToDer(raw: Uint8Array): Uint8Array {
  if (raw.length !== 64) throw new TypeError('invalid ES256 signature')
  const integer = (half: Uint8Array) => {
    let first = 0
    while (first < half.length - 1 && half[first] === 0) first += 1
    const value = half.slice(first)
    const prefixed = value[0]! & 0x80 ? concat(Uint8Array.of(0), value) : value
    return concat(Uint8Array.of(0x02, prefixed.length), prefixed)
  }
  const r = integer(raw.slice(0, 32)), s = integer(raw.slice(32))
  return concat(Uint8Array.of(0x30, r.length + s.length), r, s)
}
