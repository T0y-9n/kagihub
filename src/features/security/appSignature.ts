import { isReadableSignatureMessage } from '../../../broker/src/app-signature'
import { concatBytes, sha256, sha256Hex, toBase64Url, utf8 } from '../../core/encoding'
import { isLiveKeyBuffer } from '../../core/liveKey'
import { zeroizeInPlace } from '../../core/deviceIdentity'

export interface AppSignature {
  algorithm: 'Ed25519'
  /** The raw 32-byte public key. */
  publicKey: string
  signedAt: number
  messageSha256: string
  value: string
}

const KEY_INFO = utf8('key-vault/app-signature/v1')
// RFC 8410 PrivateKeyInfo for Ed25519, up to the 32-byte seed.
const PKCS8_PREFIX = Uint8Array.of(0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20)

function requireUnlocked(personalDek: Uint8Array): void {
  if (!isLiveKeyBuffer(personalDek)) throw new Error('APP_SIGNATURE_VAULT_LOCKED')
}

/**
 * Signs a text that a person has just approved for one app.
 *
 * The key belongs to that app alone and is derived from the personal vault key each time, so nothing new
 * is stored. The first line of the signed bytes keeps the signature from passing as a Code:Rei one.
 */
export async function signAppMessage({ personalDek, appId, requestId, message, now }: {
  personalDek: Uint8Array
  appId: string
  requestId: string
  message: string
  now: number
}): Promise<AppSignature> {
  if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(appId) || !/^[0-9a-f-]{36}$/i.test(requestId) ||
    !Number.isSafeInteger(now) || now <= 0 || !isReadableSignatureMessage(message)) {
    throw new Error('APP_SIGNATURE_REQUEST_INVALID')
  }
  const salt = await sha256(utf8(appId))
  const messageSha256 = await sha256Hex(utf8(message))
  // No await may come between this check and the import: a lock wipes the key in place.
  requireUnlocked(personalDek)
  const base = await crypto.subtle.importKey('raw', personalDek as BufferSource, 'HKDF', false, ['deriveBits'])
  const seed = new Uint8Array(await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: salt as BufferSource, info: KEY_INFO as BufferSource }, base, 256))
  const pkcs8 = concatBytes(PKCS8_PREFIX, seed)
  try {
    const key = await crypto.subtle.importKey('pkcs8', pkcs8 as BufferSource, 'Ed25519', true, ['sign'])
    const { x } = await crypto.subtle.exportKey('jwk', key)
    if (!x) throw new Error('APP_SIGNATURE_KEY_INVALID')
    const bytes = utf8(`key-vault-app-signature-v1\n${appId}\n${requestId}\n${now}\n${messageSha256}\n`)
    const value = toBase64Url(new Uint8Array(await crypto.subtle.sign('Ed25519', key, bytes as BufferSource)))
    requireUnlocked(personalDek)
    return { algorithm: 'Ed25519', publicKey: x, signedAt: now, messageSha256, value }
  } finally {
    zeroizeInPlace(seed)
    zeroizeInPlace(pkcs8)
  }
}
