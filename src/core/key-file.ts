import { concatBytes, constantTimeEqual, crc32, fromBase64Url, fromCrockfordBase32, randomBytes, sha256, toBase64Url, toCrockfordBase32, utf8 } from './encoding'
import type { KeyFileV1 } from './types'

const KEY_FILE_CHECKSUM_CONTEXT = utf8('Key Vault Key File checksum v1\0')

async function keyFileChecksum(keyId: string, keyData: Uint8Array): Promise<string> {
  return toBase64Url(await sha256(concatBytes(KEY_FILE_CHECKSUM_CONTEXT, utf8(keyId), keyData)))
}

export async function generateKeyFile(additionalEntropy?: Uint8Array, now = new Date()): Promise<KeyFileV1> {
  const primaryRandom = randomBytes(32)
  let keyData = primaryRandom
  if (additionalEntropy && additionalEntropy.length > 0) {
    keyData = await sha256(concatBytes(primaryRandom, additionalEntropy))
  }
  const keyId = crypto.randomUUID()
  return {
    format: 'key-vault-key-file',
    version: 1,
    keyId,
    keyData: toBase64Url(keyData),
    checksum: await keyFileChecksum(keyId, keyData),
    createdAt: now.toISOString(),
  }
}

export async function validateKeyFile(value: unknown): Promise<KeyFileV1> {
  if (!value || typeof value !== 'object') throw new Error('Invalid key file')
  const candidate = value as Partial<KeyFileV1>
  if (
    candidate.format !== 'key-vault-key-file' ||
    candidate.version !== 1 ||
    typeof candidate.keyId !== 'string' ||
    typeof candidate.keyData !== 'string' ||
    typeof candidate.checksum !== 'string' ||
    typeof candidate.createdAt !== 'string' ||
    Number.isNaN(Date.parse(candidate.createdAt))
  ) {
    throw new Error('Invalid key file')
  }
  const keyData = fromBase64Url(candidate.keyData)
  if (keyData.length !== 32) throw new Error('Invalid key file secret length')
  const suppliedChecksum = fromBase64Url(candidate.checksum)
  const expectedChecksum = fromBase64Url(await keyFileChecksum(candidate.keyId, keyData))
  if (!constantTimeEqual(suppliedChecksum, expectedChecksum)) throw new Error('Key file checksum mismatch')
  return candidate as KeyFileV1
}

export async function readKeyFileSecret(value: unknown): Promise<Uint8Array> {
  return fromBase64Url((await validateKeyFile(value)).keyData)
}

// --------------------------------------------------------------------------
// Recovery sheet payload: the same key file as a QR string and a typed code.
// Layout (57 bytes): 0x01 | keyId UUID (16) | keyData (32) | createdAt unix seconds (4) | CRC32 (4)
// --------------------------------------------------------------------------

export const KEY_FILE_RECOVERY_PREFIX = 'KVKEY1:'
const RECOVERY_PAYLOAD_LENGTH = 57

export interface KeyFileRecoveryCode {
  /** Full text embedded in the QR symbol, e.g. `KVKEY1:0ABC...`. */
  qrText: string
  /** Human-readable groups of 4 Crockford Base32 characters (23 groups). */
  groups: string[]
}

function uuidToBytes(value: string): Uint8Array {
  const hex = value.replace(/-/gu, '')
  if (!/^[0-9a-f]{32}$/iu.test(hex)) throw new Error('Key file id is not a UUID')
  return Uint8Array.from(hex.match(/../gu)!, (pair) => Number.parseInt(pair, 16))
}

function bytesToUuid(value: Uint8Array): string {
  const hex = Array.from(value, (byte) => byte.toString(16).padStart(2, '0')).join('')
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
}

export async function encodeKeyFileRecovery(value: unknown): Promise<KeyFileRecoveryCode> {
  const keyFile = await validateKeyFile(value)
  const payload = new Uint8Array(RECOVERY_PAYLOAD_LENGTH)
  payload[0] = 1
  payload.set(uuidToBytes(keyFile.keyId), 1)
  payload.set(fromBase64Url(keyFile.keyData), 17)
  new DataView(payload.buffer).setUint32(49, Math.floor(Date.parse(keyFile.createdAt) / 1000))
  new DataView(payload.buffer).setUint32(53, crc32(payload.subarray(0, 53)))
  const code = toCrockfordBase32(payload)
  return { qrText: KEY_FILE_RECOVERY_PREFIX + code, groups: code.match(/.{1,4}/gu)! }
}

/** Accepts the QR text, or the typed groups with or without separators, and rebuilds a validated key file. */
export async function decodeKeyFileRecovery(text: string): Promise<KeyFileV1> {
  let body = text.trim()
  if (body.toUpperCase().startsWith(KEY_FILE_RECOVERY_PREFIX)) body = body.slice(KEY_FILE_RECOVERY_PREFIX.length)
  const payload = fromCrockfordBase32(body, RECOVERY_PAYLOAD_LENGTH)
  if (payload[0] !== 1) throw new Error('Unsupported recovery code version')
  const view = new DataView(payload.buffer, payload.byteOffset)
  if (view.getUint32(53) !== crc32(payload.subarray(0, 53))) throw new Error('Recovery code check failed; re-read the characters')
  const keyId = bytesToUuid(payload.subarray(1, 17))
  const keyData = payload.slice(17, 49)
  const createdAt = new Date(view.getUint32(49) * 1000).toISOString()
  return validateKeyFile({ format: 'key-vault-key-file', version: 1, keyId, keyData: toBase64Url(keyData), checksum: await keyFileChecksum(keyId, keyData), createdAt })
}
