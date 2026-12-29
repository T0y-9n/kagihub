const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8', { fatal: true })

export function utf8(value: string): Uint8Array {
  return encoder.encode(value)
}

export function decodeUtf8(value: Uint8Array): string {
  return decoder.decode(value)
}

export function concatBytes(...values: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(values.reduce((length, value) => length + value.length, 0))
  let offset = 0
  for (const value of values) {
    result.set(value, offset)
    offset += value.length
  }
  return result
}

// Bytes per String.fromCharCode call: a whole envelope or a 4 MB attachment goes through here, and
// adding one character at a time made a save with one attached file take seconds (2026-12-01).
// 32 Ki arguments stays well under every engine's limit for a spread call.
const BINARY_CHUNK = 0x8000

// The built-in Base64 of Uint8Array (WebView2 140+, i.e. the desktop app) does the whole buffer
// natively; engines without it (Node 24 in the tests) use the chunked path below.
type NativeBase64 = { toBase64?: (this: Uint8Array, options: { alphabet: 'base64url'; omitPadding: boolean }) => string }
type NativeFromBase64 = { fromBase64?: (value: string, options: { alphabet: 'base64url'; lastChunkHandling: 'loose' }) => Uint8Array }

export function toBase64Url(value: Uint8Array): string {
  const native = (Uint8Array.prototype as NativeBase64).toBase64
  if (native) return native.call(value, { alphabet: 'base64url', omitPadding: true })
  return chunkedToBase64Url(value)
}

/** The path for engines without the built-in Base64 (exported so the tests run it on every engine). */
export function chunkedToBase64Url(value: Uint8Array): string {
  const parts: string[] = []
  for (let offset = 0; offset < value.length; offset += BINARY_CHUNK) {
    parts.push(String.fromCharCode(...value.subarray(offset, offset + BINARY_CHUNK)))
  }
  return btoa(parts.join('')).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/u, '')
}

export function fromBase64Url(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/u.test(value)) throw new Error('Invalid Base64URL value')
  const native = (Uint8Array as unknown as NativeFromBase64).fromBase64
  if (native) {
    try { return native(value, { alphabet: 'base64url', lastChunkHandling: 'loose' }) } catch { throw new Error('Invalid Base64URL value') }
  }
  return chunkedFromBase64Url(value)
}

/** The path for engines without the built-in Base64 (exported so the tests run it on every engine). */
export function chunkedFromBase64Url(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/u.test(value)) throw new Error('Invalid Base64URL value')
  const padding = '='.repeat((4 - (value.length % 4)) % 4)
  let binary: string
  try {
    binary = atob(value.replaceAll('-', '+').replaceAll('_', '/') + padding)
  } catch {
    throw new Error('Invalid Base64URL value')
  }
  const bytes = new Uint8Array(binary.length)
  for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index)
  return bytes
}

export function randomBytes(length: number): Uint8Array {
  if (!Number.isSafeInteger(length) || length <= 0) throw new Error('Random byte length must be positive')
  const bytes = new Uint8Array(length)
  crypto.getRandomValues(bytes)
  return bytes
}

export async function sha256(value: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', value as BufferSource))
}

export async function sha256Hex(value: Uint8Array): Promise<string> {
  const digest = await sha256(value)
  return Array.from(digest, byte => byte.toString(16).padStart(2, '0')).join('')
}

export function constantTimeEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) return false
  let difference = 0
  for (let index = 0; index < left.length; index += 1) {
    difference |= left[index]! ^ right[index]!
  }
  return difference === 0
}

/** Crockford Base32 alphabet: no I, L, O, U so printed recovery codes are unambiguous to read and type. */
const CROCKFORD_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'

export function toCrockfordBase32(value: Uint8Array): string {
  let bits = 0
  let buffer = 0
  let result = ''
  for (const byte of value) {
    buffer = (buffer << 8) | byte
    bits += 8
    while (bits >= 5) {
      result += CROCKFORD_ALPHABET[(buffer >>> (bits - 5)) & 31]
      bits -= 5
    }
  }
  if (bits > 0) result += CROCKFORD_ALPHABET[(buffer << (5 - bits)) & 31]
  return result
}

/** Accepts lower case, separators (space, hyphen) and the common I/L→1, O→0 transcription slips. */
export function fromCrockfordBase32(value: string, expectedLength?: number): Uint8Array {
  const normalized = value.toUpperCase().replace(/[\s-]/gu, '').replace(/[IL]/gu, '1').replace(/O/gu, '0')
  if (!/^[0-9A-HJKMNP-TV-Z]*$/u.test(normalized)) throw new Error('Invalid Base32 value')
  const bytes: number[] = []
  let bits = 0
  let buffer = 0
  for (const character of normalized) {
    buffer = (buffer << 5) | CROCKFORD_ALPHABET.indexOf(character)
    bits += 5
    if (bits >= 8) {
      bytes.push((buffer >>> (bits - 8)) & 0xff)
      bits -= 8
    }
  }
  const result = Uint8Array.from(bytes)
  if (expectedLength !== undefined && result.length !== expectedLength) throw new Error('Base32 value has the wrong length')
  return result
}

const CRC32_TABLE = new Uint32Array(256).map((_, index) => {
  let value = index
  for (let bit = 0; bit < 8; bit += 1) value = value & 1 ? 0xedb88320 ^ (value >>> 1) : value >>> 1
  return value >>> 0
})

export function crc32(value: Uint8Array): number {
  let crc = 0xffffffff
  for (const byte of value) crc = CRC32_TABLE[(crc ^ byte) & 0xff]! ^ (crc >>> 8)
  return (crc ^ 0xffffffff) >>> 0
}
