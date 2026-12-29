import { describe, expect, it } from 'vitest'
import { chunkedFromBase64Url, chunkedToBase64Url, fromBase64Url, toBase64Url } from './encoding'

// The vault envelope and every attached file go through these two functions, so the output must not
// change when they are made faster (2026-12-01: a 4 MB file made each save take seconds).
// The public pair prefers the engine's own Uint8Array base64 (WebView2 has it, Node 24 does not), so the
// chunked fallback is also run by name to keep it covered on engines where the public pair skips it.
const pairs = [
  ['public', toBase64Url, fromBase64Url],
  ['chunked fallback', chunkedToBase64Url, chunkedFromBase64Url],
] as const

describe.each(pairs)('Base64URL (%s)', (_name, encode, decode) => {
  it('matches the RFC 4648 test vectors in the URL-safe alphabet without padding', () => {
    const vectors: Array<[string, string]> = [['', ''], ['f', 'Zg'], ['fo', 'Zm8'], ['foo', 'Zm9v'], ['foob', 'Zm9vYg'], ['fooba', 'Zm9vYmE'], ['foobar', 'Zm9vYmFy']]
    for (const [text, encoded] of vectors) {
      expect(encode(new TextEncoder().encode(text))).toBe(encoded)
      expect(new TextDecoder().decode(decode(encoded))).toBe(text)
    }
    expect(encode(new Uint8Array([0xfb, 0xff, 0xbf]))).toBe('-_-_')
  })

  it('round-trips every byte value and lengths across the chunk boundary', () => {
    const all = Uint8Array.from({ length: 256 }, (_, index) => index)
    expect(decode(encode(all))).toEqual(all)
    for (const length of [0x7fff, 0x8000, 0x8001, 0x8000 * 3 + 2]) {
      const bytes = Uint8Array.from({ length }, (_, index) => (index * 0x9e3779b1) >>> 24)
      const encoded = encode(bytes)
      expect(encoded === Buffer.from(bytes).toString('base64url')).toBe(true)
      expect(Buffer.from(decode(encoded)).equals(Buffer.from(bytes))).toBe(true)
    }
  })

  it('round-trips a 5 MB attachment-sized buffer', () => {
    const bytes = new Uint8Array(5 * 1024 * 1024)
    for (let index = 0; index < bytes.length; index++) bytes[index] = (index * 0x9e3779b1) >>> 24
    const encoded = encode(bytes)
    expect(encoded === Buffer.from(bytes).toString('base64url')).toBe(true)
    expect(Buffer.from(decode(encoded)).equals(Buffer.from(bytes))).toBe(true)
  })

  it('still refuses text outside the alphabet', () => {
    expect(() => decode('ab+c')).toThrow('Invalid Base64URL value')
    expect(() => decode('ab=c')).toThrow('Invalid Base64URL value')
  })
})
