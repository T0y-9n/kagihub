import { describe, expect, it } from 'vitest'
import { base32Decode, base32Encode, DEFAULT_TOTP_SETTINGS, formatTotpCode, generateTotp, hotp, normalizeTotpInput, parseOtpAuthUri, toOtpAuthUri, totpSettingsFromInput, TotpError } from './totp'

import { KEEPASSXC_STEAM, RFC4226, RFC6238, SEED_ASCII, SEED_BASE32 } from '../../test/fixtures/rfc-otp-vectors.mjs'

const encoder = new TextEncoder()
const SEED_SHA1 = encoder.encode(SEED_ASCII.SHA1)
const SEED_SHA256 = encoder.encode(SEED_ASCII.SHA256)
const SEED_SHA512 = encoder.encode(SEED_ASCII.SHA512)
const PUBLIC_STEAM_BASE32 = KEEPASSXC_STEAM.base32
const PUBLIC_STEAM_URI = `otpauth://totp/Steam%3Atest?secret=${PUBLIC_STEAM_BASE32}&issuer=Steam&algorithm=SHA1&digits=5&period=30&encoder=steam`

describe('RFC 6238 TOTP', () => {
  it.each(RFC6238)('matches Appendix B at T=$seconds for SHA1/SHA256/SHA512', async (vector) => {
    const now = vector.seconds * 1000
    const sha1 = await generateTotp({ secret: base32Encode(SEED_SHA1), algorithm: 'SHA1', digits: 8, period: 30, issuer: '', account: '' }, now)
    const sha256 = await generateTotp({ secret: base32Encode(SEED_SHA256), algorithm: 'SHA256', digits: 8, period: 30, issuer: '', account: '' }, now)
    const sha512 = await generateTotp({ secret: base32Encode(SEED_SHA512), algorithm: 'SHA512', digits: 8, period: 30, issuer: '', account: '' }, now)
    expect(sha1.code).toBe(vector.SHA1)
    expect(sha256.code).toBe(vector.SHA256)
    expect(sha512.code).toBe(vector.SHA512)
    expect(sha1.remainingSeconds).toBe(30 - (vector.seconds % 30))
  })

  it('matches RFC 4226 Appendix D six-digit HOTP values', async () => {
    for (let counter = 0; counter < RFC4226.length; counter += 1) {
      expect(await hotp(SEED_SHA1, counter, 'SHA1', 6)).toBe(RFC4226[counter])
    }
    const viaTotp = await generateTotp({ secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', algorithm: 'SHA1', digits: 6, period: 30, issuer: '', account: '' }, 9 * 30 * 1000)
    expect(viaTotp.code).toBe('520489')
  })

  it('round-trips Base32 and tolerates spaces, hyphens, lower case, and padding', () => {
    expect(base32Encode(SEED_SHA1)).toBe('GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ')
    expect(base32Decode('gezd gnbv-gy3t qojq gezd gnbv gy3t qojq====')).toEqual(SEED_SHA1)
    expect(() => base32Decode('GEZD1')).toThrow(TotpError)
  })

  it('parses otpauth URIs, applies defaults, and produces one canonical field value', () => {
    const config = parseOtpAuthUri('otpauth://totp/Example:alice%40example.test?secret=gezdgnbvgy3tqojqgezdgnbvgy3tqojq&issuer=Example')
    expect(config).toEqual({ secret: 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ', algorithm: 'SHA1', digits: 6, period: 30, issuer: 'Example', account: 'alice@example.test' })
    expect(toOtpAuthUri(config)).toBe('otpauth://totp/Example%3Aalice%40example.test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example&algorithm=SHA1&digits=6&period=30')
    expect(parseOtpAuthUri(toOtpAuthUri(config))).toEqual(config)
    expect(parseOtpAuthUri('otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=sha-512&digits=8&period=60')).toMatchObject({ algorithm: 'SHA512', digits: 8, period: 60 })
  })

  it('normalizes a hand-typed secret into the canonical URI and rejects unsafe parameters', () => {
    expect(normalizeTotpInput(' gezd gnbv gy3t qojq gezd gnbv gy3t qojq ', { issuer: 'n8n', account: 'owner' }))
      .toBe('otpauth://totp/n8n%3Aowner?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=n8n&algorithm=SHA1&digits=6&period=30')
    expect(normalizeTotpInput('   ')).toBe('')
    for (const bad of [
      'otpauth://hotp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
      'otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=9',
      'otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&period=5',
      'otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=MD5',
      'otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&encoder=unknown',
      'otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&encoder=steam&algorithm=SHA256',
      'otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&encoder=steam&period=60',
      'otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&encoder=steam&digits=6',
      'otpauth://totp/x?secret=GEZD',
      'https://example.test/?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ',
      'not base32!',
    ]) expect(() => normalizeTotpInput(bad), bad).toThrow(TotpError)
  })

  it('keeps a validated HOTP URI importable without treating it as a generated TOTP', () => {
    const normalized = normalizeTotpInput(`otpauth://hotp/Switch%3Aoperator?secret=${base32Encode(SEED_SHA1)}&issuer=Switch&algorithm=SHA256&digits=8&counter=7`)
    const parsed = new URL(normalized)
    expect([parsed.hostname, parsed.searchParams.get('issuer'), parsed.searchParams.get('algorithm'), parsed.searchParams.get('digits'), parsed.searchParams.get('counter')])
      .toEqual(['hotp', 'Switch', 'SHA256', '8', '7'])
    expect(() => parseOtpAuthUri(normalized)).toThrow(TotpError)
  })

  it('keeps an HOTP URI as HOTP even when the Steam encoder is chosen', () => {
    const normalized = normalizeTotpInput(`otpauth://hotp/Switch%3Aoperator?secret=${base32Encode(SEED_SHA1)}&counter=3`, { encoder: 'steam' })
    const parsed = new URL(normalized)
    expect([parsed.hostname, parsed.searchParams.get('digits'), parsed.searchParams.get('counter'), parsed.searchParams.has('encoder')])
      .toEqual(['hotp', '6', '3', false])
  })

  it('matches the public KeePassXC Steam Guard reference values', async () => {
    const config = parseOtpAuthUri(PUBLIC_STEAM_URI)
    expect(config).toEqual(expect.objectContaining({ algorithm: 'SHA1', digits: 5, period: 30, encoder: 'steam' }))
    expect((await generateTotp(config, 1_511_200_518_000)).code).toBe('FR8RV')
    expect((await generateTotp(config, 1_511_200_714_000)).code).toBe('9P3VP')
    expect(toOtpAuthUri(config)).toContain('encoder=steam')
  })

  it('changes a bare or saved setting between numeric and Steam encoders', () => {
    const fromBare = parseOtpAuthUri(normalizeTotpInput(PUBLIC_STEAM_BASE32, { issuer: 'Steam', account: 'test', encoder: 'steam' }))
    expect(fromBare).toEqual(expect.objectContaining({ encoder: 'steam', algorithm: 'SHA1', digits: 5, period: 30 }))

    const fromNumeric = parseOtpAuthUri(normalizeTotpInput(
      `otpauth://totp/Steam:test?secret=${PUBLIC_STEAM_BASE32}`,
      { encoder: 'steam' },
    ))
    expect(fromNumeric).toEqual(expect.objectContaining({ encoder: 'steam', algorithm: 'SHA1', digits: 5, period: 30 }))

    const backToNumeric = parseOtpAuthUri(normalizeTotpInput(PUBLIC_STEAM_URI, { encoder: 'numeric' }))
    expect(backToNumeric).toEqual(expect.objectContaining({ algorithm: 'SHA1', digits: 6, period: 30 }))
    expect(backToNumeric.encoder).toBeUndefined()
  })

  it('matches the hand-checked HMAC value and five base-26 divisions', async () => {
    const counter = 50_373_350n
    const counterBlock = new Uint8Array(8)
    new DataView(counterBlock.buffer).setBigUint64(0, counter)
    const key = await crypto.subtle.importKey('raw', base32Decode(PUBLIC_STEAM_BASE32), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign'])
    const digest = new Uint8Array(await crypto.subtle.sign('HMAC', key, counterBlock))
    expect([...digest].map((byte) => byte.toString(16).padStart(2, '0')).join('')).toBe('26e17f9378f9606aa7827cee79b85a4b0e8fa58c')
    const offset = digest.at(-1)! & 0x0f
    const binary = ((digest[offset]! & 0x7f) << 24) | ((digest[offset + 1]! & 0xff) << 16) |
      ((digest[offset + 2]! & 0xff) << 8) | (digest[offset + 3]! & 0xff)
    expect(offset).toBe(12)
    expect(binary).toBe(2_042_124_875)
    expect([binary % 26, Math.floor(binary / 26) % 26, Math.floor(binary / 26 ** 2) % 26,
      Math.floor(binary / 26 ** 3) % 26, Math.floor(binary / 26 ** 4) % 26]).toEqual([11, 20, 6, 20, 22])
    expect((await generateTotp(parseOtpAuthUri(PUBLIC_STEAM_URI), Number(counter * 30n) * 1000)).code).toBe('FR8RV')
  })

  it('keeps Steam codes as five ungrouped characters in the detail preview', () => {
    expect(formatTotpCode('FR8RV')).toBe('FR8RV')
    expect(formatTotpCode('123456')).toBe('123 456')
    expect(formatTotpCode('12345678')).toBe('1234 5678')
  })
})

describe('manual TOTP settings (KeePassXC TOTP setup / KeePass OTP settings)', () => {
  it('generates seven-digit codes that are the last seven digits of the RFC 6238 Appendix B values', async () => {
    for (const vector of RFC6238) {
      const now = vector.seconds * 1000
      for (const algorithm of ['SHA1', 'SHA256', 'SHA512'] as const) {
        const rfc6238Seed = SEED_BASE32[algorithm]
        const config = parseOtpAuthUri(`otpauth://totp/x?secret=${rfc6238Seed}&algorithm=${algorithm}&digits=7&period=30`)
        expect(config.digits).toBe(7)
        expect((await generateTotp(config, now)).code, `${algorithm} T=${vector.seconds}`).toBe(vector[algorithm].slice(-7))
      }
    }
  })

  it('uses 6 digits, 30 seconds and SHA1 as the defaults for a bare secret', () => {
    expect(DEFAULT_TOTP_SETTINGS).toEqual({ algorithm: 'SHA1', digits: 6, period: 30 })
    expect(parseOtpAuthUri(normalizeTotpInput(SEED_BASE32.SHA1, { settings: DEFAULT_TOTP_SETTINGS })))
      .toMatchObject({ algorithm: 'SHA1', digits: 6, period: 30 })
  })

  it('applies the chosen digits, period and algorithm to a bare secret', async () => {
    const rfc6238Seed = SEED_BASE32.SHA512
    const uri = normalizeTotpInput(rfc6238Seed, { issuer: 'Lab', account: 'operator', settings: { algorithm: 'SHA512', digits: 8, period: 60 } })
    expect(parseOtpAuthUri(uri)).toMatchObject({ algorithm: 'SHA512', digits: 8, period: 60, issuer: 'Lab', account: 'operator' })
    // RFC 6238 T=59 with period 30 is counter 1; period 60 at T=119 is the same counter 1.
    expect((await generateTotp(parseOtpAuthUri(uri), 119_000)).code).toBe(RFC6238[0]!.SHA512)
  })

  it('lets the chosen settings replace the ones in a pasted numeric URI', () => {
    const pasted = `otpauth://totp/Lab:operator?secret=${SEED_BASE32.SHA256}&algorithm=SHA1&digits=6&period=30`
    expect(parseOtpAuthUri(normalizeTotpInput(pasted, { settings: { algorithm: 'SHA256', digits: 7, period: 45 } })))
      .toMatchObject({ algorithm: 'SHA256', digits: 7, period: 45, issuer: 'Lab', account: 'operator' })
  })

  it('keeps Steam and HOTP shapes when settings are given', () => {
    const steam = parseOtpAuthUri(normalizeTotpInput(KEEPASSXC_STEAM.base32, { encoder: 'steam', settings: { algorithm: 'SHA512', digits: 8, period: 60 } }))
    expect(steam).toMatchObject({ encoder: 'steam', algorithm: 'SHA1', digits: 5, period: 30 })
    const hotpUri = normalizeTotpInput(`otpauth://hotp/x?secret=${SEED_BASE32.SHA1}&digits=8&counter=2`, { settings: { algorithm: 'SHA256', digits: 6, period: 60 } })
    expect(new URL(hotpUri).searchParams.get('digits')).toBe('8')
    expect(new URL(hotpUri).searchParams.get('algorithm')).toBe('SHA1')
  })

  it('does not let a half-typed hidden period block a Steam or HOTP value', () => {
    const halfTyped = { algorithm: 'SHA1', digits: 6, period: Number.NaN } as const
    expect(parseOtpAuthUri(normalizeTotpInput(KEEPASSXC_STEAM.base32, { encoder: 'steam', settings: halfTyped }))).toMatchObject({ encoder: 'steam' })
    expect(new URL(normalizeTotpInput(`otpauth://hotp/x?secret=${SEED_BASE32.SHA1}&counter=2`, { settings: halfTyped })).hostname).toBe('hotp')
  })

  it('rejects chosen settings outside 6-8 digits and 15-120 seconds', () => {
    for (const settings of [
      { algorithm: 'SHA1', digits: 9, period: 30 },
      { algorithm: 'SHA1', digits: 6, period: 10 },
      { algorithm: 'SHA1', digits: 6, period: 121 },
      { algorithm: 'SHA1', digits: 6, period: 30.5 },
    ]) expect(() => normalizeTotpInput(SEED_BASE32.SHA1, { settings: settings as never }), JSON.stringify(settings)).toThrow(TotpError)
  })

  it('reads the settings of a pasted numeric URI so the editor can fill its choices', () => {
    expect(totpSettingsFromInput(`otpauth://totp/x?secret=${SEED_BASE32.SHA1}&algorithm=SHA512&digits=7&period=60`))
      .toEqual({ algorithm: 'SHA512', digits: 7, period: 60 })
    expect(totpSettingsFromInput(`otpauth://totp/x?secret=${SEED_BASE32.SHA1}`)).toEqual(DEFAULT_TOTP_SETTINGS)
    expect(totpSettingsFromInput(SEED_BASE32.SHA1)).toBeNull()
    expect(totpSettingsFromInput('otpauth://totp/x?secret=GEZD')).toBeNull()
    expect(totpSettingsFromInput(`otpauth://hotp/x?secret=${SEED_BASE32.SHA1}&counter=1`)).toBeNull()
    expect(totpSettingsFromInput(`otpauth://totp/Steam:test?secret=${KEEPASSXC_STEAM.base32}&encoder=steam`)).toBeNull()
  })

  it('shows a seven-digit code without grouping', () => {
    expect(formatTotpCode('4287082')).toBe('4287082')
  })
})
