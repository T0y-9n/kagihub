/**
 * RFC 6238 TOTP for the `otp-secret` credential field.
 *
 * The field value is one canonical `otpauth://totp/...` URI so that the secret,
 * algorithm, digits and period travel through the same encrypted path as every
 * other field. Codes are generated only where the secret already is (PWA,
 * extension); nothing here talks to the broker, MCP, or a log.
 */

import { t } from '../i18n/translate.ts'

export type TotpAlgorithm = 'SHA1' | 'SHA256' | 'SHA512'
export type TotpDigits = 5 | 6 | 7 | 8
export type TotpEncoder = 'numeric' | 'steam'
export type OtpAuthType = 'totp' | 'hotp'

export interface TotpConfig {
  secret: string
  algorithm: TotpAlgorithm
  digits: TotpDigits
  period: number
  issuer: string
  account: string
  /** Missing means the ordinary numeric encoder used by older vaults. */
  encoder?: 'steam'
}

/** The hand-set shape of a numeric TOTP (KeePassXC "TOTP setup", KeePass OTP settings). */
export interface TotpSettings {
  algorithm: TotpAlgorithm
  digits: Exclude<TotpDigits, 5>
  period: number
}

export const DEFAULT_TOTP_SETTINGS: Readonly<TotpSettings> = Object.freeze({ algorithm: 'SHA1', digits: 6, period: 30 })

export interface TotpCode {
  code: string
  remainingSeconds: number
  period: number
  counter: number
}

export const TOTP_LIMITS = Object.freeze({
  minPeriod: 15,
  maxPeriod: 120,
  minSecretBytes: 10,
  maxSecretBytes: 128,
  maxLabelLength: 200,
})

export class TotpError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'TotpError'
  }
}

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
// Steam encoder and public vectors: KeePassXC 2bc4c186808a877226d3ec5bc1ed247d0dccc70e, src/core/Totp.cpp and tests/TestTotp.cpp.
const STEAM_ALPHABET = '23456789BCDFGHJKMNPQRTVWXY'
const HASH_NAMES: Record<TotpAlgorithm, string> = { SHA1: 'SHA-1', SHA256: 'SHA-256', SHA512: 'SHA-512' }

export function base32Decode(value: string): Uint8Array<ArrayBuffer> {
  const cleaned = value.toUpperCase().replace(/[\s-]/gu, '').replace(/=+$/u, '')
  if (cleaned.length === 0) throw new TotpError('TOTP secret is empty')
  const bytes: number[] = []
  let bits = 0
  let buffer = 0
  for (const character of cleaned) {
    const index = BASE32_ALPHABET.indexOf(character)
    if (index < 0) throw new TotpError('TOTP secret is not Base32')
    buffer = (buffer << 5) | index
    bits += 5
    if (bits >= 8) {
      bits -= 8
      bytes.push((buffer >>> bits) & 0xff)
    }
  }
  return new Uint8Array(bytes)
}

export function base32Encode(bytes: Uint8Array): string {
  let output = ''
  let bits = 0
  let buffer = 0
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte
    bits += 8
    while (bits >= 5) {
      bits -= 5
      output += BASE32_ALPHABET[(buffer >>> bits) & 0x1f]
    }
  }
  if (bits > 0) output += BASE32_ALPHABET[(buffer << (5 - bits)) & 0x1f]
  return output
}

function parseAlgorithm(value: string | null): TotpAlgorithm {
  const normalized = (value ?? 'SHA1').toUpperCase().replace(/-/gu, '')
  if (normalized === 'SHA1' || normalized === 'SHA256' || normalized === 'SHA512') return normalized
  throw new TotpError('TOTP algorithm must be SHA1, SHA256, or SHA512')
}

function parseDigits(value: string | null): Exclude<TotpDigits, 5> {
  if (value === null || value === '6') return 6
  if (value === '7') return 7
  if (value === '8') return 8
  throw new TotpError('TOTP digits must be 6, 7, or 8')
}

function parseEncoder(value: string | null): TotpConfig['encoder'] {
  if (value === null || value === '') return undefined
  if (value.toLowerCase() === 'steam') return 'steam'
  throw new TotpError('TOTP encoder is not supported')
}

function parsePeriod(value: string | null): number {
  if (value === null) return 30
  if (!/^[1-9][0-9]{0,2}$/u.test(value)) throw new TotpError('TOTP period is invalid')
  const period = Number(value)
  if (period < TOTP_LIMITS.minPeriod || period > TOTP_LIMITS.maxPeriod) {
    throw new TotpError(`TOTP period must be ${TOTP_LIMITS.minPeriod}-${TOTP_LIMITS.maxPeriod} seconds`)
  }
  return period
}

function normalizeSecret(value: string | null): string {
  if (!value) throw new TotpError('TOTP secret is required')
  const decoded = base32Decode(value)
  if (decoded.length < TOTP_LIMITS.minSecretBytes || decoded.length > TOTP_LIMITS.maxSecretBytes) {
    throw new TotpError(`TOTP secret must be ${TOTP_LIMITS.minSecretBytes}-${TOTP_LIMITS.maxSecretBytes} bytes`)
  }
  return value.toUpperCase().replace(/[\s-]/gu, '').replace(/=+$/u, '')
}

function cleanLabel(value: string): string {
  return [...value].filter((character) => { const code = character.codePointAt(0)!; return code > 0x1f && code !== 0x7f }).join('').trim().slice(0, TOTP_LIMITS.maxLabelLength)
}

/** Parses `otpauth://totp/Issuer:account?secret=...` into a validated configuration. */
export function parseOtpAuthUri(uri: string): TotpConfig {
  let parsed: URL
  try {
    parsed = new URL(uri.trim())
  } catch {
    throw new TotpError('otpauth URI is invalid')
  }
  if (parsed.protocol !== 'otpauth:') throw new TotpError('Only otpauth:// URIs are accepted')
  if (parsed.hostname.toLowerCase() !== 'totp' && parsed.host.toLowerCase() !== 'totp') throw new TotpError('Only TOTP is supported')
  const label = cleanLabel(decodeURIComponent(parsed.pathname.replace(/^\/+/u, '')))
  const separator = label.indexOf(':')
  const labelIssuer = separator >= 0 ? label.slice(0, separator).trim() : ''
  const account = separator >= 0 ? label.slice(separator + 1).trim() : label
  const params = parsed.searchParams
  const issuer = cleanLabel(params.get('issuer') ?? labelIssuer)
  const encoder = parseEncoder(params.get('encoder'))
  const algorithm = parseAlgorithm(params.get('algorithm'))
  const period = parsePeriod(params.get('period'))
  const digits = encoder === 'steam'
    ? (params.get('digits') === null || params.get('digits') === '5' ? 5 : (() => { throw new TotpError('Steam TOTP digits must be 5') })())
    : parseDigits(params.get('digits'))
  if (encoder === 'steam' && algorithm !== 'SHA1') throw new TotpError('Steam TOTP algorithm must be SHA1')
  if (encoder === 'steam' && period !== 30) throw new TotpError('Steam TOTP period must be 30 seconds')
  return {
    secret: normalizeSecret(params.get('secret')),
    algorithm,
    digits,
    period,
    issuer,
    account: cleanLabel(account),
    ...(encoder ? { encoder } : {}),
  }
}

/** Builds the canonical URI stored in the `otp-secret` field. */
export function toOtpAuthUri(config: TotpConfig): string {
  const steam = config.encoder === 'steam'
  const label = config.issuer ? `${config.issuer}:${config.account}` : config.account
  const params = new URLSearchParams()
  params.set('secret', config.secret)
  if (config.issuer) params.set('issuer', config.issuer)
  params.set('algorithm', steam ? 'SHA1' : config.algorithm)
  params.set('digits', String(steam ? 5 : config.digits))
  params.set('period', String(steam ? 30 : config.period))
  if (steam) params.set('encoder', 'steam')
  return `otpauth://totp/${encodeURIComponent(label)}?${params.toString()}`
}

function normalizeHotpUri(uri: string): string {
  let parsed: URL
  try { parsed = new URL(uri.trim()) }
  catch { throw new TotpError(t('otpauth URIを読めません')) }
  if (parsed.protocol !== 'otpauth:' || parsed.hostname.toLowerCase() !== 'hotp') throw new TotpError(t('HOTPの文字列ではありません'))
  const label = cleanLabel(decodeURIComponent(parsed.pathname.replace(/^\/+/, '')))
  const separator = label.indexOf(':')
  const labelIssuer = separator >= 0 ? label.slice(0, separator).trim() : ''
  const account = cleanLabel(separator >= 0 ? label.slice(separator + 1) : label)
  const issuer = cleanLabel(parsed.searchParams.get('issuer') ?? labelIssuer)
  const counterText = parsed.searchParams.get('counter')
  if (!counterText || !/^(?:0|[1-9][0-9]{0,19})$/u.test(counterText) || BigInt(counterText) > 0xffffffffffffffffn) {
    throw new TotpError(t('HOTPのカウンターが不正です'))
  }
  const params = new URLSearchParams()
  params.set('secret', normalizeSecret(parsed.searchParams.get('secret')))
  if (issuer) params.set('issuer', issuer)
  params.set('algorithm', parseAlgorithm(parsed.searchParams.get('algorithm')))
  params.set('digits', String(parseDigits(parsed.searchParams.get('digits'))))
  params.set('counter', BigInt(counterText).toString())
  return `otpauth://hotp/${encodeURIComponent(issuer ? `${issuer}:${account}` : account)}?${params.toString()}`
}

/** Identifies the OTP URI type without exposing its secret. Validation stays in the type-specific parser. */
export function otpTypeFromField(value: string): OtpAuthType | null {
  if (!value || value.trim() === '') return null
  let parsed: URL
  try { parsed = new URL(value.trim()) } catch { return null }
  if (parsed.protocol !== 'otpauth:') return null
  const type = parsed.hostname.toLowerCase()
  return type === 'hotp' || type === 'totp' ? type : null
}

function checkedSettings(settings: TotpSettings): TotpSettings {
  // Run the hand-set values through the same validators as a URI so both paths share one set of limits.
  return {
    algorithm: parseAlgorithm(String(settings.algorithm)),
    digits: parseDigits(String(settings.digits)),
    period: parsePeriod(String(settings.period)),
  }
}

/**
 * Accepts either an `otpauth://totp/...` URI (QR or pasted) or a bare Base32
 * secret typed by hand, and returns the canonical URI. Blank input means "no TOTP".
 * `settings` (the editor's digits/period/algorithm) shapes a numeric TOTP only;
 * Steam stays SHA1/5/30 and an HOTP URI keeps its own values.
 */
export function normalizeTotpInput(input: string, defaults: { issuer?: string; account?: string; encoder?: TotpEncoder; settings?: TotpSettings } = {}): string {
  const trimmed = input.trim()
  if (trimmed === '') return ''
  // Checked only where applied, so a half-typed hidden period never blocks a Steam or HOTP value.
  const settings = (): TotpSettings | undefined => defaults.settings ? checkedSettings(defaults.settings) : undefined
  if (/^otpauth:/iu.test(trimmed)) {
    let url: URL
    try { url = new URL(trimmed) } catch { throw new TotpError('otpauth URI is invalid') }
    // HOTP keeps its counter and never takes the Steam encoder; the encoder choice applies to TOTP only.
    if (url.hostname.toLowerCase() === 'hotp') return normalizeHotpUri(trimmed)
    const parsed = parseOtpAuthUri(trimmed)
    if (defaults.encoder === 'steam') return toOtpAuthUri({ ...parsed, algorithm: 'SHA1', digits: 5, period: 30, encoder: 'steam' })
    if (defaults.encoder === 'numeric' && parsed.encoder === 'steam') {
      return toOtpAuthUri({ ...parsed, ...(settings() ?? DEFAULT_TOTP_SETTINGS), encoder: undefined })
    }
    if (parsed.encoder === 'steam') return toOtpAuthUri(parsed)
    const chosen = settings()
    return toOtpAuthUri(chosen ? { ...parsed, ...chosen } : parsed)
  }
  const steam = defaults.encoder === 'steam'
  const config: TotpConfig = {
    secret: normalizeSecret(trimmed),
    ...(steam ? { algorithm: 'SHA1', digits: 5, period: 30 } : (settings() ?? DEFAULT_TOTP_SETTINGS)),
    issuer: cleanLabel(defaults.issuer ?? ''),
    account: cleanLabel(defaults.account ?? ''),
    ...(steam ? { encoder: 'steam' } : {}),
  }
  return toOtpAuthUri(config)
}

/**
 * Reads digits/period/algorithm from a pasted numeric `otpauth://totp/` URI so the
 * editor can fill its choices. Anything else (a bare secret, an incomplete URI,
 * Steam, HOTP) returns null and the editor keeps what is selected.
 */
export function totpSettingsFromInput(input: string): TotpSettings | null {
  if (otpTypeFromField(input) !== 'totp') return null
  try {
    const config = parseOtpAuthUri(input)
    if (config.encoder === 'steam') return null
    return { algorithm: config.algorithm, digits: config.digits as TotpSettings['digits'], period: config.period }
  } catch {
    return null
  }
}

export function totpConfigFromField(value: string): TotpConfig | null {
  if (!value || value.trim() === '') return null
  return parseOtpAuthUri(value)
}

function counterBytes(counter: number): Uint8Array<ArrayBuffer> {
  const bytes = new Uint8Array(8)
  let remaining = counter
  for (let index = 7; index >= 0; index -= 1) {
    bytes[index] = remaining % 256
    remaining = Math.floor(remaining / 256)
  }
  return bytes
}

async function hotpValue(secret: Uint8Array<ArrayBuffer>, counter: number, algorithm: TotpAlgorithm): Promise<number> {
  if (!Number.isSafeInteger(counter) || counter < 0) throw new TotpError('HOTP counter is invalid')
  const key = await crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: HASH_NAMES[algorithm] }, false, ['sign'])
  const digest = new Uint8Array(await crypto.subtle.sign('HMAC', key, counterBytes(counter)))
  const offset = digest[digest.length - 1]! & 0x0f
  const binary = ((digest[offset]! & 0x7f) << 24) | ((digest[offset + 1]! & 0xff) << 16) | ((digest[offset + 2]! & 0xff) << 8) | (digest[offset + 3]! & 0xff)
  return binary
}

/** RFC 4226 HOTP with RFC 6238 hash agility. */
export async function hotp(secret: Uint8Array<ArrayBuffer>, counter: number, algorithm: TotpAlgorithm, digits: Exclude<TotpDigits, 5>): Promise<string> {
  const binary = await hotpValue(secret, counter, algorithm)
  return String(binary % 10 ** digits).padStart(digits, '0')
}

function encodeSteam(binary: number): string {
  let value = binary
  let output = ''
  for (let index = 0; index < 5; index += 1) {
    output += STEAM_ALPHABET[value % STEAM_ALPHABET.length]
    value = Math.floor(value / STEAM_ALPHABET.length)
  }
  return output
}

export async function generateTotp(config: TotpConfig, nowMs = Date.now()): Promise<TotpCode> {
  const seconds = Math.floor(nowMs / 1000)
  const counter = Math.floor(seconds / config.period)
  const secret = base32Decode(config.secret)
  const code = config.encoder === 'steam'
    ? encodeSteam(await hotpValue(secret, counter, 'SHA1'))
    : await hotp(secret, counter, config.algorithm, config.digits as Exclude<TotpDigits, 5>)
  return { code, remainingSeconds: config.period - (seconds % config.period), period: config.period, counter }
}

export function formatTotpCode(code: string): string {
  if (/^[0-9]{8}$/u.test(code)) return `${code.slice(0, 4)} ${code.slice(4)}`
  if (/^[0-9]{6}$/u.test(code)) return `${code.slice(0, 3)} ${code.slice(3)}`
  return code
}
