import type { VaultSettings } from '../../core'
import { EFF_LARGE_WORDLIST } from './effLargeWordlist'
import { uniform } from './passphrase'
import { t, tKey } from '../../i18n/translate.ts'

// Username generator (1Password's and Bitwarden's "username generator"). Everything is drawn on the device with
// the same unbiased crypto draw as passphrases; nothing is sent anywhere (no alias-service APIs).

export type UsernameSeparator = '' | '_' | '.' | '-'
export type UsernameDigits = 0 | 2 | 3 | 4

export interface WordUsernameOptions {
  separator: UsernameSeparator
  /** 0 for none, otherwise exactly this many digits appended at the end. */
  digits: UsernameDigits
}

export const USERNAME_SEPARATORS: readonly { value: UsernameSeparator; label: string }[] = [
  { value: '_', label: tKey('下線（_）') }, { value: '.', label: tKey('ピリオド（.）') }, { value: '-', label: tKey('ハイフン（-）') }, { value: '', label: tKey('無し') },
]

/** Plain lower-case words only: the four hyphenated EFF words (t-shirt, yo-yo, ...) would blur the separator. */
export const USERNAME_WORDS: readonly string[] = Object.freeze(EFF_LARGE_WORDLIST.filter(word => /^[a-z]+$/.test(word)))

export function generateWordUsername(options: WordUsernameOptions): string {
  if (![0, 2, 3, 4].includes(options.digits)) throw new Error(t('数字は無しか2〜4桁にしてください。'))
  const pick = () => USERNAME_WORDS[uniform(USERNAME_WORDS.length)]!
  const digits = Array.from({ length: options.digits }, () => String(uniform(10))).join('')
  return `${pick()}${options.separator}${pick()}${digits}`
}

const TAG_ALPHABET = 'abcdefghijklmnopqrstuvwxyz' + Array.from({ length: 10 }, (_, digit) => String(digit)).join('')
const LOCAL_PART = /^[A-Za-z0-9._-]{1,64}$/
const DOMAIN_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/

/** The base address split into its local part (any "+tag" dropped) and lower-cased domain; throws on anything else. */
function splitBaseAddress(base: string): { local: string; domain: string } {
  const trimmed = base.trim()
  const parts = trimmed.split('@')
  if (parts.length !== 2) throw new Error(t('基のメールアドレスを name@example.com の形で入れてください。'))
  const local = parts[0]!.split('+')[0]!
  const domain = parts[1]!.toLowerCase()
  const labels = domain.split('.')
  if (!LOCAL_PART.test(local) || labels.length < 2 || !labels.every(label => DOMAIN_LABEL.test(label))) {
    throw new Error(t('基のメールアドレスを name@example.com の形で入れてください。'))
  }
  return { local, domain }
}

/** "name@example.com" -> "name+k3v9x2qa@example.com" (plus addressing; the provider must deliver "+" mail). */
export function generateEmailAlias(base: string, length = 8): string {
  if (!Number.isSafeInteger(length) || length < 6 || length > 8) throw new Error(t('別名の字数は6〜8字にしてください。'))
  const { local, domain } = splitBaseAddress(base)
  const tag = Array.from({ length }, () => TAG_ALPHABET[uniform(TAG_ALPHABET.length)]).join('')
  return `${local}+${tag}@${domain}`
}

export function isEmailAliasBase(base: string): boolean {
  try { splitBaseAddress(base); return true }
  catch { return false }
}

/** Kept in the encrypted personal document's settings, never in localStorage. */
export const EMAIL_ALIAS_BASE_SETTING = 'usernameGeneratorEmailBase'

export function emailAliasBaseFromSettings(settings: VaultSettings | undefined): string {
  const value = settings?.[EMAIL_ALIAS_BASE_SETTING]
  return typeof value === 'string' && isEmailAliasBase(value) ? value.trim() : ''
}

export function emailAliasBaseSettings(base: string): VaultSettings {
  return { [EMAIL_ALIAS_BASE_SETTING]: base.trim() }
}
