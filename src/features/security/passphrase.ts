import { EFF_LARGE_WORDLIST } from './effLargeWordlist'
import { t, tKey } from '../../i18n/translate.ts'

// Passphrase generator (KeePass's word lists and 1Password's "memorable password").
// Words are drawn uniformly from the EFF large wordlist with crypto randomness.
export type PassphraseSeparator = '-' | ' ' | '.' | '_'

export interface PassphraseOptions {
  /** 4 to 10 words; 6 gives about 77 bits. */
  words: number
  separator: PassphraseSeparator
  /** Upper-case the first letter of every word (adds no strength, only satisfies sites that ask for capitals). */
  capitalize: boolean
  /** Append one random digit to one random word (for sites that ask for a number). */
  number: boolean
}

export const PASSPHRASE_SEPARATORS: readonly { value: PassphraseSeparator; label: string }[] = [
  { value: '-', label: tKey('ハイフン（-）') }, { value: ' ', label: tKey('空白') }, { value: '.', label: tKey('ピリオド（.）') }, { value: '_', label: tKey('下線（_）') },
]

const RANGE = 2 ** 32

/** A uniform integer in [0, bound): 32-bit draws above the largest multiple of bound are thrown away, so no value is favoured. */
export function uniform(bound: number): number {
  if (!Number.isSafeInteger(bound) || bound < 1 || bound > RANGE) throw new RangeError('bound must be an integer from 1 to 2^32')
  const limit = RANGE - (RANGE % bound)
  const cell = new Uint32Array(1)
  for (;;) {
    crypto.getRandomValues(cell)
    if (cell[0] < limit) return cell[0] % bound
  }
}

export function generatePassphrase(options: PassphraseOptions): string {
  if (!Number.isSafeInteger(options.words) || options.words < 4 || options.words > 10) throw new Error(t('単語の数は4〜10個にしてください。'))
  const words = Array.from({ length: options.words }, () => EFF_LARGE_WORDLIST[uniform(EFF_LARGE_WORDLIST.length)])
    .map(word => options.capitalize ? word[0].toUpperCase() + word.slice(1) : word)
  if (options.number) {
    const at = uniform(words.length)
    words[at] += String(uniform(10))
  }
  return words.join(options.separator)
}

/** Strength in bits for these options, counting only what an attacker who knows the method cannot guess. */
export function passphraseBits(options: PassphraseOptions): number {
  return options.words * Math.log2(EFF_LARGE_WORDLIST.length) + (options.number ? Math.log2(10) : 0)
}
