// Pattern-aware password strength in bits: a small version of the zxcvbn idea (also behind KeePassXC's
// estimate). The password is split into pieces; a piece that is a known word, a keyboard walk, a repeat, a run
// like "abcd" or a date costs only the few bits needed to guess which one it is, any other character costs
// log2 of the character pool, and the cheapest split wins. Pure and local: nothing here leaves the machine.
import { COMMON_PASSWORD_WORDS } from './commonPasswordWords'
import { EFF_LARGE_WORDLIST } from './effLargeWordlist'

export type PasswordPatternKind = 'dictionary' | 'keyboard' | 'repeat' | 'sequence' | 'date'

export interface PasswordPattern {
  kind: PasswordPatternKind
  /** Code point offsets of the piece, end exclusive. */
  start: number
  end: number
}

export interface PasswordEstimate {
  bits: number
  /** The patterns the cheapest split used, left to right. Pieces counted as plain characters are not listed. */
  patterns: PasswordPattern[]
}

interface Match extends PasswordPattern { bits: number }

/** Longer inputs are scored on this prefix and every further character counts at full brute-force price. */
const ANALYZED_LENGTH = 100
const MAX_REPEAT_BLOCK = 32

// ---- Dictionaries -------------------------------------------------------------------------------------

const commonWords = new Set(COMMON_PASSWORD_WORDS)
const effWords = new Set(EFF_LARGE_WORDLIST)
const COMMON_WORD_BITS = Math.log2(commonWords.size)
const EFF_WORD_BITS = Math.log2(effWords.size)
// Three-character pieces turn up by chance in random strings too often to be worth the noise, so every pattern
// starts at four characters.
const MIN_PATTERN_LENGTH = 4

const MAX_WORD_LENGTH = Math.max(...[...commonWords, ...effWords].map(word => word.length))

const LEET_SHARED: Record<string, string> = { '@': 'a', '4': 'a', '8': 'b', '3': 'e', '9': 'g', '0': 'o', '$': 's', '5': 's', '7': 't', '+': 't', '2': 'z' }
// '1', '!' and '|' stand for either i or l, so the word is looked up under both readings.
const LEET_READINGS: ReadonlyArray<Record<string, string>> = [
  { ...LEET_SHARED, '1': 'i', '!': 'i', '|': 'i' },
  { ...LEET_SHARED, '1': 'l', '!': 'l', '|': 'l' },
]

function wordBits(word: string): number | undefined {
  let bits: number | undefined
  if (word.length >= MIN_PATTERN_LENGTH && commonWords.has(word)) bits = COMMON_WORD_BITS
  if (word.length >= MIN_PATTERN_LENGTH && effWords.has(word)) bits = Math.min(bits ?? Infinity, EFF_WORD_BITS)
  return bits
}

function binomial(n: number, k: number): number {
  let result = 1
  for (let index = 1; index <= k; index += 1) result = (result * (n - k + index)) / index
  return result
}

/**
 * Bits to say which `marked` of `total` positions are special (upper case, shifted, substituted): nothing when
 * none are, one bit for all of them or for just the first or last, otherwise the count of such choices.
 */
function variationBits(total: number, marked: number, edgeOnly = false): number {
  if (marked === 0) return 0
  if (marked === total || edgeOnly) return 1
  let choices = 0
  for (let index = 1; index <= Math.min(marked, total - marked); index += 1) choices += binomial(total, index)
  return Math.log2(choices)
}

function caseBits(characters: readonly string[]): number {
  const letters = characters.filter(character => character.toLowerCase() !== character.toUpperCase())
  const upper = letters.filter(character => character !== character.toLowerCase())
  const edgeOnly = upper.length === 1 && (letters[0] === upper[0] || letters[letters.length - 1] === upper[0])
  return variationBits(letters.length, upper.length, edgeOnly)
}

function dictionaryMatches(characters: readonly string[]): Match[] {
  const lower = characters.map(character => character.toLowerCase())
  const readings = [lower, ...LEET_READINGS.map(table => lower.map(character => table[character] ?? character))]
  const matches: Match[] = []
  const last = Math.min(lower.length, MAX_WORD_LENGTH)
  for (let start = 0; start + MIN_PATTERN_LENGTH <= lower.length; start += 1) {
    const best = new Array<number>(last + 1).fill(Infinity)
    // Grow each reading one character at a time instead of slicing and joining every (start, end) pair:
    // this loop runs for every start and dominates the cost on long passwords.
    for (const reading of readings) {
      let forward = ''
      let backward = ''
      let substituted = 0
      for (let end = start; end < Math.min(lower.length, start + MAX_WORD_LENGTH); end += 1) {
        forward += reading[end]
        backward = reading[end] + backward
        if (reading[end] !== lower[end]) substituted += 1
        const length = end + 1 - start
        if (length < MIN_PATTERN_LENGTH) continue
        const ahead = wordBits(forward)
        if (ahead !== undefined) best[length] = Math.min(best[length]!, ahead + substituted)
        const behind = wordBits(backward)
        if (behind !== undefined) best[length] = Math.min(best[length]!, behind + substituted + 1)
      }
    }
    best.forEach((bits, length) => {
      if (bits < Infinity) matches.push({ kind: 'dictionary', start, end: start + length, bits: bits + caseBits(characters.slice(start, start + length)) })
    })
  }
  return matches
}

// ---- Keyboard walks ------------------------------------------------------------------------------------

interface Key { row: number; x: number; shifted: boolean }

// Each row is [unshifted, shifted, x of its first key]; the offsets follow the physical stagger, so a key
// touches the keys of the next row within one key width. '\0' marks a key with nothing on Shift.
const LAYOUTS: ReadonlyArray<ReadonlyArray<readonly [string, string, number]>> = [
  // US
  [['`1234567890-=', '~!@#$%^&*()_+', 0], ['qwertyuiop[]\\', 'QWERTYUIOP{}|', 1.5], ['asdfghjkl;\'', 'ASDFGHJKL:"', 1.75], ['zxcvbnm,./', 'ZXCVBNM<>?', 2.25]],
  // JIS
  [['1234567890-^\\', '!"#$%&\'()\0=~|', 1], ['qwertyuiop@[', 'QWERTYUIOP`{', 1.5], ['asdfghjkl;:]', 'ASDFGHJKL+*}', 1.75], ['zxcvbnm,./\\', 'ZXCVBNM<>?_', 2.25]],
]

const keyboards = LAYOUTS.map(rows => {
  const keys = new Map<string, Key>()
  rows.forEach(([plain, shifted, offset], row) => {
    Array.from(plain).forEach((character, index) => { if (!keys.has(character)) keys.set(character, { row, x: offset + index, shifted: false }) })
    Array.from(shifted).forEach((character, index) => { if (character !== '\0' && !keys.has(character)) keys.set(character, { row, x: offset + index, shifted: true }) })
  })
  const startBits = Math.log2(rows.reduce((sum, [plain]) => sum + plain.length, 0))
  return { keys, startBits }
})

const TURN_BITS = Math.log2(6)
const STRAIGHT_BITS = 1

/** The direction from one key to a touching key, or undefined when they do not touch (or are the same key). */
function step(from: Key, to: Key): string | undefined {
  const dy = to.row - from.row
  const dx = to.x - from.x
  if (dy === 0 ? Math.abs(dx) !== 1 : Math.abs(dy) !== 1 || Math.abs(dx) > 1) return undefined
  return `${dy}:${Math.sign(dx)}`
}

function keyboardMatches(characters: readonly string[]): Match[] {
  const matches: Match[] = []
  for (const { keys, startBits } of keyboards) {
    for (let start = 0; start < characters.length; start += 1) {
      let previous = keys.get(characters[start]!)
      if (!previous) continue
      let bits = startBits
      let direction: string | undefined
      let shifted = previous.shifted ? 1 : 0
      for (let end = start + 1; end < characters.length; end += 1) {
        const key = keys.get(characters[end]!)
        const next = key && step(previous, key)
        if (!key || !next) break
        bits += next === direction ? STRAIGHT_BITS : TURN_BITS
        direction = next
        shifted += key.shifted ? 1 : 0
        previous = key
        const length = end + 1 - start
        if (length >= MIN_PATTERN_LENGTH) matches.push({ kind: 'keyboard', start, end: end + 1, bits: bits + variationBits(length, shifted) })
      }
    }
  }
  return matches
}

// ---- Runs and repeats ----------------------------------------------------------------------------------

const RUN_CLASSES: ReadonlyArray<readonly [RegExp, number]> = [[/^[a-z]$/u, 26], [/^[A-Z]$/u, 26], [/^[0-9]$/u, 10]]

function runClassSize(character: string): number | undefined {
  return RUN_CLASSES.find(([pattern]) => pattern.test(character))?.[1]
}

function sequenceMatches(characters: readonly string[]): Match[] {
  const matches: Match[] = []
  for (let start = 0; start + MIN_PATTERN_LENGTH <= characters.length; start += 1) {
    const size = runClassSize(characters[start]!)
    if (!size) continue
    const delta = characters[start + 1]!.codePointAt(0)! - characters[start]!.codePointAt(0)!
    if (Math.abs(delta) !== 1) continue
    let end = start + 1
    while (end < characters.length && runClassSize(characters[end]!) === size
      && characters[end]!.codePointAt(0)! - characters[end - 1]!.codePointAt(0)! === delta) {
      end += 1
      if (end - start >= MIN_PATTERN_LENGTH) matches.push({ kind: 'sequence', start, end, bits: Math.log2(size) + Math.log2(end - start) + (delta < 0 ? 1 : 0) })
    }
  }
  return matches
}

function repeatMatches(characters: readonly string[], memo: Map<string, number>): Match[] {
  const matches: Match[] = []
  for (let start = 0; start < characters.length; start += 1) {
    for (let size = 1; size <= MAX_REPEAT_BLOCK && start + 2 * size <= characters.length; size += 1) {
      // Count how far the block keeps repeating by comparing each character with the one a block earlier.
      let run = size
      while (start + run < characters.length && characters[start + run] === characters[start + run - size]) run += 1
      const count = Math.floor(run / size)
      if (count < 2 || size * count < MIN_PATTERN_LENGTH) continue
      const block = characters.slice(start, start + size).join('')
      let blockBits = memo.get(block)
      if (blockBits === undefined) {
        blockBits = estimate(Array.from(block), memo).bits
        memo.set(block, blockBits)
      }
      matches.push({ kind: 'repeat', start, end: start + size * count, bits: blockBits + Math.log2(count) })
    }
  }
  return matches
}

// ---- Dates ---------------------------------------------------------------------------------------------

const YEAR_BITS = Math.log2(200)
const DAY_OF_YEAR_BITS = Math.log2(366)
const SEPARATOR_BITS = 2

const isYear = (value: number) => value >= 1900 && value <= 2099
const isMonthDay = (month: number, day: number) => month >= 1 && month <= 12 && day >= 1 && day <= 31

function digitDateBits(digits: string): number | undefined {
  const part = (from: number, length: number) => Number(digits.slice(from, from + length))
  if (digits.length === 4) {
    if (isYear(part(0, 4))) return YEAR_BITS
    if (isMonthDay(part(0, 2), part(2, 2)) || isMonthDay(part(2, 2), part(0, 2))) return DAY_OF_YEAR_BITS
  }
  // Six-digit forms (yymmdd and the like) are left out: about one random six-digit run in ten reads as one.
  if (digits.length === 8) {
    // yyyymmdd, ddmmyyyy, mmddyyyy
    if ((isYear(part(0, 4)) && isMonthDay(part(4, 2), part(6, 2)))
      || (isYear(part(4, 4)) && (isMonthDay(part(2, 2), part(0, 2)) || isMonthDay(part(0, 2), part(2, 2))))) return YEAR_BITS + DAY_OF_YEAR_BITS
  }
  return undefined
}

const YEAR_FIRST = /^(\d{4})([-/._ ])(\d{1,2})\2(\d{1,2})/u
const YEAR_LAST = /^(\d{1,2})([-/._ ])(\d{1,2})\2(\d{4})/u

function dateMatches(characters: readonly string[]): Match[] {
  const matches: Match[] = []
  for (let start = 0; start < characters.length; start += 1) {
    for (const length of [4, 8]) {
      const digits = characters.slice(start, start + length).join('')
      if (digits.length !== length || !/^\d+$/u.test(digits)) continue
      const bits = digitDateBits(digits)
      if (bits !== undefined) matches.push({ kind: 'date', start, end: start + length, bits })
    }
    const rest = characters.slice(start, start + 12).join('')
    const yearFirst = YEAR_FIRST.exec(rest)
    const yearLast = YEAR_LAST.exec(rest)
    const separated = yearFirst && isYear(Number(yearFirst[1])) && isMonthDay(Number(yearFirst[3]), Number(yearFirst[4])) ? yearFirst
      : yearLast && isYear(Number(yearLast[4])) && (isMonthDay(Number(yearLast[3]), Number(yearLast[1])) || isMonthDay(Number(yearLast[1]), Number(yearLast[3]))) ? yearLast
        : undefined
    if (separated) matches.push({ kind: 'date', start, end: start + separated[0].length, bits: YEAR_BITS + DAY_OF_YEAR_BITS + SEPARATOR_BITS })
  }
  return matches
}

/**
 * How many different list words a passphrase is made of, or 0 when any part of it is something else. Each word was
 * then a draw from 7,776, so the count measures the phrase; the character classes say nothing about it.
 */
export function passphraseWordCount(password: string): number {
  const words = new Set<string>()
  const tokens = password.toLowerCase().split(/[-._ ]/u)
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index]!.replace(/[0-9]$/u, '')
    // A few list words carry a hyphen of their own ("yo-yo").
    const joined = index + 1 < tokens.length ? `${token}-${tokens[index + 1]!.replace(/[0-9]$/u, '')}` : ''
    if (joined && effWords.has(joined)) { words.add(joined); index += 1 }
    else if (effWords.has(token)) words.add(token)
    else return 0
  }
  return words.size
}

// ---- The cheapest split --------------------------------------------------------------------------------

function poolSize(characters: readonly string[]): number {
  const has = (pattern: RegExp) => characters.some(character => pattern.test(character))
  return (has(/^[a-z]$/u) ? 26 : 0) + (has(/^[A-Z]$/u) ? 26 : 0) + (has(/^[0-9]$/u) ? 10 : 0)
    + (has(/^[\x20-\x2f\x3a-\x40\x5b-\x60\x7b-\x7e]$/u) ? 33 : 0) + (has(/^[^\x20-\x7e]$/u) ? 100 : 0)
}

function estimate(characters: readonly string[], memo: Map<string, number>): PasswordEstimate {
  if (characters.length === 0) return { bits: 0, patterns: [] }
  const characterBits = Math.log2(poolSize(characters))
  const analyzed = characters.slice(0, ANALYZED_LENGTH)
  const endingAt: Match[][] = Array.from({ length: analyzed.length + 1 }, () => [])
  for (const match of [...dictionaryMatches(analyzed), ...keyboardMatches(analyzed), ...sequenceMatches(analyzed), ...dateMatches(analyzed), ...repeatMatches(analyzed, memo)]) {
    endingAt[match.end]!.push(match)
  }
  const best: number[] = [0]
  const via: Array<Match | undefined> = [undefined]
  for (let end = 1; end <= analyzed.length; end += 1) {
    best[end] = best[end - 1]! + characterBits
    via[end] = undefined
    for (const match of endingAt[end]!) {
      const bits = best[match.start]! + match.bits
      if (bits < best[end]!) { best[end] = bits; via[end] = match }
    }
  }
  const patterns: PasswordPattern[] = []
  for (let end = analyzed.length; end > 0;) {
    const match = via[end]
    if (match) { patterns.unshift({ kind: match.kind, start: match.start, end: match.end }); end = match.start }
    else end -= 1
  }
  return { bits: best[analyzed.length]! + (characters.length - analyzed.length) * characterBits, patterns }
}

/** How many bits a guesser who knows common words, keyboards, runs, repeats and dates needs for `password`. */
export function estimatePasswordBits(password: string): PasswordEstimate {
  return estimate(Array.from(password), new Map())
}
