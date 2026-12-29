import { describe, expect, it } from 'vitest'
import { EFF_LARGE_WORDLIST } from './effLargeWordlist'
import { generatePassphrase, passphraseBits, uniform, type PassphraseOptions } from './passphrase'

// Passphrases (toward KeePass and 1Password's memorable passwords). Every case draws from
// the real crypto.getRandomValues and the real EFF list taken in with the user's leave.
const base: PassphraseOptions = { words: 6, separator: ' ', capitalize: false, number: false }
const known = new Set(EFF_LARGE_WORDLIST)

describe('the EFF large wordlist', () => {
  it('holds the 7,776 distinct words in the published order', () => {
    expect(EFF_LARGE_WORDLIST).toHaveLength(7776)
    expect(known.size).toBe(7776)
    expect(EFF_LARGE_WORDLIST[0]).toBe('abacus')
    expect(EFF_LARGE_WORDLIST[7775]).toBe('zoom')
    expect(EFF_LARGE_WORDLIST.every(word => /^[a-z]+(-[a-z]+)?$/u.test(word))).toBe(true)
  })
})

describe('generatePassphrase', () => {
  it('joins the asked number of listed words with the separator', () => {
    const words = generatePassphrase(base).split(' ')
    expect(words).toHaveLength(6)
    expect(words.every(word => known.has(word))).toBe(true)
    expect(generatePassphrase({ ...base, words: 4, separator: '.' }).split('.').length).toBeGreaterThanOrEqual(4)
  })

  it('capitalises the first letter of every word when asked', () => {
    const words = generatePassphrase({ ...base, capitalize: true }).split(' ')
    expect(words.every(word => /^[A-Z]/u.test(word) && known.has(word.toLowerCase()))).toBe(true)
  })

  it('adds exactly one digit to one word when asked', () => {
    const phrase = generatePassphrase({ ...base, number: true })
    expect(phrase.match(/\d/gu)).toHaveLength(1)
    const words = phrase.split(' ')
    expect(words.filter(word => !known.has(word))).toHaveLength(1)
    expect(words.every(word => known.has(word.replace(/\d$/u, '')))).toBe(true)
  })

  it('reaches the whole list, not only the first 4,096 words', () => {
    const drawn = generatePassphrase({ ...base, words: 10 }).split(' ')
    const many = Array.from({ length: 300 }, () => generatePassphrase({ ...base, words: 10 }).split(' ')).flat().concat(drawn)
    const indexes = many.map(word => EFF_LARGE_WORDLIST.indexOf(word))
    expect(Math.max(...indexes)).toBeGreaterThan(7000)
    expect(new Set(many).size).toBeGreaterThan(2000)
  })

  it('refuses fewer than 4 or more than 10 words', () => {
    expect(() => generatePassphrase({ ...base, words: 3 })).toThrow('単語の数は4〜10個にしてください。')
    expect(() => generatePassphrase({ ...base, words: 11 })).toThrow('単語の数は4〜10個にしてください。')
  })
})

describe('uniform', () => {
  it('refuses a bound it cannot draw from', () => {
    // 0 looped forever before; it is last so that a regression still reports the others.
    for (const bound of [-1, 1.5, 2 ** 32 + 1, 0]) expect(() => uniform(bound)).toThrow(RangeError)
    expect(uniform(1)).toBe(0)
  })
})

describe('passphraseBits', () => {
  it('counts 12.9 bits a word and 3.3 more for the digit', () => {
    expect(passphraseBits(base)).toBeCloseTo(77.55, 2)
    expect(passphraseBits({ ...base, words: 4 })).toBeCloseTo(51.70, 2)
    expect(passphraseBits({ ...base, number: true })).toBeCloseTo(80.87, 2)
  })
})
