import { readFileSync } from 'node:fs'
import { describe, expect, it } from 'vitest'
import { decryptVaultEnvelope, encryptVaultDocument, type VaultDocument } from '../../core'
import { EFF_LARGE_WORDLIST } from './effLargeWordlist'
import {
  EMAIL_ALIAS_BASE_SETTING,
  USERNAME_WORDS,
  emailAliasBaseFromSettings,
  emailAliasBaseSettings,
  generateEmailAlias,
  generateWordUsername,
  type UsernameSeparator,
} from './usernameGenerator'

const SEPARATORS: readonly UsernameSeparator[] = ['', '_', '.', '-']

/** Every bucket must land within `tolerance` of its share; a modulo bias or a fixed pick would push some far outside. */
function expectEven(counts: readonly number[], tolerance: number) {
  const total = counts.reduce((sum, count) => sum + count, 0)
  const expected = total / counts.length
  for (const count of counts) {
    expect(count).toBeGreaterThan(expected * (1 - tolerance))
    expect(count).toBeLessThan(expected * (1 + tolerance))
  }
}

describe('word usernames', () => {
  it('uses only plain lower-case words from the EFF list (hyphenated words are left out)', () => {
    expect(USERNAME_WORDS.length).toBe(EFF_LARGE_WORDLIST.filter(word => /^[a-z]+$/.test(word)).length)
    expect(USERNAME_WORDS.length).toBeGreaterThan(7_700)
    expect(USERNAME_WORDS.every(word => /^[a-z]+$/.test(word))).toBe(true)
  })

  it('joins two listed words with the chosen separator and appends exactly the chosen number of digits', () => {
    const listed = new Set(USERNAME_WORDS)
    for (const separator of SEPARATORS) {
      for (const digits of [0, 2, 3, 4] as const) {
        for (let round = 0; round < 50; round += 1) {
          const value = generateWordUsername({ separator, digits })
          const match = value.match(/^([a-z]+)([_.-]?)([a-z]+)(\d*)$/)
          expect(match, value).not.toBeNull()
          expect(match![4]).toHaveLength(digits)
          expect(value).toBe(value.toLowerCase())
          if (separator !== '') {
            expect(match![2]).toBe(separator)
            expect(listed.has(match![1]!)).toBe(true)
            expect(listed.has(match![3]!)).toBe(true)
          }
        }
      }
    }
  })

  it('refuses a digit count outside none or two to four', () => {
    for (const digits of [1, 5, -1, 2.5]) {
      expect(() => generateWordUsername({ separator: '_', digits: digits as 0 })).toThrow()
    }
  })

  it('draws words and digits without a visible bias', () => {
    const index = new Map(USERNAME_WORDS.map((word, position) => [word, position]))
    const wordBuckets = Array<number>(8).fill(0)
    const digitCounts = Array<number>(10).fill(0)
    for (let round = 0; round < 8_000; round += 1) {
      const [first, rest] = generateWordUsername({ separator: '.', digits: 4 }).split('.')
      const second = rest!.replace(/\d+$/, '')
      for (const word of [first!, second]) wordBuckets[index.get(word)! % 8]! += 1
      for (const digit of rest!.slice(second.length)) digitCounts[Number(digit)]! += 1
    }
    // 16,000 words over 8 buckets (2,000 each) and 32,000 digits over 10 values (3,200 each).
    expectEven(wordBuckets, 0.12)
    expectEven(digitCounts, 0.1)
  })
})

describe('email aliases (plus addressing)', () => {
  it('adds a plus tag of lower-case letters and digits before the at sign', () => {
    for (const length of [6, 7, 8]) {
      const value = generateEmailAlias('name@example.com', length)
      expect(value).toMatch(new RegExp(`^name\\+[a-z0-9]{${length}}@example\\.com$`))
    }
    expect(generateEmailAlias(` Name.Last@${'mail.example.org'.toUpperCase()} `)).toMatch(/^Name\.Last\+[a-z0-9]{8}@mail\.example\.org$/)
  })

  it('replaces a plus tag the base address already carries instead of stacking a second one', () => {
    expect(generateEmailAlias('name+shop@example.com')).toMatch(/^name\+[a-z0-9]{8}@example\.com$/)
  })

  it('refuses addresses that are not a single local part and a dotted domain, and tag lengths outside six to eight', () => {
    for (const base of ['', 'name', 'name@', '@example.com', 'a@b@example.com', 'name@localhost', 'na me@example.com', '+tag@example.com', 'name@exa_mple.com']) {
      expect(() => generateEmailAlias(base), base).toThrow()
    }
    for (const length of [5, 9]) expect(() => generateEmailAlias('name@example.com', length)).toThrow()
  })

  it('draws tag characters without a visible bias', () => {
    const alphabet = 'abcdefghijklmnopqrstuvwxyz' + Array.from({ length: 10 }, (_, digit) => String(digit)).join('')
    const counts = Array<number>(alphabet.length).fill(0)
    for (let round = 0; round < 5_000; round += 1) {
      const tag = generateEmailAlias('name@example.com').slice('name+'.length, -'@example.com'.length)
      for (const character of tag) counts[alphabet.indexOf(character)]! += 1
    }
    // 40,000 characters over 36 values (about 1,111 each).
    expect(counts.every(count => count > 0)).toBe(true)
    expectEven(counts, 0.2)
  })
})

describe('remembered base address', () => {
  it('reads back only a valid base address from the vault settings', () => {
    expect(emailAliasBaseFromSettings(emailAliasBaseSettings('name@example.com'))).toBe('name@example.com')
    expect(emailAliasBaseFromSettings({ [EMAIL_ALIAS_BASE_SETTING]: 'not an address' })).toBe('')
    expect(emailAliasBaseFromSettings({ [EMAIL_ALIAS_BASE_SETTING]: 42 })).toBe('')
    expect(emailAliasBaseFromSettings(undefined)).toBe('')
    expect(emailAliasBaseSettings('')).toEqual({ [EMAIL_ALIAS_BASE_SETTING]: '' })
  })

  it('round-trips the base address through the encrypted personal document only', async () => {
    const base = 'alias-base-check@example.org'
    const now = new Date().toISOString()
    const document: VaultDocument = {
      schemaVersion: 1, vaultId: 'personal-vault', spaceId: 'personal-space', name: '個人保管庫',
      createdAt: now, updatedAt: now, entries: [], tombstones: [], changes: [], settings: emailAliasBaseSettings(base),
    }
    const dek = crypto.getRandomValues(new Uint8Array(32))
    const envelope = await encryptVaultDocument(document, dek, [], {
      name: 'argon2id', salt: 'alias-salt', userKekSalt: 'alias-user-salt', memoryKiB: 65_536, iterations: 3, parallelism: 1,
    })

    const restored = await decryptVaultEnvelope(envelope, dek)

    expect(emailAliasBaseFromSettings(restored.settings)).toBe(base)
    expect(JSON.stringify(envelope)).not.toContain(base)
  })
})

it('draws with crypto randomness, never Math.random', () => {
  const source = readFileSync(new URL('./usernameGenerator.ts', import.meta.url), 'utf8')
  expect(source).not.toMatch(/Math\.random/)
  expect(source).toMatch(/uniform/)
})
