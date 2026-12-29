import { describe, expect, it } from 'vitest'
import type { VaultEntry } from '../vault/types'
import { assessPassword, buildPasswordAudit, findEntrySecurityIssues, generatePin, generateStrongPassword, passwordBits, pinBits } from './passwordSecurity'
import { STANDARD_GENERATOR_SETTINGS } from './passwordGeneratorProfiles'

const characterOptions = {
  length: 20,
  lowercase: true,
  uppercase: true,
  numbers: true,
  symbols: true,
  excludeSimilar: false,
  excludedCharacters: '',
  symbolCharacters: '!@#$%^&*()-_=+[]{}:,.?',
}

describe('password generator', () => {
  it('uses every selected character class without changing the requested length', () => {
    let next = 0
    const password = generateStrongPassword({ ...characterOptions, excludeSimilar: true }, (length) => Uint8Array.from({ length }, () => next++ % 251))
    expect(password).toHaveLength(20)
    expect(password).toMatch(/[a-z]/u); expect(password).toMatch(/[A-Z]/u); expect(password).toMatch(/[0-9]/u); expect(password).toMatch(/[^a-zA-Z0-9]/u)
  })

  it('rejects unsafe lengths and an empty alphabet', () => {
    expect(() => generateStrongPassword({ ...characterOptions, length: 8 })).toThrow()
    expect(() => generateStrongPassword({ ...characterOptions, lowercase: false, uppercase: false, numbers: false, symbols: false })).toThrow()
  })

  it('optionally excludes characters that are easy to misread', () => {
    const included = generateStrongPassword({ ...characterOptions, length: 12, uppercase: false, numbers: false, symbols: false }, (length) => Uint8Array.from({ length }, () => 11))
    const excluded = generateStrongPassword({ ...characterOptions, length: 12, symbols: false, excludeSimilar: true }, (length) => Uint8Array.from({ length }, () => 11))
    expect(included).toBe('llllllllllll')
    expect(excluded).not.toMatch(/[0Oo1Il]/u)
  })

  it('uses only the allowed symbols and never emits excluded characters across 1,000 real draws', () => {
    const options = { ...characterOptions, symbolCharacters: '@._', excludedCharacters: 'abcXYZ07@' }
    for (let draw = 0; draw < 1_000; draw += 1) {
      const value = generateStrongPassword(options)
      expect(value).not.toMatch(/[abcXYZ07@]/u)
      expect(value).toMatch(/[d-z]/u)
      expect(value).toMatch(/[ABCDEFGHIJKLMNOPQRSTUVW]/u)
      expect(value).toMatch(/[12345689]/u)
      expect(value).toMatch(/[._]/u)
      expect(value).not.toMatch(/[^A-Za-z0-9._]/u)
    }
  })

  it('rejects a selected character class when exclusions empty it', () => {
    expect(() => generateStrongPassword({ ...characterOptions, lowercase: false, uppercase: false, symbols: false, excludedCharacters: '01234' + '56789' }))
      .toThrow('数字で使える文字がありません。除く文字を見直してください。')
    expect(() => generateStrongPassword({ ...characterOptions, symbolCharacters: '', lowercase: false, uppercase: false, numbers: false }))
      .toThrow('文字種を1つ以上選んでください。')
  })
})

describe('PIN generator', () => {
  it('uses real crypto to create digit-only PINs from 4 through 12 digits', () => {
    for (const length of [4, 6, 12]) expect(generatePin(length)).toMatch(new RegExp(`^\\d{${length}}$`, 'u'))
  })

  it('uses the supplied random byte source without modulo bias', () => {
    const bytes = [250, 9, 8, 7, 6, 5]
    let cursor = 0
    const pin = generatePin(4, (length) => Uint8Array.from({ length }, () => bytes[cursor++] ?? 0))
    expect(pin).toBe('6798')
    expect(cursor).toBe(8)
  })

  it('rejects lengths outside 4 through 12 digits', () => {
    expect(() => generatePin(3)).toThrow('暗証番号の長さは4〜12桁にしてください。')
    expect(() => generatePin(13)).toThrow('暗証番号の長さは4〜12桁にしてください。')
  })
})

describe('local security analysis', () => {
  const entry = (id: string, password: string, url: string, parentId: string | null = null): VaultEntry => ({ id, parentId, kind: 'login', title: id, description: '', environment: 'cloud', ownerLabel: '', url, fields: [{ id: `${id}-p`, label: 'パスワード', purpose: 'password', value: password, sensitive: true, autofill: true }], tags: [], favorite: false, updatedAt: '', space: 'shared' })

  it('excludes archived logins from weak and reuse checks until restored', () => {
    const sharedValue = crypto.randomUUID().slice(0, 6)
    const archived = { ...entry('archived', sharedValue, 'https://archive.example.test'), archived: true }
    const active = entry('active', sharedValue, 'https://active.example.test')
    expect(buildPasswordAudit([archived, active]).some(row => row.id === archived.id)).toBe(false)
    expect(findEntrySecurityIssues(active, [archived, active]).some(issue => issue.code === 'reused-password')).toBe(false)
    expect(buildPasswordAudit([{ ...archived, archived: false }, active]).some(row => row.id === archived.id)).toBe(true)
  })


  it('detects weak, reused, and HTTP credentials without network work', () => {
    const first = entry('A', 'password1', 'http://example.com')
    const second = entry('B', 'password1', 'https://example.net')
    expect(findEntrySecurityIssues(first, [first, second]).map((finding) => finding.code)).toEqual(['weak-password', 'reused-password', 'http-url'])
    expect(findEntrySecurityIssues(first, [first, second])[1]?.relatedPaths).toEqual(['共有 / B'])
  })

  it('recognizes a long mixed password as strong', () => {
    expect(assessPassword('Correct-Horse-7!Battery')).toMatchObject({ strength: 'strong' })
  })
})

describe('symbols the person typed', () => {
  it('never puts a space into the password and does not favour a symbol typed twice', () => {
    // A byte source that walks 0, 1, 2, ... makes each pick land on index (byte mod size).
    let next = 0
    const walking = (size: number) => Uint8Array.from({ length: size }, () => next++ % 256)
    const options = { ...characterOptions, lowercase: false, uppercase: false, numbers: false, symbolCharacters: ' ! ! @ ', length: 64 }
    const password = generateStrongPassword(options, walking)
    expect(password).not.toContain(' ')
    const counts = { '!': 0, '@': 0 }
    for (const character of password) counts[character as '!' | '@'] += 1
    expect(counts['!'] + counts['@']).toBe(64)
    expect(Math.abs(counts['!'] - counts['@'])).toBeLessThanOrEqual(2)
  })
})

describe('generator parity with KeePassXC and 1Password (2026-12-02)', () => {
  it('treats the vertical bar as a look-alike of l and I across 1,000 real draws', () => {
    const options = { ...characterOptions, length: 12, lowercase: false, uppercase: false, numbers: false, symbolCharacters: '|#', excludeSimilar: true }
    for (let draw = 0; draw < 1_000; draw += 1) expect(generateStrongPassword(options)).toBe('############')
    expect(() => generateStrongPassword({ ...options, symbolCharacters: '|' })).toThrow('記号で使える文字がありません')
  })

  it('counts the bits of a one-class password as length times log2 of its alphabet', () => {
    const options = { ...characterOptions, length: 12, uppercase: false, numbers: false, symbols: false }
    expect(passwordBits(options)).toBeCloseTo(12 * Math.log2(26), 9)
    expect(passwordBits({ ...options, excludeSimilar: true })).toBeCloseTo(12 * Math.log2(24), 9)
  })

  it('leaves out the strings that miss a required class when counting bits', () => {
    const options = { ...characterOptions, length: 12, uppercase: false, symbols: false }
    const valid = 36 ** 12 - 26 ** 12 - 10 ** 12
    expect(passwordBits(options)).toBeCloseTo(Math.log2(valid), 9)
    expect(passwordBits(options)).toBeLessThan(12 * Math.log2(36))
  })

  it('counts the same symbols the generator uses: typed twice or with spaces adds nothing', () => {
    const options = { ...characterOptions, length: 12, lowercase: false, uppercase: false, numbers: false }
    expect(passwordBits({ ...options, symbolCharacters: '@@ _' })).toBe(12)
    expect(passwordBits({ ...options, symbolCharacters: '@@ _', excludedCharacters: '_' })).toBe(0)
  })

  it('refuses to count bits for settings the generator refuses', () => {
    expect(() => passwordBits({ ...characterOptions, length: 8 })).toThrow()
  })

  it('counts 3.32 bits a PIN digit', () => {
    expect(pinBits(6)).toBeCloseTo(6 * Math.log2(10), 9)
    expect(() => pinBits(3)).toThrow()
  })
})

describe('strength that sees through common patterns (2026-12-02)', () => {
  // Each sample is long and mixed enough that length and character classes alone call it fair or strong.
  const weakByPattern: Array<[string, string]> = [
    ['P@ssw0rd!2024#', 'よくある語'],
    ['Monkey!Dragon7', 'よくある語'],
    ['1qaz2wsx3edc', 'キーボードの並び'],
    ['Qwertyuiop!Zx', 'キーボードの並び'],
    ['Aaaaaaaaaaaa1!', '繰り返し'],
    ['Ab1!Ab1!Ab1!Ab1!', '繰り返し'],
    ['abcdefgh-87654321', '連続した字'],
    ['19850315-20240101', '日付や年'],
  ]

  it('calls each pattern weak and names the pattern without showing the value', () => {
    for (const [value, reason] of weakByPattern) {
      const assessment = assessPassword(value)
      expect(assessment.strength, value).toBe('weak')
      expect(assessment.reason, value).toContain(reason)
      expect(`${assessment.label}${assessment.explanation}${assessment.reason}`, value).not.toContain(value)
    }
  })

  it('still calls the four short examples from the brief weak', () => {
    for (const value of ['password123', 'qwerty2024', 'aaaaaaaaaaaa', '19850315']) expect(assessPassword(value).strength, value).toBe('weak')
  })

  it('does not lower the tier of generated passwords across 1,000 real draws each', () => {
    for (let draw = 0; draw < 1_000; draw += 1) {
      const strong = assessPassword(generateStrongPassword({ ...characterOptions, length: 16 }))
      expect(strong.strength).toBe('strong')
      expect(strong.reason).toBeUndefined()
      expect(assessPassword(generateStrongPassword({ ...characterOptions, length: 14, symbols: false })).strength).toBe('strong')
      expect(assessPassword(generateStrongPassword(STANDARD_GENERATOR_SETTINGS.characters)).strength).toBe('strong')
    }
  })

  it('keeps the fair tier of 12 lower-case letters and digits for nearly every draw', () => {
    // A real pattern can turn up by chance (say "abab" next to "0315"); measured 3 to 5 in 100,000 draws below 40 bits.
    const draws = Array.from({ length: 2_000 }, () => assessPassword(generateStrongPassword({ ...characterOptions, length: 12, uppercase: false, symbols: false })).strength)
    expect(draws.every(strength => strength === 'fair' || strength === 'weak')).toBe(true)
    expect(draws.filter(strength => strength === 'weak').length).toBeLessThanOrEqual(2)
  })

  it('assesses 1,000 passwords within one second', () => {
    const samples = Array.from({ length: 1_000 }, (_, index) => index % 4 === 0
      ? `${weakByPattern[index % weakByPattern.length]![0]}${index}`
      : generateStrongPassword({ ...characterOptions, length: 12 + (index % 53) }))
    const started = performance.now()
    for (const value of samples) assessPassword(value)
    expect(performance.now() - started).toBeLessThan(1_000)
  })
})
