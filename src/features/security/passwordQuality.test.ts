import { describe, expect, it } from 'vitest'
import { estimatePasswordBits, type PasswordPatternKind } from './passwordQuality'
import { generateStrongPassword } from './passwordSecurity'

const allClasses = { length: 16, lowercase: true, uppercase: true, numbers: true, symbols: true, excludeSimilar: false, excludedCharacters: '', symbolCharacters: '!@#$%^&*()-_=+[]{}:,.?' }

/** The kinds of pattern the cheapest reading of `value` used, covering exactly [start, end). */
function covering(value: string, start: number, end: number): PasswordPatternKind[] {
  return estimatePasswordBits(value).patterns.filter(pattern => pattern.start === start && pattern.end === end).map(pattern => pattern.kind)
}

describe('pattern-aware password bits (a small zxcvbn)', () => {
  it('reads the four examples from the brief as cheap patterns, far below 40 bits', () => {
    const samples = ['password123', 'qwerty2024', 'aaaaaaaaaaaa', '19850315']
    for (const value of samples) expect(estimatePasswordBits(value).bits, value).toBeLessThan(30)
  })

  it('finds a common word through upper case and leet substitutions', () => {
    const samples = ['P@SSw0rd', 'pa55word', 'PASSWORD', 'drowssap']
    for (const value of samples) expect(covering(value, 0, value.length), value).toContain('dictionary')
    expect(estimatePasswordBits('P@SSw0rd').bits).toBeLessThan(20)
  })

  it('finds words from the EFF passphrase list as well as the short common list', () => {
    expect(covering('xBatteryx', 1, 8)).toContain('dictionary')
    expect(covering('monkeydragon', 0, 6)).toContain('dictionary')
    expect(covering('monkeydragon', 6, 12)).toContain('dictionary')
  })

  it('finds keyboard rows, diagonals and the JIS symbol keys', () => {
    expect(covering('asdfghjk', 0, 8)).toContain('keyboard')
    expect(covering('1qaz', 0, 4)).toContain('keyboard')
    expect(covering('zaq1', 0, 4)).toContain('keyboard')
    expect(covering('QWERTY', 0, 6)).toContain('keyboard')
    // '^' sits right of '-' only on the JIS layout (on US it is Shift+6).
    expect(covering('^-0987', 0, 6)).toContain('keyboard')
    expect(estimatePasswordBits('1qaz2wsx3edc').bits).toBeLessThan(40)
  })

  it('finds repeats of one character and of a block', () => {
    expect(covering('xaaaaaaaa', 1, 9)).toContain('repeat')
    expect(covering('Ab1!Ab1!Ab1!Ab1!', 0, 16)).toContain('repeat')
    expect(estimatePasswordBits('Ab1!Ab1!Ab1!Ab1!').bits).toBeLessThan(40)
  })

  it('finds ascending and descending runs of letters and digits', () => {
    expect(covering('abcdefgh', 0, 8)).toContain('sequence')
    expect(covering('zyxw', 0, 4)).toContain('sequence')
    expect(covering('87654321', 0, 8)).toContain('sequence')
    expect(covering('#1234#', 1, 5)).toContain('sequence')
  })

  it('finds years from 1900 to 2099 and whole dates with or without separators', () => {
    expect(covering('x2024x', 1, 5)).toContain('date')
    expect(covering('x1899x', 1, 5)).not.toContain('date')
    expect(covering('19850315', 0, 8)).toContain('date')
    expect(covering('15031985', 0, 8)).toContain('date')
    expect(covering('1985-03-15', 0, 10)).toContain('date')
    expect(covering('15/3/1985', 0, 9)).toContain('date')
    expect(covering('xx0315xx', 2, 6)).toContain('date')
    expect(covering('19851345', 0, 8)).not.toContain('date')
  })

  it('never counts more than brute force over the characters used', () => {
    const samples = ['', 'a', 'Zq', 'kT9#vW2!mR', 'ほげほげ12']
    for (const value of samples) {
      const length = Array.from(value).length
      expect(estimatePasswordBits(value).bits, value).toBeLessThanOrEqual(length * Math.log2(95 + 100) + 1e-9)
    }
    expect(estimatePasswordBits('').bits).toBe(0)
  })

  it('keeps a random 16-character password from every class far above 60 bits across 500 real draws', () => {
    for (let draw = 0; draw < 500; draw += 1) {
      const value = generateStrongPassword(allClasses)
      expect(estimatePasswordBits(value).bits, value).toBeGreaterThan(75)
    }
  })
})
