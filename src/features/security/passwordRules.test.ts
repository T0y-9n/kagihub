import { describe, expect, it } from 'vitest'
import {
  generatePasswordForRules,
  matchesPasswordRules,
  parsePasswordRules,
} from '../../../extension/password-rules.js'
import { generateForSitePasswordRule, passwordRuleForUrl } from './passwordGeneratorProfiles'

describe('passwordrules', () => {
  it('Apple の文法を読み、未知の語を無視する', () => {
    const parsed = parsePasswordRules("required: upper; required: digit; allowed: [-().&@?'#,/&quot;+]; minlength: 8; maxlength: 16; unknown: ignored;")
    expect(parsed.minimumLength).toBe(8)
    expect(parsed.maximumLength).toBe(16)
    expect(parsed.required).toEqual([['upper'], ['digit']])
    expect(parsed.allowedCharacters).toContain('&')
    expect(parsed.allowedCharacters).toContain('"')
  })

  it('矛盾する長さは安全に拒否する', () => {
    const parsed = parsePasswordRules('minlength: 20; maxlength: 8;')
    expect(parsed.error).toContain('両立')
    expect(() => generatePasswordForRules(parsed)).toThrow(parsed.error)
  })

  it('最小と最大が同じ長さなら受け入れる', () => {
    const parsed = parsePasswordRules('required: digit; minlength: 8; maxlength: 8;')
    expect(generatePasswordForRules(parsed)).toHaveLength(8)
  })

  it('必須集合と許可文字を2000回すべて満たす', () => {
    const parsed = parsePasswordRules('required: upper; required: lower; required: digit; required: [!@#]; allowed: upper, lower, digit, [!@#]; minlength: 12; maxlength: 18;')
    for (let index = 0; index < 2000; index += 1) {
      const password = generatePasswordForRules(parsed)
      expect(matchesPasswordRules(password, parsed)).toBe(true)
      expect(password.length).toBeGreaterThanOrEqual(12)
      expect(password.length).toBeLessThanOrEqual(18)
    }
  })

  it('HTML の長さと pattern を合わせ、満たせない pattern を拒否する', () => {
    const parsed = parsePasswordRules('required: digit; allowed: lower, digit; minlength: 8;', {
      minimumLength: 10,
      maximumLength: 12,
      pattern: '[a-z][a-z0-9]{9,11}',
    })
    for (let index = 0; index < 2000; index += 1) expect(matchesPasswordRules(generatePasswordForRules(parsed), parsed)).toBe(true)
    const impossible = parsePasswordRules('allowed: digit; minlength: 8;', { pattern: '[A-Z]+' })
    expect(() => generatePasswordForRules(impossible)).toThrow(/pattern/)
  })

  it('同梱した既知サイト規則をサブドメインにも当てる', () => {
    const rule = passwordRuleForUrl('https://signin.access.service.gov.uk/start')
    expect(rule?.domain).toBe('access.service.gov.uk')
    expect(rule?.rules).toContain('minlength: 10')
    for (let index = 0; index < 2000; index += 1) {
      expect(matchesPasswordRules(generateForSitePasswordRule(rule!), parsePasswordRules(rule!.rules))).toBe(true)
    }
  })
})

describe('passwordrules の連続と既定', () => {
  it('max-consecutive を守る (同梱の規則の 85 サイトが使う)', () => {
    const parsed = parsePasswordRules('allowed: [ab]; minlength: 30; max-consecutive: 2;')
    expect(parsed.maxConsecutive).toBe(2)
    expect(matchesPasswordRules('aabbaabbaabbaabbaabbaabbaabbaa', parsed)).toBe(true)
    expect(matchesPasswordRules('aaabbaabbaabbaabbaabbaabbaabba', parsed)).toBe(false)
    for (let index = 0; index < 2000; index += 1) {
      expect(generatePasswordForRules(parsed)).not.toMatch(/(.)\1\1/u)
    }
  })

  it('規則の無いサイトでは、前と同じ紛らわしくない 4 種の文字を必ず含める', () => {
    const classes = ['abcdefghijkmnopqrstuvwxyz', 'ABCDEFGHJKLMNPQRSTUVWXYZ', '23456789', '-_.!@#%+=?']
    const parsed = parsePasswordRules('')
    for (let index = 0; index < 2000; index += 1) {
      const password = generatePasswordForRules(parsed)
      expect(password).toHaveLength(20)
      for (const characters of classes) expect([...password].some(character => characters.includes(character))).toBe(true)
      expect([...password].every(character => classes.join('').includes(character))).toBe(true)
    }
  })
})

describe('同梱の規則すべて', () => {
  it('478 サイトの規則それぞれで、作ったパスワードがその規則を満たす', async () => {
    const resources = (await import('../../../extension/resources/password-rules/password-rules.json')).default as Record<string, { 'password-rules'?: string }>
    const rules = Object.entries(resources).filter(([, row]) => typeof row['password-rules'] === 'string')
    expect(rules.length).toBe(478)
    // Collected and asserted once: an expect per password costs more than generating it.
    const broken: string[] = []
    for (const [domain, row] of rules) {
      const parsed = parsePasswordRules(row['password-rules']!)
      for (let index = 0; index < 50; index += 1) {
        if (!matchesPasswordRules(generatePasswordForRules(parsed), parsed)) { broken.push(`${domain}: ${row['password-rules']}`); break }
      }
    }
    expect(broken).toEqual([])
    // About 2 s alone (23,900 real generations); the whole suite runs files in parallel and slows it several times.
  }, 20_000)
})
