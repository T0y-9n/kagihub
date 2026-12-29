import { describe, expect, it } from 'vitest'
import { AutoTypeDslError, normalizeIdpOrigins, parseAutoTypeSequence, splitAutoTypeStages, validateAutoTypeRule, validateAutoTypeRules } from './autoType'
import type { AutoTypeRule, VaultEntry } from './types'

function entry(rule?: AutoTypeRule): VaultEntry {
  return {
    id: 'entry-1', parentId: null, kind: 'login', title: 'Portal',
    urls: [{ id: 'login-url', url: 'https://portal.example/login', mode: 'exact' }],
    fields: [
      { id: 'user', label: 'ID', purpose: 'username', value: 'not-inspected', sensitive: false, autofill: true },
      { id: 'pass', label: 'Password', purpose: 'password', value: 'not-inspected', sensitive: true, autofill: true },
    ],
    ...(rule ? { autoTypeRules: [rule] } : {}),
    tags: [], favorite: false, createdAt: '', updatedAt: '', updatedByDeviceId: '', revision: 1,
  }
}

const validRule: AutoTypeRule = {
  id: 'rule-1', urlRuleId: 'login-url', sequence: '{USERNAME}{TAB}{WAIT:250}{PASSWORD}', enabled: true,
}

describe('Auto-Type DSL', () => {
  it('parses only credential insertion, focus-next, and bounded wait steps', () => {
    expect(parseAutoTypeSequence(validRule.sequence)).toEqual([
      { type: 'insert', purpose: 'username' }, { type: 'tab' },
      { type: 'wait', milliseconds: 250 }, { type: 'insert', purpose: 'password' },
    ])
  })

  it.each([
    '{USERNAME}literal{PASSWORD}',
    '{USERNAME}{CLICK}{PASSWORD}',
    '{USERNAME}{SUBMIT}{PASSWORD}',
    '{ENTER}{USERNAME}',
    '{USERNAME}{ENTER}{ENTER}{PASSWORD}',
    '{USERNAME}{TAB}{ENTER}',
    '{USERNAME}{ENTER}{PASSWORD}{ENTER}{TOTP}{ENTER}{TOTP}',
    '{USERNAME}{ENTER}{PASSWORD}{ENTER}{TOTP}{ENTER}{USERNAME}{ENTER}{PASSWORD}',
    '{USERNAME}{JAVASCRIPT:alert(1)}{PASSWORD}',
    '{USERNAME}{TAB}{PASSWORD}{TAB}',
    '{TAB}{USERNAME}',
    '{USERNAME}{PASSWORD}',
    '{USERNAME}{TAB}{PASSWORD}{TAB}{PASSWORD}',
    '{USERNAME}{TAB}{WAIT:49}{PASSWORD}',
    '{USERNAME}{TAB}{WAIT:2001}{PASSWORD}',
  ])('rejects unsupported, unbounded, or focus-unsafe sequence %s', (sequence) => {
    expect(() => parseAutoTypeSequence(sequence)).toThrow(AutoTypeDslError)
  })

  it('parses multi-stage sequences with TOTP, ENTER, and NEXT and splits them per submit', () => {
    const steps = parseAutoTypeSequence('{USERNAME}{ENTER}{WAIT:500}{PASSWORD}{NEXT}{TOTP}{ENTER}')
    expect(steps).toEqual([
      { type: 'insert', purpose: 'username' }, { type: 'submit', mode: 'enter' },
      { type: 'wait', milliseconds: 500 }, { type: 'insert', purpose: 'password' }, { type: 'submit', mode: 'next' },
      { type: 'insert', purpose: 'totp' }, { type: 'submit', mode: 'enter' },
    ])
    expect(splitAutoTypeStages(steps).map((stage) => stage.length)).toEqual([2, 3, 2])
    expect(splitAutoTypeStages(parseAutoTypeSequence('{USERNAME}{TAB}{PASSWORD}'))).toHaveLength(1)
    expect(splitAutoTypeStages(parseAutoTypeSequence('{USERNAME}{TAB}{PASSWORD}{ENTER}{TOTP}'))).toHaveLength(2)
    expect(() => parseAutoTypeSequence('{USERNAME}{ENTER}{PASSWORD}{ENTER}{TOTP}{ENTER}{TOTP}')).toThrow(/only once/u)
    expect(() => parseAutoTypeSequence('{USERNAME}{ENTER}{PASSWORD}{ENTER}{USERNAME}')).toThrow(/only once/u)
  })

  it('requires one autofill otp-secret field for {TOTP} and validates IdP origins', () => {
    const totpRule: AutoTypeRule = { id: 'rule-totp', urlRuleId: 'login-url', sequence: '{USERNAME}{ENTER}{PASSWORD}{ENTER}{TOTP}{ENTER}', enabled: true }
    expect(() => validateAutoTypeRule(totpRule, entry())).toThrow(/totp/u)
    const candidate = entry()
    candidate.fields.push({ id: 'otp', label: 'TOTP', purpose: 'otp-secret', value: 'not-inspected', sensitive: true, autofill: true })
    expect(validateAutoTypeRule(totpRule, candidate).steps).toHaveLength(6)
    candidate.idpOrigins = ['https://accounts.google.com', 'https://accounts.google.com/']
    expect(validateAutoTypeRule(totpRule, candidate).steps).toHaveLength(6)
    expect(normalizeIdpOrigins(candidate.idpOrigins)).toEqual(['https://accounts.google.com'])
    for (const bad of [['http://accounts.google.com'], ['https://accounts.google.com/o/oauth2'], ['https://a.example?x=1'], ['https://u:p@a.example']]) {
      expect(() => normalizeIdpOrigins(bad), bad.join()).toThrow(AutoTypeDslError)
      candidate.idpOrigins = bad
      expect(() => validateAutoTypeRule(totpRule, candidate)).toThrow(AutoTypeDslError)
    }
  })

  // KeePass {S:Field}: one additional field by its label.
  it('parses {S:label} as one additional-field insert and keeps the focus and once-only rules', () => {
    expect(parseAutoTypeSequence('{USERNAME}{TAB}{PASSWORD}{TAB}{S:暗証番号}{ENTER}')).toEqual([
      { type: 'insert', purpose: 'username' }, { type: 'tab' }, { type: 'insert', purpose: 'password' }, { type: 'tab' },
      { type: 'insert', purpose: 'extra', label: '暗証番号' }, { type: 'submit', mode: 'enter' },
    ])
    expect(parseAutoTypeSequence('{S:お客様番号}{ENTER}{PASSWORD}')[0]).toEqual({ type: 'insert', purpose: 'extra', label: 'お客様番号' })
    for (const sequence of ['{S:}', '{S: 暗証番号}', '{S:暗証番号 }', `{S:${'長'.repeat(101)}}`, '{S:a\tb}',
      '{PASSWORD}{S:暗証番号}', '{S:暗証番号}{TAB}{S:暗証番号}', '{s:暗証番号}']) {
      expect(() => parseAutoTypeSequence(sequence), sequence).toThrow(AutoTypeDslError)
    }
    expect(parseAutoTypeSequence('{S:暗証番号}{TAB}{S:確認番号}')).toHaveLength(3)
  })

  it('requires exactly one marked additional field with the label for {S:label}', () => {
    const pinRule: AutoTypeRule = { id: 'rule-pin', urlRuleId: 'login-url', sequence: '{USERNAME}{TAB}{PASSWORD}{TAB}{S:暗証番号}', enabled: true }
    const candidate = entry()
    expect(() => validateAutoTypeRule(pinRule, candidate)).toThrow(/暗証番号/u)
    candidate.fields.push({ id: 'pin', label: '暗証番号', purpose: 'secret', value: 'not-inspected', sensitive: true, autofill: false })
    expect(() => validateAutoTypeRule(pinRule, candidate), 'not marked for sites').toThrow(AutoTypeDslError)
    candidate.fields[2]!.autofill = true
    expect(validateAutoTypeRule(pinRule, candidate).steps).toHaveLength(5)
    candidate.fields.push({ id: 'pin-2', label: '暗証番号', purpose: 'secret', value: 'not-inspected', sensitive: true, autofill: true })
    expect(() => validateAutoTypeRule(pinRule, candidate), 'two fields with one label').toThrow(AutoTypeDslError)
    const byPassword: AutoTypeRule = { ...pinRule, sequence: '{USERNAME}{TAB}{S:Password}' }
    expect(() => validateAutoTypeRule(byPassword, entry()), 'ID and password keep their own tokens').toThrow(AutoTypeDslError)
  })

  it('rejects excessive aggregate waiting and focus movement', () => {
    expect(() => parseAutoTypeSequence('{USERNAME}{WAIT:2000}{WAIT:2000}{WAIT:2000}{TAB}{PASSWORD}')).toThrow(/total WAIT/u)
    expect(() => parseAutoTypeSequence('{USERNAME}{TAB}{TAB}{TAB}{TAB}{TAB}{PASSWORD}')).toThrow(/TAB/u)
  })

  it('binds a rule to one HTTPS exact URL and required autofill fields without reading their values', () => {
    const result = validateAutoTypeRule(validRule, entry())
    expect(result.normalizedScopeUrl).toBe('https://portal.example/login')
    expect(result.rule).toEqual(validRule)
  })

  it('accepts a desktop-only window-title rule without requiring a URL rule', () => {
    const desktopRule: AutoTypeRule = {
      id: 'desktop-rule', windowTitle: '*Ledger*', sequence: '{USERNAME}{TAB}{PASSWORD}{ENTER}', enabled: true,
    }
    const result = validateAutoTypeRule(desktopRule, entry())
    expect(result.rule).toEqual(desktopRule)
    expect(result.urlRule).toBeUndefined()
    expect(result.normalizedScopeUrl).toBeUndefined()
    expect(() => validateAutoTypeRule({ ...desktopRule, windowTitle: '' }, entry())).toThrow(/window title/u)
    expect(() => validateAutoTypeRule({ ...desktopRule, windowTitle: `ok\nno` }, entry())).toThrow(/window title/u)
  })

  it.each([
    { url: 'http://portal.example/login', mode: 'exact' as const },
    { url: 'https://portal.example/login?next=admin', mode: 'exact' as const },
    { url: 'https://portal.example/login?', mode: 'exact' as const },
    { url: 'https://portal.example/login#', mode: 'exact' as const },
    { url: 'https://portal.example/', mode: 'host' as const },
    { url: 'https://portal.example/', mode: 'subdomain' as const },
    { url: 'https://portal.example/', mode: 'path-prefix' as const },
  ])('rejects an unsafe or over-broad URL scope %#', (urlRule) => {
    const candidate = entry()
    candidate.urls = [{ id: 'login-url', ...urlRule }]
    expect(() => validateAutoTypeRule(validRule, candidate)).toThrow(AutoTypeDslError)
  })

  it('accepts a non-root HTTPS path-prefix and rejects missing, ambiguous, or non-autofill fields', () => {
    const candidate = entry()
    candidate.urls = [{ id: 'login-url', url: 'https://portal.example/service/login', mode: 'path-prefix' }]
    expect(validateAutoTypeRule(validRule, candidate).normalizedScopeUrl).toBe('https://portal.example/service/login')
    candidate.fields[1]!.autofill = false
    expect(() => validateAutoTypeRule(validRule, candidate)).toThrow(/password/u)
    candidate.fields[1]!.autofill = true
    candidate.urls.push({ ...candidate.urls[0]! })
    expect(() => validateAutoTypeRule(validRule, candidate)).toThrow(/one existing URL rule/u)
  })

  it('strictly validates rule JSON and rejects duplicate rule or URL scope identities', () => {
    expect(() => validateAutoTypeRule({ ...validRule, provider: 'claude' }, entry())).toThrow(/unsupported/u)
    const candidate = entry(validRule)
    candidate.autoTypeRules = [validRule, { ...validRule, id: 'rule-2' }]
    expect(() => validateAutoTypeRules(candidate)).toThrow(/one Auto-Type rule/u)
    candidate.autoTypeRules = [validRule, { ...validRule, urlRuleId: 'other-url' }]
    expect(() => validateAutoTypeRules(candidate)).toThrow(/existing URL rule/u)
  })
})
