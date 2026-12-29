import { describe, expect, it } from 'vitest'
import { prepareEntryAutoType } from './entryAutoType'

const base = {
  sequence: '{USERNAME}{TAB}{PASSWORD}', url: 'https://portal.example/login',
  windowTitle: '*Portal*',
  username: 'user', password: 'secret', newRuleId: 'macro-new', newUrlRuleId: 'url-new',
}

describe('Entry Auto-Type preparation', () => {
  it('creates one enabled rule bound to a new exact URL rule', () => {
    expect(prepareEntryAutoType(base)).toEqual({
      rule: { id: 'macro-new', urlRuleId: 'url-new', windowTitle: '*Portal*', sequence: base.sequence, enabled: true },
      urlRules: [{ id: 'url-new', url: base.url, mode: 'exact' }], error: null,
    })
  })

  it('creates a desktop-only rule with the default sequence when only a window title is entered', () => {
    expect(prepareEntryAutoType({ ...base, url: '', sequence: '', windowTitle: '*Ledger*' })).toEqual({
      rule: { id: 'macro-new', windowTitle: '*Ledger*', sequence: '{USERNAME}{TAB}{PASSWORD}{ENTER}', enabled: true },
      urlRules: [],
      error: null,
    })
  })

  it('uses the core validator for unsupported tokens and unsafe URL scopes', () => {
    expect(prepareEntryAutoType({ ...base, sequence: '{USERNAME}{CLICK}{PASSWORD}' }).error).toContain('使えるのは')
    expect(prepareEntryAutoType({ ...base, sequence: '{USERNAME}{ENTER}{PASSWORD}{ENTER}{TOTP}{ENTER}' }).error).toContain('{TOTP} を使うには')
    expect(prepareEntryAutoType({ ...base, sequence: '{USERNAME}{ENTER}{PASSWORD}{ENTER}{TOTP}{ENTER}', totp: 'otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ' }).error).toBeNull()
    expect(prepareEntryAutoType({ ...base, idpOrigins: ['http://accounts.google.com'] }).error).toContain('IdP origin')
    expect(prepareEntryAutoType({ ...base, url: 'http://portal.example/login' }).error).toContain('HTTPS')
    expect(prepareEntryAutoType({ ...base, existingUrlRules: [
      { id: 'url-new', url: base.url, mode: 'host' },
    ] }).error).toContain('HTTPS')
  })

  // {S:field name}: the editor checks the rule against the entry's own additional fields.
  it('accepts {S:label} only for one additional field marked for sites, and says why otherwise', () => {
    const sequence = '{USERNAME}{TAB}{PASSWORD}{TAB}{S:暗証番号}'
    const pin = { id: 'pin', label: '暗証番号', purpose: 'secret' as const, value: 'not-inspected', sensitive: true, autofill: true }
    expect(prepareEntryAutoType({ ...base, sequence, additionalFields: [pin] }).error).toBeNull()
    for (const additionalFields of [[], [{ ...pin, autofill: false }], [pin, { ...pin, id: 'pin-2' }]]) {
      const error = prepareEntryAutoType({ ...base, sequence, additionalFields }).error
      expect(error).toContain('{S:暗証番号}')
      expect(error).toContain('サイトへ入力する')
    }
    expect(prepareEntryAutoType({ ...base, sequence: '{USERNAME}{TAB}{S: 暗証番号}', additionalFields: [pin] }).error).toContain('{S:欄の名前}')
    expect(prepareEntryAutoType({ ...base, sequence: '{USERNAME}{CLICK}' }).error).toContain('{S:欄の名前}')
  })

  it('preserves existing rule identities and a safe non-root path-prefix', () => {
    const result = prepareEntryAutoType({
      ...base, sequence: '{PASSWORD}', url: 'https://portal.example/services/login',
      existingRule: { id: 'macro-existing', urlRuleId: 'url-existing', sequence: '{USERNAME}', enabled: false },
      existingUrlRules: [{ id: 'url-existing', url: 'https://portal.example/services', mode: 'path-prefix' }],
    })
    expect(result).toMatchObject({ error: null, rule: {
      id: 'macro-existing', urlRuleId: 'url-existing', sequence: '{PASSWORD}', enabled: false,
    }, urlRules: [{ id: 'url-existing', url: 'https://portal.example/services/login', mode: 'path-prefix' }] })
  })

  it('removes the macro when the input is blank and rejects a non-first URL association', () => {
    expect(prepareEntryAutoType({ ...base, sequence: '   ', windowTitle: '' })).toEqual({
      urlRules: [{ id: 'url-new', url: base.url, mode: 'exact' }], error: null,
    })
    const mismatch = prepareEntryAutoType({
      ...base,
      existingRule: { id: 'macro', urlRuleId: 'url-second', sequence: base.sequence, enabled: true },
      existingUrlRules: [
        { id: 'url-first', url: base.url, mode: 'exact' },
        { id: 'url-second', url: 'https://portal.example/other', mode: 'exact' },
      ],
    })
    expect(mismatch.error).toContain('先頭のURL')
  })
})
