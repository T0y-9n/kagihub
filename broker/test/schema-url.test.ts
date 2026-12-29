import { readFile } from 'node:fs/promises'
import { describe, expect, it } from 'vitest'
import { createSessionSchema, isLoopbackDeliverUrl } from '../src/schemas.js'
import { normalizeAutofillOrigin } from '../src/url-policy.js'

describe('session metadata boundary', () => {
  const valid = {
    activeTab: { origin: 'https://EXAMPLE.com:443', tabId: 1, windowId: 2, documentId: 'doc-1' },
    entries: [{ id: 'local-id', origins: ['https://example.com'] }],
    expiresAt: Date.now() + 60_000,
  }

  it('normalizes HTTPS and allowlisted LAN HTTP origins while rejecting URL data', () => {
    expect(normalizeAutofillOrigin('https://BÜCHER.example:443')).toBe('https://xn--bcher-kva.example')
    expect(normalizeAutofillOrigin('http://192.168.0.10:80')).toBe('http://192.168.0.10')
    expect(() => normalizeAutofillOrigin('http://example.com')).toThrow()
    expect(() => normalizeAutofillOrigin('https://example.com/login')).toThrow()
    expect(() => normalizeAutofillOrigin('https://example.com/?token=value')).toThrow()
  })

  it('uses the same LAN HTTP fixture as the extension', async () => {
    const fixtures = JSON.parse(await readFile(new URL('../../extension/lan-origin-fixtures.json', import.meta.url), 'utf8')) as Array<{url:string;allowed:boolean;origin?:string}>
    for (const fixture of fixtures) {
      const value = new URL(fixture.url); value.pathname = '/'; value.search = ''; value.hash = ''
      if (fixture.allowed) expect(normalizeAutofillOrigin(value.href), fixture.url).toBe(fixture.origin)
      else expect(() => normalizeAutofillOrigin(value.href), fixture.url).toThrow()
    }
  })

  it('judges loopback deliverUrl exactly like the extension (shared fixture extension/loopback-deliver-fixtures.json)', async () => {
    const fixtures = JSON.parse(await readFile(new URL('../../extension/loopback-deliver-fixtures.json', import.meta.url), 'utf8')) as Array<{url:string;loopback:boolean}>
    expect(fixtures.length).toBeGreaterThanOrEqual(15)
    for (const fixture of fixtures) expect(isLoopbackDeliverUrl(fixture.url), fixture.url).toBe(fixture.loopback)
  })

  it('accepts only local identifiers, origins, active-tab binding, and expiry', () => {
    const parsed = createSessionSchema.parse(valid)
    expect(parsed.activeTab.origin).toBe('https://example.com')
    expect(parsed.entries[0]?.origins).toEqual(['https://example.com'])
  })

  it('accepts no more than ten prefiltered candidates whose sole origin matches the active tab', () => {
    expect(createSessionSchema.safeParse({
      ...valid,
      entries: Array.from({ length: 10 }, (_, index) => ({ id: `id-${index}`, origins: ['https://example.com'] })),
    }).success).toBe(true)
    expect(createSessionSchema.safeParse({
      ...valid,
      entries: Array.from({ length: 11 }, (_, index) => ({ id: `id-${index}`, origins: ['https://example.com'] })),
    }).success).toBe(false)
    expect(createSessionSchema.safeParse({
      ...valid,
      entries: [{ id: 'wrong-origin', origins: ['https://other.example'] }],
    }).success).toBe(false)
    expect(createSessionSchema.safeParse({
      ...valid,
      entries: [{ id: 'inventory', origins: ['https://example.com', 'https://other.example'] }],
    }).success).toBe(false)
  })

  it.each(['username', 'usernameHint', 'password', 'secret', 'token', 'title', 'path', 'space', 'envelope'])(
    'rejects the forbidden entry field %s',
    (field) => {
      const body = structuredClone(valid) as typeof valid & { entries: Array<Record<string, unknown>> }
      body.entries[0]![field] = 'must-not-cross-the-bridge'
      expect(createSessionSchema.safeParse(body).success).toBe(false)
    },
  )
})
