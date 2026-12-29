import { describe, expect, it } from 'vitest'
import { normalizeUrl, rankUrlRules, scoreUrlRule } from './url'
import type { UrlRule } from './types'
import { EMPTY_EQUIVALENT_DOMAIN_SETTINGS, resolveEquivalentDomainGroups } from './equivalentDomains'

const rules: UrlRule[] = [
  { id: 'prefix', url: 'https://example.com/admin', mode: 'path-prefix' },
  { id: 'sub', url: 'https://example.com', mode: 'subdomain' },
  { id: 'host', url: 'https://example.com', mode: 'host' },
  { id: 'exact', url: 'https://example.com/admin/login', mode: 'exact' },
]

describe('URL matching', () => {
  it('does not offer an https rule on an http page, while an http rule still serves https', () => {
    for (const mode of ['exact', 'host', 'subdomain', 'path-prefix'] as const) {
      expect(scoreUrlRule({ id: mode, url: 'https://example.com/', mode },
        mode === 'subdomain' ? 'http://login.example.com/' : 'http://example.com/')).toBeNull()
    }
    expect(scoreUrlRule({ id: 'plain', url: 'http://example.com/', mode: 'host' }, 'https://example.com/')).not.toBeNull()
  })

  it('normalizes host case, IDN, default ports, and dot segments', () => {
    expect(normalizeUrl('HTTPS://BÜCHER.Example:443/a/../login#section')).toBe('https://xn--bcher-kva.example/login')
  })

  it('rejects unsafe schemes and embedded credentials', () => {
    expect(() => normalizeUrl('javascript:alert(1)')).toThrow(/HTTP/)
    expect(() => normalizeUrl('https://user:password@example.com')).toThrow(/Credentials/)
  })

  it('scores exact, host, subdomain, then path-prefix in defined priority order', () => {
    expect(rankUrlRules(rules, 'https://example.com/admin/login').map((match) => match.mode)).toEqual([
      'exact', 'host', 'path-prefix',
    ])
    expect(scoreUrlRule(rules[1]!, 'https://team.example.com/')?.mode).toBe('subdomain')
    expect(scoreUrlRule(rules[1]!, 'https://example.com.evil.test/')).toBeNull()
  })

  it('requires a path-segment boundary for path-prefix matching', () => {
    expect(scoreUrlRule(rules[0]!, 'https://example.com/admin/users')).not.toBeNull()
    expect(scoreUrlRule(rules[0]!, 'https://example.com/administrator')).toBeNull()
  })
})

describe('URL matching across equivalent domains', () => {
  const equivalentDomains = resolveEquivalentDomainGroups(EMPTY_EQUIVALENT_DOMAIN_SETTINGS)
  const apple: UrlRule = { id: 'apple', url: 'https://apple.com/', mode: 'host' }

  it('matches a host or subdomain rule on an equivalent domain, below every ordinary match', () => {
    const match = scoreUrlRule(apple, 'https://www.icloud.com/login', { equivalentDomains })
    expect(match?.equivalent).toBe(true)
    expect(match?.mode).toBe('host')
    const ordinary = scoreUrlRule({ id: 'icloud', url: 'https://www.icloud.com/', mode: 'path-prefix' }, 'https://www.icloud.com/login')
    expect(match!.score).toBeLessThan(ordinary!.score)
    expect(scoreUrlRule({ ...apple, mode: 'subdomain' }, 'https://www.icloud.com/', { equivalentDomains })?.equivalent).toBe(true)
  })

  it('leaves exact and path-prefix rules, other schemes, and calls without the groups alone', () => {
    expect(scoreUrlRule({ ...apple, mode: 'exact' }, 'https://icloud.com/', { equivalentDomains })).toBeNull()
    expect(scoreUrlRule({ ...apple, mode: 'path-prefix' }, 'https://icloud.com/', { equivalentDomains })).toBeNull()
    expect(scoreUrlRule(apple, 'http://icloud.com/', { equivalentDomains })).toBeNull()
    expect(scoreUrlRule(apple, 'https://icloud.com/')).toBeNull()
  })

  it('ranks the equivalent rule after a rule for the page\'s own host', () => {
    const own: UrlRule = { id: 'own', url: 'https://www.icloud.com/', mode: 'host' }
    expect(rankUrlRules([apple, own], 'https://www.icloud.com/', { equivalentDomains }).map(match => match.rule.id)).toEqual(['own', 'apple'])
  })
})
