import { describe, expect, it } from 'vitest'
import {
  DEFAULT_EQUIVALENT_DOMAIN_GROUPS, EMPTY_EQUIVALENT_DOMAIN_SETTINGS, EQUIVALENT_DOMAINS_SETTING,
  addCustomEquivalentGroup, equivalentDomainSettings, equivalentDomainSettingsFromSettings, equivalentHostsFor,
  equivalentHostsForUrlRules, hostsAreEquivalent, normalizeEquivalentDomain, removeCustomEquivalentGroup,
  resolveEquivalentDomainGroups, setDefaultEquivalentGroupEnabled,
} from './equivalentDomains'

const defaults = resolveEquivalentDomainGroups(EMPTY_EQUIVALENT_DOMAIN_SETTINGS)

describe('the bundled equivalent domain groups', () => {
  it('ships between 15 and 30 groups, each with a stable id and at least two distinct, valid domains', () => {
    expect(DEFAULT_EQUIVALENT_DOMAIN_GROUPS.length).toBeGreaterThanOrEqual(15)
    expect(DEFAULT_EQUIVALENT_DOMAIN_GROUPS.length).toBeLessThanOrEqual(30)
    expect(new Set(DEFAULT_EQUIVALENT_DOMAIN_GROUPS.map(group => group.id)).size).toBe(DEFAULT_EQUIVALENT_DOMAIN_GROUPS.length)
    for (const group of DEFAULT_EQUIVALENT_DOMAIN_GROUPS) {
      expect(group.domains.length).toBeGreaterThanOrEqual(2)
      expect(new Set(group.domains).size).toBe(group.domains.length)
      for (const domain of group.domains) expect(normalizeEquivalentDomain(domain)).toBe(domain)
    }
  })

  it('holds the pairs people expect, Japanese ones included', () => {
    expect(hostsAreEquivalent('apple.com', 'icloud.com', defaults)).toBe(true)
    expect(hostsAreEquivalent('accounts.google.com', 'www.youtube.com', defaults)).toBe(true)
    expect(hostsAreEquivalent('login.live.com', 'outlook.com', defaults)).toBe(true)
    expect(hostsAreEquivalent('www.amazon.co.jp', 'www.amazon.com', defaults)).toBe(true)
    expect(hostsAreEquivalent('www.dmm.com', 'www.dmm.co.jp', defaults)).toBe(true)
  })
})

describe('host equivalence', () => {
  it('matches a group domain and its subdomains, never a look-alike that only ends with the same letters', () => {
    expect(hostsAreEquivalent('appleid.apple.com', 'www.icloud.com', defaults)).toBe(true)
    expect(hostsAreEquivalent('apple.com', 'evilicloud.com', defaults)).toBe(false)
    expect(hostsAreEquivalent('apple.com', 'icloud.com.evil.test', defaults)).toBe(false)
    expect(hostsAreEquivalent('apple.com', 'google.com', defaults)).toBe(false)
  })

  it('does not call a host equivalent to itself (that is an ordinary match)', () => {
    expect(hostsAreEquivalent('apple.com', 'apple.com', defaults)).toBe(false)
  })

  it('lists the other domains of every group the host belongs to', () => {
    expect(equivalentHostsFor('www.icloud.com', defaults)).toEqual(['apple.com', 'me.com'])
    expect(equivalentHostsFor('unknown.example.test', defaults)).toEqual([])
  })
})

describe('the person\'s own groups and the defaults they switch off', () => {
  it('turns a default group off and on again by its id', () => {
    const off = setDefaultEquivalentGroupEnabled(EMPTY_EQUIVALENT_DOMAIN_SETTINGS, 'apple', false)
    expect(off.excludedDefaults).toEqual(['apple'])
    expect(hostsAreEquivalent('apple.com', 'icloud.com', resolveEquivalentDomainGroups(off))).toBe(false)
    const on = setDefaultEquivalentGroupEnabled(off, 'apple', true)
    expect(on.excludedDefaults).toEqual([])
  })

  it('adds a group from typed domains, normalizing them and dropping repeats', () => {
    const result = addCustomEquivalentGroup(EMPTY_EQUIVALENT_DOMAIN_SETTINGS, ' Example.TEST, https://www.example-mail.test/login  example.test ')
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(result.settings.custom).toEqual([['example.test', 'www.example-mail.test']])
    expect(hostsAreEquivalent('portal.example.test', 'www.example-mail.test', resolveEquivalentDomainGroups(result.settings))).toBe(true)
  })

  it('refuses fewer than two domains, a public suffix, an IP address and a bare top-level name', () => {
    expect(addCustomEquivalentGroup(EMPTY_EQUIVALENT_DOMAIN_SETTINGS, 'example.test').ok).toBe(false)
    expect(addCustomEquivalentGroup(EMPTY_EQUIVALENT_DOMAIN_SETTINGS, 'co.jp example.test').ok).toBe(false)
    expect(addCustomEquivalentGroup(EMPTY_EQUIVALENT_DOMAIN_SETTINGS, '192.168.1.10 example.test').ok).toBe(false)
    expect(addCustomEquivalentGroup(EMPTY_EQUIVALENT_DOMAIN_SETTINGS, 'com example.test').ok).toBe(false)
  })

  it('removes one of the person\'s groups by its position', () => {
    const settings = { custom: [['a.example.test', 'b.example.test'], ['c.example.test', 'd.example.test']], excludedDefaults: [] }
    expect(removeCustomEquivalentGroup(settings, 0).custom).toEqual([['c.example.test', 'd.example.test']])
  })

  it('round-trips through the encrypted settings and ignores anything malformed stored there', () => {
    const settings = { custom: [['a.example.test', 'b.example.test']], excludedDefaults: ['apple'] }
    expect(equivalentDomainSettingsFromSettings(equivalentDomainSettings(settings))).toEqual(settings)
    expect(Object.keys(equivalentDomainSettings(settings))).toEqual([EQUIVALENT_DOMAINS_SETTING])
    expect(equivalentDomainSettingsFromSettings(undefined)).toEqual(EMPTY_EQUIVALENT_DOMAIN_SETTINGS)
    expect(equivalentDomainSettingsFromSettings({ [EQUIVALENT_DOMAINS_SETTING]: {
      custom: [['a.example.test'], ['co.jp', 'b.example.test', 'c.example.test'], 'x'], excludedDefaults: ['apple', 'no-such-group', 3],
    } })).toEqual({ custom: [['b.example.test', 'c.example.test']], excludedDefaults: ['apple'] })
  })
})

describe('equivalent hosts for an entry\'s URL rules', () => {
  it('uses host and subdomain rules, and never exact or path-prefix rules', () => {
    expect(equivalentHostsForUrlRules([{ id: 'a', url: 'https://appleid.apple.com/', mode: 'host' }], defaults)).toEqual(['icloud.com', 'me.com'])
    expect(equivalentHostsForUrlRules([{ id: 'a', url: 'https://apple.com/', mode: 'subdomain' }], defaults)).toEqual(['icloud.com', 'me.com'])
    expect(equivalentHostsForUrlRules([{ id: 'a', url: 'https://apple.com/', mode: 'exact' }], defaults)).toEqual([])
    expect(equivalentHostsForUrlRules([{ id: 'a', url: 'https://apple.com/account', mode: 'path-prefix' }], defaults)).toEqual([])
    expect(equivalentHostsForUrlRules([{ id: 'a', url: 'not a url', mode: 'host' }], defaults)).toEqual([])
  })
})
