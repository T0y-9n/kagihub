import { describe, expect, it } from 'vitest'
import type { SpaceKind, VaultEntry } from '../vault/types'
import { buildVaultSafetyScore } from './securityAudit'
import { buildUnsecuredSiteAudit, isLocalNetworkHost, unsecuredUrls, upgradeEntryToHttps } from './unsecuredSites'

const at = '2026-12-02T07:00:00.000Z'

function login(space: SpaceKind, id: string, url: string, ruleUrls: string[] = []): VaultEntry {
  return {
    space, id, parentId: null, kind: 'login', title: `項目${id}`, description: '', environment: 'local', ownerLabel: '',
    url, ...(ruleUrls.length ? { urlRules: ruleUrls.map((ruleUrl, index) => ({ id: `rule-${id}-${index}`, url: ruleUrl, mode: 'exact' as const })) } : {}),
    fields: [{ id: `field-${id}`, label: '秘密', purpose: 'password', value: crypto.randomUUID() + 'Aa!', sensitive: true, autofill: true }],
    tags: [], favorite: false, updatedAt: at,
  }
}

describe('unsecured websites (http logins)', () => {
  it('treats loopback, .localhost, .test and private IPv4 hosts as the local network', () => {
    for (const host of ['localhost', '127.0.0.1', '[::1]', '::1', 'router.localhost', 'nas.test', '10.0.0.5', '172.16.0.1', '172.31.255.254', '192.168.0.20'])
      expect(isLocalNetworkHost(host), host).toBe(true)
    for (const host of ['example.com', '172.15.0.1', '172.32.0.1', '11.0.0.1', '192.169.0.1', 'localhost.example.com', 'test.example.com', '8.8.8.8'])
      expect(isLocalNetworkHost(host), host).toBe(false)
  })

  it('lists every http login URL of an entry, outside the local network, and none of the https ones', () => {
    const entry = login('personal', 'a', 'http://shop.example.com/login', ['https://secure.example.com', 'http://old.example.org/', 'http://192.168.1.1/', 'http://shop.example.com/login'])
    expect(unsecuredUrls(entry)).toEqual(['http://shop.example.com/login', 'http://old.example.org/'])
    expect(unsecuredUrls(login('personal', 'b', 'https://example.com'))).toEqual([])
    expect(unsecuredUrls(login('personal', 'c', 'http://localhost:8080/'))).toEqual([])
    expect(unsecuredUrls(login('personal', 'd', 'not a url'))).toEqual([])
  })

  it('builds rows only for active logins that have an unsecured URL', () => {
    const plain = login('personal', 'plain', 'http://example.com/')
    const archived = { ...login('personal', 'old', 'http://example.net/'), archived: true }
    const note: VaultEntry = { ...login('personal', 'note', 'http://example.org/'), kind: 'note' }
    const lan = login('shared', 'lan', 'http://10.1.2.3/')
    const rows = buildUnsecuredSiteAudit([plain, archived, note, lan])
    expect(rows).toHaveLength(1)
    expect(rows[0]).toMatchObject({ space: 'personal', id: 'plain', urls: ['http://example.com/'] })
    expect(rows[0]!.path).toContain('項目plain')
  })

  it('changes only the scheme of the unsecured URLs to https and keeps the local ones', () => {
    const entry = login('personal', 'up', 'http://Shop.example.com:8080/a?b=1#c', ['http://192.168.0.10/admin', 'HTTP://other.example.com/x'])
    const next = upgradeEntryToHttps(entry, false)
    expect(next.url).toBe('https://Shop.example.com:8080/a?b=1#c')
    expect(next.urlRules?.map(rule => rule.url)).toEqual(['http://192.168.0.10/admin', 'https://other.example.com/x'])
    expect(next.urlRules?.map(rule => rule.id)).toEqual(entry.urlRules?.map(rule => rule.id))
    expect(unsecuredUrls(next)).toEqual([])
    expect(next.fields).toEqual(entry.fields)
  })

  it('refuses to change a shared entry without the right to write the shared vault', () => {
    const shared = login('shared', 'team', 'http://example.com/')
    expect(() => upgradeEntryToHttps(shared, false)).toThrow('共有金庫の編集権限が必要です。')
    expect(upgradeEntryToHttps(shared, true).url).toBe('https://example.com/')
  })

  it('counts an entry whose only finding is http as half healthy, lighter than weak or reused', () => {
    const safe = login('personal', 'safe', 'https://example.com/')
    const http = login('personal', 'http', 'http://example.com/')
    expect(buildVaultSafetyScore([safe, http], [{ space: 'personal', id: 'http', kinds: ['http'] }]).score).toBe(75)
    expect(buildVaultSafetyScore([safe, http], [{ space: 'personal', id: 'http', kinds: ['weak'] }]).score).toBe(50)
    expect(buildVaultSafetyScore([safe, http], [{ space: 'personal', id: 'http', kinds: ['http', 'reused'] }]).score).toBe(50)
    expect(buildVaultSafetyScore([safe, http], [{ space: 'personal', id: 'http', kinds: ['http'] }])).toMatchObject({ healthy: 1, total: 2 })
  })

  it('leaves out .local devices, bare host names, link-local addresses and private IPv6', () => {
    for (const host of ['nas.local', 'router', '169.254.10.20', '[fe80::1]', '[fd12:3456::1]', '[fc00::1]', 'printer.lan', 'gw.home.arpa'])
      expect(isLocalNetworkHost(host), host).toBe(true)
    for (const host of ['local.example.com', '169.253.0.1', '[2606:4700::1111]', 'fd12.example.com', 'fe80.example.com'])
      expect(isLocalNetworkHost(host), host).toBe(false)
  })
})
