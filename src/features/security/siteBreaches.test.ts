import { beforeAll, describe, expect, it } from 'vitest'
import type { VaultEntry } from '../vault/types'
import {
  buildSiteBreachAudit, fetchSiteBreaches, matchSiteBreaches, needsBreachRefresh, SITE_BREACHES_ENDPOINT, siteBreachFinding,
  type SiteBreachList,
} from './siteBreaches'

// These tests read the real public breach list of Have I Been Pwned. Nothing from a vault is sent: the list is
// asked for whole, and the entries below are made here with made-up values.
const login = (id: string, url: string, changedAt: string, extra: Partial<VaultEntry> = {}): VaultEntry => ({
  id, parentId: null, kind: 'login', title: id, description: '', environment: 'cloud', ownerLabel: '', url,
  fields: [{ id: `${id}-p`, label: 'パスワード', purpose: 'password', value: `${id}-Strong-Passphrase-42!`, sensitive: true, autofill: true }],
  tags: [], favorite: false, updatedAt: '2026-11-01T00:00:00.000Z', passwordChangedAt: changedAt, space: 'personal', ...extra,
})

let list: SiteBreachList

beforeAll(async () => {
  list = await fetchSiteBreaches()
}, 60_000)

describe('site breach list from Have I Been Pwned', () => {
  it('asks for the whole list, with nothing from the vault in the address', () => {
    expect(SITE_BREACHES_ENDPOINT).toBe('https://haveibeenpwned.com/api/v3/breaches')
    expect(fetchSiteBreaches.length).toBe(0)
  })

  it('keeps the breaches that name a site, and drops the made-up, spam and retired ones', () => {
    expect(list.breaches.length).toBeGreaterThan(500)
    expect(Number.isNaN(Date.parse(list.fetchedAt))).toBe(false)
    expect(list.breaches.every(breach => breach.domain && breach.domain === breach.domain.toLowerCase())).toBe(true)
    const adobe = list.breaches.find(breach => breach.name === 'Adobe')
    expect(adobe).toMatchObject({ domain: 'adobe.com', breachDate: '2013-10-04', passwords: true })
  })
})

describe('matching the vault sites on this device', () => {
  it('flags a login whose password was last changed before the breach', () => {
    const hits = matchSiteBreaches(login('a', 'https://www.adobe.com/account', '2012-01-01T00:00:00.000Z'), list.breaches)
    expect(hits.map(hit => hit.name)).toContain('Adobe')
  })

  it('stays quiet once the password was changed after the breach', () => {
    expect(matchSiteBreaches(login('a', 'https://adobe.com/', '2020-01-01T00:00:00.000Z'), list.breaches)
      .some(hit => hit.name === 'Adobe')).toBe(false)
  })

  it('does not take a different site that only ends with the same letters', () => {
    expect(matchSiteBreaches(login('a', 'https://notadobe.com/', '2000-01-01T00:00:00.000Z'), list.breaches)
      .some(hit => hit.name === 'Adobe')).toBe(false)
  })

  it('counts from the last update when the change day was never recorded', () => {
    const entry = login('a', 'https://adobe.com/', '', { passwordChangedAt: undefined, updatedAt: '2011-05-01T00:00:00.000Z' })
    expect(matchSiteBreaches(entry, list.breaches).some(hit => hit.name === 'Adobe')).toBe(true)
  })

  it('ignores groups and logins without a web address', () => {
    expect(matchSiteBreaches({ ...login('g', 'https://adobe.com/', '2000-01-01T00:00:00.000Z'), kind: 'group' }, list.breaches)).toEqual([])
    expect(matchSiteBreaches(login('a', '', '2000-01-01T00:00:00.000Z'), list.breaches)).toEqual([])
    expect(matchSiteBreaches(login('a', 'not a url', '2000-01-01T00:00:00.000Z'), list.breaches)).toEqual([])
  })

  it('lists the flagged logins for the security screen with their full path', () => {
    const rows = buildSiteBreachAudit([
      login('old', 'https://adobe.com/', '2012-01-01T00:00:00.000Z'),
      login('new', 'https://adobe.com/', '2024-01-01T00:00:00.000Z'),
    ], list.breaches)
    expect(rows.map(row => [row.id, row.path])).toEqual([['old', '個人 / old']])
    expect(rows[0].breaches.some(hit => hit.name === 'Adobe')).toBe(true)
  })

  it('excludes archived logins from the breach audit until restored', () => {
    const archived = login('archived', 'https://adobe.com/', '2012-01-01T00:00:00.000Z')
    expect(buildSiteBreachAudit([{ ...archived, archived: true }], list.breaches)).toEqual([])
    expect(buildSiteBreachAudit([{ ...archived, archived: false }], list.breaches).map(row => row.id)).toEqual([archived.id])
  })
})

describe('the notice on the entry', () => {
  it('asks to change the ID and the password, naming the breach and its day', () => {
    const finding = siteBreachFinding(login('a', 'https://adobe.com/', '2012-01-01T00:00:00.000Z'), list.breaches)
    expect(finding).toMatchObject({ code: 'site-breach', level: 'danger', title: 'このサイトで流出が報じられました' })
    expect(finding!.detail).toContain('ID（変えられる場合）とパスワードを変えてください')
    expect(finding!.relatedPaths!.some(line => line.includes('Adobe') && line.includes('2013/10/4') && line.includes('パスワードを含む'))).toBe(true)
  })

  it('has nothing to say when the site is not in the list', () => {
    expect(siteBreachFinding(login('a', 'https://adobe.com/', '2024-01-01T00:00:00.000Z'), list.breaches)).toBeNull()
  })
})

describe('once a day', () => {
  const now = new Date('2026-12-01T12:00:00.000Z')
  it('asks again only when there is no list or it is a day old', () => {
    expect(needsBreachRefresh(null, now)).toBe(true)
    expect(needsBreachRefresh('2026-12-01T00:00:00.000Z', now)).toBe(false)
    expect(needsBreachRefresh('2026-11-30T11:59:00.000Z', now)).toBe(true)
    expect(needsBreachRefresh('broken', now)).toBe(true)
  })
})
