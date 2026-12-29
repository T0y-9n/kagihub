import { beforeAll, describe, expect, it } from 'vitest'
import type { VaultEntry } from '../vault/types'
import {
  buildTwoFactorAudit, fetchTwoFactorSites, matchTwoFactorSite, TWO_FACTOR_SITES_ENDPOINT, twoFactorFinding,
  type TwoFactorList,
} from './twoFactorSites'

// These tests read the real public list of 2fa.directory (sites that accept an authenticator app). Nothing from
// a vault is sent: the list is asked for whole, and the entries below are made here with made-up values.
const login = (id: string, url: string, otp = false): VaultEntry => ({
  id, parentId: null, kind: 'login', title: id, description: '', environment: 'cloud', ownerLabel: '', url,
  fields: [
    { id: `${id}-p`, label: 'パスワード', purpose: 'password', value: `${id}-Strong-Passphrase-42!`, sensitive: true, autofill: true },
    ...(otp ? [{ id: `${id}-o`, label: 'ワンタイムパスワード', purpose: 'otp-secret' as const, value: 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP', sensitive: true, autofill: false }] : []),
  ],
  tags: [], favorite: false, updatedAt: '2026-11-01T00:00:00.000Z', space: 'shared',
})

let list: TwoFactorList

beforeAll(async () => {
  list = await fetchTwoFactorSites()
}, 60_000)

describe('two-factor site list from 2fa.directory', () => {
  it('asks for the whole list, with nothing from the vault in the address', () => {
    expect(TWO_FACTOR_SITES_ENDPOINT).toBe('https://api.2fa.directory/v3/totp.json')
    expect(fetchTwoFactorSites.length).toBe(0)
  })

  it('reads every site with its main and additional domains', () => {
    expect(list.sites.length).toBeGreaterThan(500)
    expect(Number.isNaN(Date.parse(list.fetchedAt))).toBe(false)
    expect(list.sites.find(site => site.name === 'GitHub')).toMatchObject({ domains: ['github.com'] })
    expect(list.sites.find(site => site.name === '1Password')?.domains).toEqual(['1password.com', '1password.ca', '1password.eu'])
  })
})

describe('matching the vault sites on this device', () => {
  it('finds the site of a login, including its subdomains and additional domains', () => {
    expect(matchTwoFactorSite(login('a', 'https://github.com/login'), list.sites)?.name).toBe('GitHub')
    expect(matchTwoFactorSite(login('a', 'https://gist.github.com/'), list.sites)?.name).toBe('GitHub')
    expect(matchTwoFactorSite(login('a', 'https://my.1password.eu/'), list.sites)?.name).toBe('1Password')
  })

  it('does not take a different site that only ends with the same letters', () => {
    expect(matchTwoFactorSite(login('a', 'https://notgithub.com/'), list.sites)).toBeNull()
  })

  it('ignores groups and logins without a web address', () => {
    expect(matchTwoFactorSite({ ...login('g', 'https://github.com/'), kind: 'group' }, list.sites)).toBeNull()
    expect(matchTwoFactorSite(login('a', ''), list.sites)).toBeNull()
  })
})

describe('the notice', () => {
  it('suggests an authenticator app when the site accepts one and the login keeps no one-time code', () => {
    const finding = twoFactorFinding(login('a', 'https://github.com/'), list.sites)
    expect(finding).toMatchObject({ code: 'two-factor-available', level: 'warning', title: '二段階認証が使えます' })
    expect(finding!.detail).toContain('GitHub')
    expect(finding!.link).toMatch(/^https:\/\/docs\.github\.com\//u)
  })

  it('stays quiet once the login keeps a one-time code', () => {
    expect(twoFactorFinding(login('a', 'https://github.com/', true), list.sites)).toBeNull()
  })

  it('lists the logins that could add one, for the security screen', () => {
    const rows = buildTwoFactorAudit([login('plain', 'https://github.com/'), login('done', 'https://github.com/', true),
      login('other', 'https://fixture.test/')], list.sites)
    expect(rows.map(row => [row.id, row.path, row.site.name])).toEqual([['plain', '共有 / plain', 'GitHub']])
  })
})
