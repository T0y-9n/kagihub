import { describe, expect, it } from 'vitest'
import type { VaultEntry } from '../vault/types'
import { checkPasswordBreaches } from './breachCheck'
import { buildPasswordAgeAudit, passwordAge } from './passwordAge'
import { buildPasswordAudit, findEntrySecurityIssues } from './passwordSecurity'
import { buildSiteBreachAudit, matchSiteBreaches, type SiteBreach } from './siteBreaches'

const entry: VaultEntry = {
  id: 'site', parentId: null, kind: 'login', title: '文書サービス', description: '', environment: 'cloud', ownerLabel: '',
  url: 'https://docs.example.test/login', fields: [], tags: [], favorite: false, updatedAt: '2024-01-01T00:00:00.000Z',
  space: 'personal', signInWith: { provider: 'google', accountLabel: '仕事用' },
}

const breach: SiteBreach = {
  name: 'DocsIncident', title: '文書サービス', domain: 'example.test', breachDate: '2025-01-01',
  addedDate: '2025-01-02T00:00:00.000Z', passwords: true,
}

describe('passwordless sign-in audit exclusions', () => {
  it('does not report weak, reused or old password findings', () => {
    expect(buildPasswordAudit([entry])).toEqual([])
    expect(findEntrySecurityIssues(entry, [entry], new Date('2026-01-01T00:00:00.000Z'))).toEqual([])
    expect(passwordAge(entry, new Date('2026-01-01T00:00:00.000Z'))).toBeNull()
    expect(buildPasswordAgeAudit([entry], new Date('2026-01-01T00:00:00.000Z'))).toEqual([])
  })

  it('does not hash or query a password and does not match site breach dates', async () => {
    await expect(checkPasswordBreaches([entry])).resolves.toMatchObject({ checked: 0, failed: 0, breached: [] })
    expect(matchSiteBreaches(entry, [breach])).toEqual([])
    expect(buildSiteBreachAudit([entry], [breach])).toEqual([])
  })
})
