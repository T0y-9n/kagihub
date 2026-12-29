import { expect, it } from 'vitest'
import type { VaultEntry } from '../vault/types'
import { buildTwoFactorAudit, twoFactorFinding, type TwoFactorSite } from './twoFactorSites'

const sites: TwoFactorSite[] = [{ name: 'Example', domains: ['example.com'], documentation: undefined } as TwoFactorSite]
const login = (id: string, extra: Partial<VaultEntry> = {}): VaultEntry => ({
  id, parentId: null, kind: 'login', title: id, description: '', environment: 'cloud', ownerLabel: '', url: 'https://example.com/', fields: [],
  tags: [], favorite: false, updatedAt: '2026-11-01T00:00:00.000Z', space: 'personal', ...extra,
})

it('leaves archived logins and logins that sign in with another service out of the two-factor audit', () => {
  const plain = login('plain')
  const archived = login('archived', { archived: true })
  const linked = login('linked', { signInWith: { provider: 'google' } as VaultEntry['signInWith'] })
  expect(buildTwoFactorAudit([plain, archived, linked], sites).map(row => row.id)).toEqual(['plain'])
  expect(twoFactorFinding(plain, sites)?.code).toBe('two-factor-available')
  expect(twoFactorFinding(archived, sites)).toBeNull()
  expect(twoFactorFinding(linked, sites)).toBeNull()
})
