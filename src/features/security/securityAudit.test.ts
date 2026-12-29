import { describe, expect, it } from 'vitest'
import type { AuditKind, SpaceKind, VaultEntry } from '../vault/types'
import { auditIgnoredKinds, buildVaultSafetyScore, isAuditIgnored, updateAuditIgnore } from './securityAudit'

const at = '2026-12-02T07:00:00.000Z'

function login(space: SpaceKind, id: string, secret: string): VaultEntry {
  return {
    space, id, parentId: null, kind: 'login', title: `項目${id}`, description: '', environment: 'local', ownerLabel: '',
    url: '', fields: [{ id: `field-${id}`, label: '秘密', purpose: 'password', value: secret, sensitive: true, autofill: true }],
    tags: [], favorite: false, updatedAt: at,
  }
}

describe('vault safety score and audit exclusions', () => {
  it('changes the score when a finding is excluded and restores it when the entry returns', () => {
    const healthy = login('personal', 'safe', crypto.randomUUID() + 'Aa!')
    const troubled = login('personal', 'weak', crypto.randomUUID().slice(0, 7))
    const issues = [{ space: troubled.space, id: troubled.id, kinds: ['weak'] as const }]

    expect(buildVaultSafetyScore([healthy, troubled], issues)).toEqual({ score: 50, label: '気をつける', healthy: 1, total: 2, excluded: 0 })

    const excluded = updateAuditIgnore(troubled, ['weak'], true, at, false)
    expect(isAuditIgnored(excluded, 'weak')).toBe(true)
    expect(buildVaultSafetyScore([healthy, excluded], issues)).toEqual({ score: 100, label: 'よい', healthy: 1, total: 1, excluded: 1 })

    const restored = updateAuditIgnore(excluded, ['weak'], false, at, false)
    expect(restored.auditIgnore).toBeUndefined()
    expect(buildVaultSafetyScore([healthy, restored], issues)).toEqual({ score: 50, label: '気をつける', healthy: 1, total: 2, excluded: 0 })
  })

  it('uses integer boundary labels and keeps an entry in the denominator while another problem remains', () => {
    const entries = Array.from({ length: 5 }, (_, index) => login('personal', `entry-${index}`, crypto.randomUUID() + 'Aa!'))
    const target = updateAuditIgnore(entries[0]!, ['weak'], true, at, false)
    const issues = [{ space: target.space, id: target.id, kinds: ['weak', 'reused'] as const }]
    expect(buildVaultSafetyScore([target, ...entries.slice(1)], issues)).toEqual({ score: 80, label: 'よい', healthy: 4, total: 5, excluded: 0 })

    const two = entries.slice(0, 2)
    expect(buildVaultSafetyScore(two, [{ space: two[0]!.space, id: two[0]!.id, kinds: ['old'] }]).label).toBe('気をつける')
    expect(buildVaultSafetyScore(entries.slice(0, 3), entries.slice(0, 2).map(entry => ({ space: entry.space, id: entry.id, kinds: ['old'] })))).toMatchObject({ score: 33, label: '直す' })
  })

  it('rejects changing a shared entry without shared write permission', () => {
    const shared = login('shared', 'shared', crypto.randomUUID())
    expect(() => updateAuditIgnore(shared, ['old'], true, at, false)).toThrow('共有金庫の編集権限')
    expect(updateAuditIgnore(shared, ['old'], true, at, true).auditIgnore).toEqual({ kinds: ['old'], at })
  })

  it('ignores unrecognized persisted audit kinds without treating them as excluded findings', () => {
    const persisted = {
      ...login('personal', 'future', crypto.randomUUID()),
      auditIgnore: { kinds: ['weak', 'future-kind'] as AuditKind[], at },
    }
    expect(auditIgnoredKinds(persisted)).toEqual(['weak'])
    expect(isAuditIgnored(persisted, 'reused')).toBe(false)
  })
})
