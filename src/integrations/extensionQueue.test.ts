import { describe, expect, it } from 'vitest'
import { applyExtensionRecords, EMPTY_APP_ACCESS, type AppDeliveryLog, type AppGrant, type AppGrantProposal } from '../features/appGrants/appGrants'
import { knownExtensionQueueReceiptTokens, persistedGrantProposalIds, supersededGrantProposalIds } from './extensionQueue'
import type { VaultEntry } from '../features/vault/types'

const sha = 'a'.repeat(64)
const entry: VaultEntry = {
  id: 'entry-queue', parentId: null, kind: 'login', title: 'Trial', description: '', environment: 'cloud', ownerLabel: '',
  url: 'https://trial.example.test', fields: [], tags: [], favorite: false, updatedAt: '2026-11-27T00:00:00.000Z', space: 'personal',
}

function grant(index: number): AppGrant {
  const suffix = String(index).padStart(12, '0')
  return {
    id: `11111111-1111-4111-8111-${suffix}`, appId: index === 0 ? 'trial-app' : `other-${index}`,
    appLabel: 'Trial', entryId: entry.id, purpose: 'mail_account', createdAt: '2026-11-26T00:00:00.000Z',
    createdByDeviceId: 'device', lastUsedAt: null, revokedAt: null,
    binaryPath: 'C:/trial/app.exe', binarySha256: sha, identityUpdatedAt: null,
  }
}

function proposal(proposalId: string, appId: string, binarySha256 = sha): AppGrantProposal {
  return {
    proposalId, appId, appLabel: 'Trial', entryId: entry.id, purpose: 'mail_account',
    binaryPath: 'C:/trial/app.exe', binarySha256, createdAt: '2026-11-27T00:00:00.000Z',
  }
}

function log(id: string, at: string): AppDeliveryLog {
  return { id, at, deviceId: 'device', appId: 'trial-app', appLabel: 'Trial', entryId: entry.id,
    entryPath: '個人 / Trial', auto: false, result: 'DENIED' }
}

describe('extension queue grant receipts', () => {
  it('does not receipt an update displaced by the 100-grant retention limit', () => {
    const update = proposal('22222222-2222-4222-8222-222222222222', 'trial-app', 'b'.repeat(64))
    const addition = proposal('33333333-3333-4333-8333-333333333333', 'new-app')
    const applied = applyExtensionRecords({ ...EMPTY_APP_ACCESS, grants: Array.from({ length: 100 }, (_, index) => grant(index)) },
      { proposals: [update, addition], logs: [] }, {
        entries: [entry], deviceId: 'device', now: '2026-11-27T01:00:00.000Z',
        newId: () => '44444444-4444-4444-8444-444444444444',
      })

    expect(applied.updated).toHaveLength(1)
    expect(applied.created).toHaveLength(1)
    expect(applied.state.grants).toHaveLength(100)
    expect(applied.state.grants.some(item => item.appId === 'trial-app' && item.binarySha256 === 'b'.repeat(64))).toBe(false)
    expect(persistedGrantProposalIds([update, addition], applied.state.grants)).toEqual(new Set([addition.proposalId]))
  })

  it('receipts ordered updates together only when the last queued version is persisted', () => {
    const first = proposal('55555555-5555-4555-8555-555555555555', 'trial-app', 'b'.repeat(64))
    const latest = proposal('66666666-6666-4666-8666-666666666666', 'trial-app', 'c'.repeat(64))
    const applied = applyExtensionRecords({ ...EMPTY_APP_ACCESS, grants: [grant(0)] }, { proposals: [first, latest], logs: [] }, {
      entries: [entry], deviceId: 'device', now: '2026-11-27T01:00:00.000Z',
    })
    expect(applied.state.grants[0]?.binarySha256).toBe('c'.repeat(64))
    expect(persistedGrantProposalIds([first, latest], applied.state.grants)).toEqual(new Set([first.proposalId, latest.proposalId]))
  })

  it('retains an old queued receipt beside the newest history and the next queue batch', () => {
    const queuedOld = log('queued-old', '2020-01-01T00:00:00.000Z')
    const queuedNew = log('queued-new', '2020-01-02T00:00:00.000Z')
    const recent = Array.from({ length: 500 }, (_, index) => log(`recent-${index}`, new Date(Date.UTC(2026, 0, 2, 0, index)).toISOString()))
    const applied = applyExtensionRecords({ ...EMPTY_APP_ACCESS, logs: [...recent, queuedOld] },
      { proposals: [], logs: [queuedOld, queuedNew] }, { entries: [entry], deviceId: 'device' })

    expect(applied.state.logs).toHaveLength(502)
    expect(applied.state.logs.map(item => item.id)).toContain('queued-old')
    expect(applied.state.logs.map(item => item.id)).toContain('queued-new')
  })

  it('recognizes receipts saved by another browser profile in the same encrypted vault', () => {
    const tokens = knownExtensionQueueReceiptTokens({
      'extensionQueueReceipts:trial-extension:profile-a': ['grant:known-proposal'],
      'extensionQueueReceipts:other-extension:profile-b': ['grant:unrelated'],
      'extensionQueueReceipts:trial-extension:profile-c': ['log:known-log'],
    }, 'trial-extension')

    expect(tokens).toEqual(new Set(['grant:known-proposal', 'log:known-log']))
  })

  it('marks an older queued grant proposal superseded by a newer saved identity', () => {
    const older = proposal('77777777-7777-4777-8777-777777777777', 'trial-app')
    older.createdAt = '2026-11-27T00:00:00.000Z'
    const current = { ...grant(0), binaryPath: 'C:/trial/newer.exe', binarySha256: 'b'.repeat(64),
      identityUpdatedAt: '2026-11-27T01:00:00.000Z' }

    expect(supersededGrantProposalIds([older], [current])).toEqual(new Set([older.proposalId]))
    expect(persistedGrantProposalIds([older], [current])).toEqual(new Set([older.proposalId]))
  })

  it('keeps a saved revocation when a queued proposal has the same timestamp', () => {
    const queued = proposal('77777777-7777-4777-8777-777777777777', 'trial-app')
    const revoked = { ...grant(0), revokedAt: queued.createdAt }
    expect(supersededGrantProposalIds([queued], [revoked])).toEqual(new Set([queued.proposalId]))
    expect(persistedGrantProposalIds([queued], [revoked])).toEqual(new Set([queued.proposalId]))
  })
})
