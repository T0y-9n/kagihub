import { describe, expect, it } from 'vitest'
import { parseOwnerTransferPackage } from './ownerTransfer'

describe('Owner transfer package', () => {
  const valid = { format: 'key-vault-owner-transfer', version: 2, syncBaseUrl: 'https://vault.example.test/api',
    organizationId: '00000000-0000-4000-8000-000000000001', oldOwnerUserId: '00000000-0000-4000-8000-000000000002',
    targetUserId: '00000000-0000-4000-8000-000000000004', transferId: '00000000-0000-4000-8000-000000000005',
    transferCode: 'A'.repeat(43), inviteSecret: 'A'.repeat(22),
    ownerPublicKey: 'BA' + 'A'.repeat(85), expiresAt: '2026-08-14T01:00:00.000Z' }

  it('is strict and rejects added secret-bearing fields', () => {
    expect(parseOwnerTransferPackage(valid)).toEqual(valid)
    expect(() => parseOwnerTransferPackage({ ...valid, version: 1 })).toThrow()
    expect(() => parseOwnerTransferPackage({ ...valid, password: 'never' })).toThrow()
    expect(() => parseOwnerTransferPackage({ ...valid, transferCode: 'short' })).toThrow()
  })
})
