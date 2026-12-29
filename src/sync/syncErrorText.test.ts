import { expect, it } from 'vitest'
import { buildInitialSetupPackage } from './bootstrapPackage'
import { classifyVaultSyncError, configureVaultSync } from './vaultSync'
import type { VaultSession } from '../storage/vaultPersistence'
import type { StoredVaultMetadata } from '../storage/encryptedVaultStore'

it('explains an internal code in words and keeps the code for support', () => {
  const label = (code: string) => classifyVaultSyncError(new Error(code), true).label
  expect(label('REVOCATION_HISTORY_LINK_INVALID')).toBe('端末の失効の記録を確認できません (REVOCATION_HISTORY_LINK_INVALID)')
  expect(label('VAULT_ROTATION_LOCAL_WRAP_INVALID')).toBe('共有の鍵の切り替えを確認できません (VAULT_ROTATION_LOCAL_WRAP_INVALID)')
  expect(label('DEVICE_SIGNING_KEY_UNAVAILABLE')).toBe('この端末の鍵を確認できません (DEVICE_SIGNING_KEY_UNAVAILABLE)')
  expect(label('UNLOCK_SUPERSEDED')).toBe('同期エラー (UNLOCK_SUPERSEDED)')
  expect(label('同期設定が壊れています。')).toBe('同期設定が壊れています。')
})

it('does not show the English message of a browser storage error', () => {
  const error = new DOMException('The transaction was aborted, so the request cannot be fulfilled.', 'AbortError')
  expect(classifyVaultSyncError(error, true)).toEqual({ state: 'error', label: '同期エラー' })
})

it('says the sync URL is wrong instead of passing on the English browser message', async () => {
  await expect(configureVaultSync('vault example', 'x'.repeat(40), {} as VaultSession)).rejects.toThrow('同期URLが正しくありません。')
  expect(() => buildInitialSetupPackage({} as StoredVaultMetadata, { organizationName: 'A', ownerEmail: 'a@example.test',
    ownerDisplayName: 'A', ownerDeviceName: 'PC', syncBaseUrl: '', allowedOrigin: 'https://vault.example.test' }))
    .toThrow('同期URLが正しくありません。')
})
