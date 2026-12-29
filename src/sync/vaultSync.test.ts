import { describe, expect, it } from 'vitest'
import { randomBytes, toBase64Url, wrapSpaceKey, type VaultEnvelope } from '../core'
import { SyncHttpError } from './syncClient'
import { assertMatchingLegacyUserWrap, assertMatchingSyncKdf, classifyVaultSyncError, LegacySyncWrapMismatch } from './vaultSync'

const SHARED_ID = '00000000-0000-4000-8000-000000000101'

function envelope(spaceId: string, payloadHash: string): VaultEnvelope {
  return {
    format: 'key-vault-envelope', formatVersion: 1, vaultId: spaceId, spaceId,
    kdf: {
      name: 'argon2id', salt: toBase64Url(new Uint8Array(16).fill(1)),
      userKekSalt: toBase64Url(new Uint8Array(32).fill(2)), memoryKiB: 65_536, iterations: 3, parallelism: 1,
    },
    wrappedKeys: [],
    payload: { algorithm: 'AES-GCM', iv: 'aXYxMjM0NTY3ODkw', ciphertext: `ciphertext-${payloadHash}` },
    payloadHash,
  }
}

describe('sync envelope key derivation parameters', () => {
  const reference = envelope(SHARED_ID, 'reference').kdf

  it('accepts equal values from separate envelopes', () => {
    expect(() => assertMatchingSyncKdf(reference, { ...reference })).not.toThrow()
  })

  it.each([
    { salt: 'b3RoZXI' },
    { userKekSalt: 'b3RoZXI' },
    { memoryKiB: 32_768 },
    { iterations: 4 },
    { parallelism: 2 },
  ])('rejects a mismatch in %j', (changed) => {
    expect(() => assertMatchingSyncKdf(reference, { ...reference, ...changed }))
      .toThrow('鍵導出設定が一致しません')
  })
})

it('keeps the current user’s legacy wrap consistent when configuring sync', async () => {
  const userId = '00000000-0000-4000-8000-000000000002'
  const dek = randomBytes(32)
  const kek = randomBytes(32)
  const wrap = await wrapSpaceKey(dek, kek, 'user', userId, SHARED_ID)
  const reference = { ...envelope(SHARED_ID, 'reference'), wrappedKeys: [wrap] }
  const independentWrap = await wrapSpaceKey(dek, kek, 'user', userId, SHARED_ID)
  const independent = { ...reference, wrappedKeys: [independentWrap] }

  expect(() => assertMatchingLegacyUserWrap(reference, structuredClone(reference), userId)).not.toThrow()
  expect(() => assertMatchingLegacyUserWrap({ ...reference, wrappedKeys: [] }, independent, userId)).not.toThrow()
  expect(() => assertMatchingLegacyUserWrap(reference, independent, userId))
    .toThrow(LegacySyncWrapMismatch)
})

describe('vault sync error states', () => {
  it('does not mislabel an online fetch failure as offline', () => {
    expect(classifyVaultSyncError(new TypeError('Failed to fetch'), true)).toEqual({ state: 'error', label: '同期サーバーへ接続できません' })
  })
  it('keeps offline and conflict states distinct', () => {
    expect(classifyVaultSyncError(new TypeError('Failed to fetch'), false).state).toBe('offline')
    expect(classifyVaultSyncError(new SyncHttpError(409, 'conflict'), true).state).toBe('conflict')
  })
  it('reports authentication and authorization failures distinctly', () => {
    expect(classifyVaultSyncError(new SyncHttpError(401, 'unauthorized'), true).label).toBe('同期の認証に失敗しました')
    expect(classifyVaultSyncError(new SyncHttpError(403, 'forbidden'), true).label).toBe('この端末には同期権限がありません')
    expect(classifyVaultSyncError(new SyncHttpError(426, 'upgrade'), true).label).toBe('更新してください')
  })
})
