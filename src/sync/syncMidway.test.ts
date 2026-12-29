import { expect, it } from 'vitest'
import { encryptVaultDocument, randomBytes, toBase64Url, wrapSpaceKey } from '../core'
import type { VaultSession } from '../storage/vaultPersistence'
import { checkedPull, resolveVaultSyncConflict, synchronizeVault, type PendingVaultSyncConflict } from './vaultSync'

const SPACE_ID = '00000000-0000-4000-8000-000000000101'

it('takes a revision another device saved between HEAD and GET, but never an older one', async () => {
  const dek = randomBytes(32)
  const now = '2030-01-01T00:00:00.000Z'
  const wrap = await wrapSpaceKey(dek, randomBytes(32), 'user', '00000000-0000-4000-8000-000000000002', SPACE_ID)
  const envelope = await encryptVaultDocument({
    schemaVersion: 1, vaultId: SPACE_ID, spaceId: SPACE_ID, name: 'test',
    createdAt: now, updatedAt: now, entries: [], tombstones: [], changes: [], settings: {},
  }, dek, [wrap], {
    name: 'argon2id', salt: toBase64Url(randomBytes(16)), userKekSalt: toBase64Url(randomBytes(32)),
    memoryKiB: 65_536, iterations: 3, parallelism: 1,
  }, 1)
  const received = (revision: number, payloadHash = envelope.payloadHash) => ({ envelope, revision, payloadHash, updatedAt: now })
  expect(checkedPull(received(5), SPACE_ID, 5).revision).toBe(5)
  expect(checkedPull(received(6), SPACE_ID, 5).revision).toBe(6)
  expect(() => checkedPull(received(4), SPACE_ID, 5)).toThrow('同期サーバーの暗号文形式が正しくありません。')
  expect(() => checkedPull(received(6, 'x'), SPACE_ID, 5)).toThrow('同期サーバーの暗号文形式が正しくありません。')
})

it('answers with a state instead of throwing when the sync settings cannot be read', async () => {
  // Node has no IndexedDB, so reading the settings really fails here.
  const session = {} as VaultSession
  const label = '同期の設定を読めません。施錠してから、もう一度解錠してください。'
  expect(await synchronizeVault(session)).toEqual({ session, state: 'error', label })
  expect(await resolveVaultSyncConflict(session, {} as PendingVaultSyncConflict, {})).toEqual({ session, state: 'error', label })
})
