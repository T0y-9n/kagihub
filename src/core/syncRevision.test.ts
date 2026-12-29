import { describe, expect, it } from 'vitest'
import { withSyncRevision, verifySyncRevision } from './syncRevision'
import type { VaultEnvelope } from './types'

const dek = Uint8Array.from({ length: 32 }, (_, index) => index)
const envelope: VaultEnvelope = {
  format: 'key-vault-envelope', formatVersion: 2, vaultId: 'vault', spaceId: 'space',
  kdf: { name: 'argon2id', salt: 'salt', userKekSalt: 'kek', memoryKiB: 65_536, iterations: 3, parallelism: 1 },
  wrappedKeys: [],
  payload: { algorithm: 'AES-GCM', iv: 'iv', ciphertext: 'ciphertext' },
  payloadHash: 'hash',
}

describe('authenticated sync revision', () => {
  it('uses the fixed format, digest, and HKDF test vector', async () => {
    const signed = await withSyncRevision(dek, envelope, 7)
    expect(signed.syncRevision).toEqual({ revision: 7, mac: 'DF0ORgQH-KKpmUW5UAm6XCvSFahe5UkYUP6llN8Nerk' })
    expect(await verifySyncRevision(dek, signed, 7)).toBe(true)
    const reordered = Object.fromEntries(Object.entries(signed).reverse()) as unknown as VaultEnvelope
    expect(await verifySyncRevision(dek, reordered, 7)).toBe(true)
  })

  it('requires the authenticated revision, envelope fields and DEK to agree', async () => {
    const signed = await withSyncRevision(dek, envelope, 7)
    expect(await verifySyncRevision(dek, envelope, 7)).toBe(false)
    expect(await verifySyncRevision(dek, signed, 8)).toBe(false)
    expect(await verifySyncRevision(new Uint8Array(32), signed, 7)).toBe(false)
    expect(await verifySyncRevision(dek, { ...signed, spaceId: 'other-space' }, 7)).toBe(false)
    expect(await verifySyncRevision(dek, { ...signed, payload: { ...signed.payload, ciphertext: 'other' } }, 7)).toBe(false)
    const wrappedKeys: VaultEnvelope['wrappedKeys'] = [{
      recipientType: 'user', recipientId: 'test', algorithm: 'AES-GCM', iv: 'iv', ciphertext: 'wrap',
    }]
    expect(await verifySyncRevision(dek, { ...signed, wrappedKeys }, 7)).toBe(false)
  })

  it('accepts the same authenticated snapshot and newer revisions', async () => {
    const current = await withSyncRevision(dek, envelope, 7)
    const previous = await withSyncRevision(dek, envelope, 6)
    const next = await withSyncRevision(dek, envelope, 9)
    const separateSnapshot = await withSyncRevision(dek, { ...envelope, payloadHash: 'another' }, 7)

    expect(await verifySyncRevision(dek, current, 7, current.syncRevision)).toBe(true)
    expect(await verifySyncRevision(dek, next, 9, current.syncRevision)).toBe(true)
    expect(await verifySyncRevision(dek, previous, 6, current.syncRevision)).toBe(false)
    expect(await verifySyncRevision(dek, separateSnapshot, 7, current.syncRevision)).toBe(false)
  })
})
