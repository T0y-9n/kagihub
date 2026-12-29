import { describe, expect, it } from 'vitest'
import type { StoredCipherEnvelope, StoredVaultMetadata } from './encryptedVaultStore'
import { buildEncryptedVaultBackup, validateEncryptedVaultBackup, type EncryptedVaultBackupV1 } from './vaultBackup'
import { sha256, toBase64Url, utf8 } from '../core'

const b64 = (bytes: number) => toBase64Url(new Uint8Array(bytes).fill(7))
const wrapped = (recipientType: 'user' | 'organization-management') => ({ recipientType, recipientId: recipientType === 'user' ? 'owner' : 'org', algorithm: 'AES-GCM' as const, iv: b64(12), ciphertext: b64(48) })
const envelope = (spaceId: string) => ({ format: 'key-vault-envelope' as const, formatVersion: 1 as const, vaultId: `vault-${spaceId}`, spaceId, kdf: { name: 'argon2id' as const, salt: b64(16), userKekSalt: b64(32), memoryKiB: 65536, iterations: 3, parallelism: 1 }, wrappedKeys: [wrapped('user'), wrapped('organization-management')], payload: { algorithm: 'AES-GCM' as const, iv: b64(12), ciphertext: b64(48) }, payloadHash: b64(32) })
const canonicalJson = (value: unknown): string => {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  if (value && typeof value === 'object') return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson((value as Record<string, unknown>)[key])}`).join(',')}}`
  return JSON.stringify(value)
}

async function fixture(): Promise<EncryptedVaultBackupV1> {
  const spaces: StoredCipherEnvelope[] = [
    { spaceId: '00000000-0000-4000-8000-000000000101', revision: 4, savedAt: '2026-08-14T00:00:00.000Z', envelope: envelope('00000000-0000-4000-8000-000000000101') },
    { spaceId: '00000000-0000-4000-8000-000000000102', revision: 6, savedAt: '2026-08-14T00:00:00.000Z', envelope: envelope('00000000-0000-4000-8000-000000000102') },
  ]
  const metadata: StoredVaultMetadata = {
    id: 'organization', organizationId: 'org', userId: 'owner', ownerUserId: 'owner', role: 'owner',
    spaceIds: { shared: spaces[0]!.spaceId, personal: spaces[1]!.spaceId },
    wrappedManagementKey: wrapped('user'), savedAt: '2026-08-14T00:00:00.000Z',
  }
  const payload = { format: 'key-vault-backup' as const, version: 1 as const, createdAt: '2026-08-14T00:00:00.000Z', spaces, metadata }
  return { ...payload, manifestHash: toBase64Url(await sha256(utf8(canonicalJson(payload)))) }
}

describe('encrypted vault backup', () => {
  it('accepts a complete encrypted backup', async () => expect((await validateEncryptedVaultBackup(await fixture())).spaces).toHaveLength(2))
  it('rejects a modified revision before writing IndexedDB', async () => {
    const backup = await fixture(); backup.spaces[0]!.revision += 1
    await expect(validateEncryptedVaultBackup(backup)).rejects.toThrow('変更または破損')
  })
  it('rejects backups without the organization management wrap', async () => {
    const backup = await fixture(); backup.spaces[0]!.envelope.wrappedKeys = [wrapped('user')]
    await expect(validateEncryptedVaultBackup(backup)).rejects.toThrow('金庫の情報')
  })
  it('restores a vault that has been synchronized (version 2 envelopes)', async () => {
    const { metadata, spaces } = await fixture()
    const [shared, personal] = spaces.map((space): StoredCipherEnvelope => ({ ...space, envelope: {
      ...space.envelope, formatVersion: 2, syncRevision: { revision: space.revision, mac: b64(32) },
    } }))
    const backup = await buildEncryptedVaultBackup(metadata, shared!, personal!, new Date('2026-08-14T00:00:00.000Z'))
    const read = await validateEncryptedVaultBackup(JSON.parse(JSON.stringify(backup)))
    expect(read.spaces.map((space) => space.envelope.formatVersion)).toEqual([2, 2])
    // An envelope saved on the device after the last synchronization carries no revision proof yet.
    delete shared!.envelope.syncRevision
    expect((await buildEncryptedVaultBackup(metadata, shared!, personal!, new Date())).spaces).toHaveLength(2)
  })
  it('refuses to write a backup that could not be restored', async () => {
    const { metadata, spaces } = await fixture()
    const broken = structuredClone(spaces[0]!)
    broken.envelope.payloadHash = b64(8)
    await expect(buildEncryptedVaultBackup(metadata, broken, spaces[1]!, new Date())).rejects.toThrow('金庫の情報')
  })
  it('rejects an unknown envelope version and a malformed revision proof', async () => {
    const { metadata, spaces } = await fixture()
    for (const patch of [{ formatVersion: 3 }, { formatVersion: 2, syncRevision: { revision: 1, mac: 'x' } }]) {
      const broken = { ...spaces[0]!, envelope: { ...spaces[0]!.envelope, ...patch } } as unknown as StoredCipherEnvelope
      await expect(buildEncryptedVaultBackup(metadata, broken, spaces[1]!, new Date())).rejects.toThrow('金庫の情報')
    }
  })
  it('rejects a cloned device sync configuration', async () => {
    const backup = await fixture()
    backup.metadata.encryptedSyncConfig = { iv: b64(12), ciphertext: b64(48) }
    await expect(validateEncryptedVaultBackup(backup)).rejects.toThrow('端末固有')
  })
})
