import { describe, expect, it } from 'vitest'
import {
  decryptVaultEnvelope,
  deriveUserKek,
  deriveUserKekFromMetadata,
  encryptVaultDocument,
  generateOrganizationManagementKey,
  generateSpaceDek,
  unwrapOrganizationManagementKey,
  unwrapSpaceKey,
  userKdfForEnvelope,
  wrapOrganizationManagementKey,
  wrapSpaceKey,
} from './crypto'
import { fromBase64Url, randomBytes, toBase64Url } from './encoding'
import { generateKeyFile, readKeyFileSecret, validateKeyFile } from './key-file'
import type { KdfParameters, VaultDocument } from './types'

const document: VaultDocument = {
  schemaVersion: 1, vaultId: 'vault-a', spaceId: 'space-a', name: 'Test',
  createdAt: '2026-08-14T00:00:00.000Z', updatedAt: '2026-08-14T00:00:00.000Z',
  entries: [], tombstones: [], changes: [], settings: {},
}

function changeFirstBase64UrlCharacter(value: string): string {
  return `${value[0] === 'A' ? 'B' : 'A'}${value.slice(1)}`
}

describe('key files and vault cryptography', () => {
  it('accepts integer Argon2 costs only within the supported range', async () => {
    const { isSupportedKdfCost } = await import('./crypto')
    expect(isSupportedKdfCost(19 * 1024, 2, 1)).toBe(true)
    expect(isSupportedKdfCost(1024 * 1024, 20, 16)).toBe(true)
    expect(isSupportedKdfCost(1024 * 1024 + 1, 3, 1)).toBe(false)
    expect(isSupportedKdfCost(64 * 1024, 21, 1)).toBe(false)
    expect(isSupportedKdfCost(64 * 1024, 3, 17)).toBe(false)
    expect(isSupportedKdfCost(64 * 1024, 2.5, 1)).toBe(false)
    expect(isSupportedKdfCost('65536', 3, 1)).toBe(false)
  })

  it('generates and validates a 32-byte key file and rejects tampering', async () => {
    const keyFile = await generateKeyFile(new Uint8Array([1, 2, 3]))
    await expect(validateKeyFile(keyFile)).resolves.toEqual(keyFile)
    expect((await readKeyFileSecret(keyFile))).toHaveLength(32)
    await expect(validateKeyFile({ ...keyFile, keyData: changeFirstBase64UrlCharacter(keyFile.keyData) })).rejects.toThrow()
  })

  it('requires both the exact password and exact key file secret to reproduce the User KEK', async () => {
    const keyFileSecret = randomBytes(32)
    const first = await deriveUserKek(' 密碼🔐 ', keyFileSecret, { memoryKiB: 19 * 1024, iterations: 2 })
    const options = {
      passwordSalt: fromBase64Url(first.kdf.salt), userKekSalt: fromBase64Url(first.kdf.userKekSalt),
      memoryKiB: first.kdf.memoryKiB, iterations: first.kdf.iterations, parallelism: first.kdf.parallelism,
    }
    const same = await deriveUserKek(' 密碼🔐 ', keyFileSecret, options)
    const wrongPassword = await deriveUserKek('密碼🔐', keyFileSecret, options)
    const wrongFile = await deriveUserKek(' 密碼🔐 ', randomBytes(32), options)
    expect(same.key).toEqual(first.key)
    expect(wrongPassword.key).not.toEqual(first.key)
    expect(wrongFile.key).not.toEqual(first.key)
    const dek = generateSpaceDek()
    const wrapped = await wrapSpaceKey(dek, first.key, 'user', 'user-a', document.vaultId)
    await expect(unwrapSpaceKey(wrapped, wrongPassword.key, document.vaultId)).rejects.toThrow(/modified/)
    await expect(unwrapSpaceKey(wrapped, wrongFile.key, document.vaultId)).rejects.toThrow(/modified/)
  }, 30_000)

  it('round-trips the encrypted vault and rejects payload tampering', async () => {
    const dek = generateSpaceDek()
    const userKek = randomBytes(32)
    const wrapped = await wrapSpaceKey(dek, userKek, 'user', 'user-a', document.vaultId)
    expect(await unwrapSpaceKey(wrapped, userKek, document.vaultId)).toEqual(dek)
    const derived = await deriveUserKek('test', randomBytes(32), { memoryKiB: 19 * 1024, iterations: 2 })
    const documentWithMacro = structuredClone(document)
    documentWithMacro.entries = [{
      id: 'entry-a', parentId: null, kind: 'login', title: 'Portal',
      urls: [{ id: 'url-a', url: 'https://portal.example/login', mode: 'exact' }], fields: [],
      autoTypeRules: [{ id: 'macro-a', urlRuleId: 'url-a', sequence: '{USERNAME}{TAB}{PASSWORD}', enabled: true }],
      tags: [], favorite: false, createdAt: document.createdAt, updatedAt: document.updatedAt,
      updatedByDeviceId: 'device-a', revision: 1,
    }]
    const envelope = await encryptVaultDocument(documentWithMacro, dek, [wrapped], derived.kdf)
    expect(JSON.stringify(envelope)).not.toContain('{USERNAME}')
    await expect(decryptVaultEnvelope(envelope, dek)).resolves.toEqual(documentWithMacro)
    const openedLegacy = await decryptVaultEnvelope(envelope, dek)
    expect(openedLegacy.entries[0]).not.toHaveProperty('expiresAt')
    const altered = structuredClone(envelope)
    altered.payload.ciphertext = changeFirstBase64UrlCharacter(altered.payload.ciphertext)
    await expect(decryptVaultEnvelope(altered, dek)).rejects.toThrow(/modified/)
  }, 30_000)

  describe('version 2 envelope', () => {
    const kdf: KdfParameters = {
      name: 'argon2id',
      salt: toBase64Url(new Uint8Array(16).fill(1)),
      userKekSalt: toBase64Url(new Uint8Array(32).fill(2)),
      memoryKiB: 65_536,
      iterations: 3,
      parallelism: 1,
    }

    it('rejects an excessive cost in the selected recipient KDF', async () => {
      const dek = generateSpaceDek()
      const wrapped = await wrapSpaceKey(dek, randomBytes(32), 'user', 'user-a', document.vaultId)
      const envelope = await encryptVaultDocument(document, dek, [wrapped], kdf, 2)
      envelope.wrappedKeys[0].kdf = { ...kdf, memoryKiB: 2 ** 40 }

      await expect(deriveUserKekFromMetadata('test', randomBytes(32), userKdfForEnvelope(envelope, 'user-a')))
        .rejects.toThrow('Argon2 memory is outside the supported range')
    })

    it('writes v2 explicitly, keeps v1 as the default, and reads both', async () => {
      const dek = generateSpaceDek()
      const v1 = await encryptVaultDocument(document, dek, [], kdf)
      const v2 = await encryptVaultDocument(document, dek, [], kdf, 2)
      expect(v1.formatVersion).toBe(1)
      expect(v2.formatVersion).toBe(2)
      await expect(decryptVaultEnvelope(v1, dek)).resolves.toEqual(document)
      await expect(decryptVaultEnvelope(v2, dek)).resolves.toEqual(document)
    })

    it('rejects a v2 envelope whose declared identity, version, or KDF does not match', async () => {
      const dek = generateSpaceDek()
      const envelope = await encryptVaultDocument(document, dek, [], kdf, 2)
      const mismatches = [
        { ...envelope, vaultId: 'another-vault' },
        { ...envelope, spaceId: 'another-space' },
        { ...envelope, formatVersion: 1 as const },
        { ...envelope, kdf: { ...kdf, salt: toBase64Url(new Uint8Array(16).fill(3)) } },
        { ...envelope, kdf: { ...kdf, userKekSalt: toBase64Url(new Uint8Array(32).fill(4)) } },
        { ...envelope, kdf: { ...kdf, memoryKiB: 32_768 } },
        { ...envelope, kdf: { ...kdf, iterations: 4 } },
        { ...envelope, kdf: { ...kdf, parallelism: 2 } },
      ]
      for (const candidate of mismatches) {
        await expect(decryptVaultEnvelope(candidate, dek)).rejects.toThrow(/modified/)
      }
    })

    it('requires canonical salts and valid KDF costs when sealing v2', async () => {
      const dek = generateSpaceDek()
      const invalidSalt = { ...kdf, salt: kdf.salt.slice(0, -1) + 'R' }
      await expect(encryptVaultDocument(document, dek, [], invalidSalt, 2)).rejects.toThrow(/salt/)
      await expect(encryptVaultDocument(document, dek, [], { ...kdf, iterations: 1 }, 2))
        .rejects.toThrow(/iterations/)
    })
  })

  it('keeps the OMK wrap independent from a user Space DEK wrap', async () => {
    const ownerKek = randomBytes(32)
    const omk = generateOrganizationManagementKey()
    const wrappedOmk = await wrapOrganizationManagementKey(omk, ownerKek, 'owner-a', 'org-a')
    const recoveredOmk = await unwrapOrganizationManagementKey(wrappedOmk, ownerKek, 'org-a')
    const dek = generateSpaceDek()
    const managementWrap = await wrapSpaceKey(dek, recoveredOmk, 'organization-management', 'org-a', document.vaultId)
    await expect(unwrapSpaceKey(managementWrap, omk, document.vaultId)).resolves.toEqual(dek)
    await expect(unwrapSpaceKey(managementWrap, randomBytes(32), document.vaultId)).rejects.toThrow(/modified/)
  })
})
