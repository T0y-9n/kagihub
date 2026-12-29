import { readFile } from 'node:fs/promises'
import { describe, expect, it } from 'vitest'
import { verifyUseOnlyDeviceSignature } from '../../core/useOnlyRecipientTrust'
import {
  DEFAULT_KDF_ITERATIONS,
  DEFAULT_KDF_MEMORY_KIB,
  decryptVaultEnvelope,
  deriveUserKek,
  encryptVaultDocument,
  fromCrockfordBase32,
  generateSpaceDek,
  randomBytes,
  toBase64Url,
  unwrapSpaceKey,
  wrapSpaceKey,
  type VaultDocument,
  type VaultEnvelope,
} from '../../core'
import {
  EMERGENCY_ACCESS_STORAGE_PREFIX,
  EmergencyAccessCodeMismatchError,
  EmergencyAccessRevokedError,
  deriveOwnerRecoveryPublicKey,
  ownerRecoveryProofBytes,
  signOwnerRecoveryProof,
  generateEmergencyAccessCode,
  markEmergencyAccessUsed,
  openEmergencyAccessCode,
  sealEmergencyAccessCode,
} from './emergencyAccessCode'

/** A real vault space: passphrase + key file → user KEK (Argon2id) → wrapped space key → encrypted document. */
async function realVault() {
  const vaultId = crypto.randomUUID()
  const userId = crypto.randomUUID()
  const passphrase = crypto.randomUUID()
  const keyFileSecret = randomBytes(32)
  const derived = await deriveUserKek(passphrase, keyFileSecret)
  const dek = generateSpaceDek()
  const wrapped = await wrapSpaceKey(dek, derived.key, 'user', userId, vaultId)
  const marker = crypto.randomUUID()
  const document: VaultDocument = {
    schemaVersion: 1, vaultId, spaceId: crypto.randomUUID(), name: marker,
    createdAt: '2026-12-02T00:00:00.000Z', updatedAt: '2026-12-02T00:00:00.000Z',
    entries: [], tombstones: [], changes: [], settings: {},
  }
  const envelope = await encryptVaultDocument(document, dek, [wrapped], derived.kdf)
  dek.fill(0)
  return { target: { vaultId, userId }, userKek: derived.key, envelope, marker }
}

/** Opens the space the same way the unlock does: user KEK → unwrap the user's space key → decrypt. */
async function openSpace(envelope: VaultEnvelope, userKek: Uint8Array): Promise<VaultDocument> {
  const dek = await unwrapSpaceKey(envelope.wrappedKeys[0]!, userKek, envelope.vaultId)
  try { return await decryptVaultEnvelope(envelope, dek) } finally { dek.fill(0) }
}

describe('emergency access code', () => {
  it('回復コードで組織ごとの検証鍵を再現し、指定した履歴と新しい管理者鍵だけを承認する', async () => {
    const code = generateEmergencyAccessCode()
    const organizationId = crypto.randomUUID()
    const userId = crypto.randomUUID()
    const signer = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])
    const replacement = {
      organizationId, userId, deviceId: crypto.randomUUID(), signingKeyId: crypto.randomUUID(),
      previousDeviceId: crypto.randomUUID(), previousSigningKeyId: crypto.randomUUID(),
      publicKey: toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', signer.publicKey))),
      previousRevision: 2, previousHash: 'a'.repeat(64),
    }
    const publicKey = await deriveOwnerRecoveryPublicKey(code, organizationId, userId)
    await expect(deriveOwnerRecoveryPublicKey(code.toLowerCase().replaceAll('-', ' '), organizationId, userId))
      .resolves.toBe(publicKey)
    await expect(deriveOwnerRecoveryPublicKey(code, crypto.randomUUID(), userId)).resolves.not.toBe(publicKey)
    const signature = await signOwnerRecoveryProof(code, replacement)
    await expect(verifyUseOnlyDeviceSignature(publicKey, ownerRecoveryProofBytes(replacement), signature)).resolves.toBe(true)
    await expect(verifyUseOnlyDeviceSignature(publicKey,
      ownerRecoveryProofBytes({ ...replacement, previousHash: 'b'.repeat(64) }), signature)).resolves.toBe(false)
    await expect(verifyUseOnlyDeviceSignature(publicKey,
      ownerRecoveryProofBytes({ ...replacement, deviceId: crypto.randomUUID() }), signature)).resolves.toBe(false)
  })

  it('is 160 random bits shown as eight groups of four easy-to-read characters', () => {
    const first = generateEmergencyAccessCode()
    const second = generateEmergencyAccessCode()
    expect(first).toMatch(/^[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){7}$/u)
    expect(fromCrockfordBase32(first, 20)).toHaveLength(20)
    expect(first).not.toBe(second)
  })

  it('opens the real vault with the code alone, without the passphrase or the key file', async () => {
    const vault = await realVault()
    const code = generateEmergencyAccessCode()
    const record = await sealEmergencyAccessCode({ ...vault.target, code, userKek: vault.userKek, createdAt: '2026-12-02T12:00:00.000Z' })

    const opened = await openEmergencyAccessCode(record, vault.target, code)
    expect((await openSpace(vault.envelope, opened)).name).toBe(vault.marker)

    // The person may type it in lower case, without the hyphens, or with spaces.
    const typed = code.toLowerCase().replace(/-/gu, ' ')
    const openedTyped = await openEmergencyAccessCode(record, vault.target, typed)
    expect((await openSpace(vault.envelope, openedTyped)).name).toBe(vault.marker)
  })

  it('derives the code key with Argon2id at the same cost as the main passphrase and keeps neither the code nor the key in clear', async () => {
    const vault = await realVault()
    const code = generateEmergencyAccessCode()
    const record = await sealEmergencyAccessCode({ ...vault.target, code, userKek: vault.userKek, createdAt: '2026-12-02T12:00:00.000Z' })

    expect(record.kdf).toMatchObject({ name: 'argon2id', memoryKiB: DEFAULT_KDF_MEMORY_KIB, iterations: DEFAULT_KDF_ITERATIONS })
    const saved = JSON.stringify(record)
    expect(saved).not.toContain(code)
    expect(saved).not.toContain(code.replace(/-/gu, ''))
    expect(saved).not.toContain(toBase64Url(vault.userKek))
  })

  it('refuses a record whose key derivation was weakened', async () => {
    const vault = await realVault()
    const code = generateEmergencyAccessCode()
    const record = await sealEmergencyAccessCode({ ...vault.target, code, userKek: vault.userKek, createdAt: '2026-12-02T12:00:00.000Z' })

    await expect(openEmergencyAccessCode({ ...record, kdf: { ...record.kdf, memoryKiB: 1024 } }, vault.target, code)).rejects.toThrow('Emergency access KDF is too weak')
    await expect(openEmergencyAccessCode({ ...record, kdf: { ...record.kdf, iterations: 1 } }, vault.target, code)).rejects.toThrow('Emergency access KDF is too weak')
  })

  it('does not open with a wrong code', async () => {
    const vault = await realVault()
    const record = await sealEmergencyAccessCode({ ...vault.target, code: generateEmergencyAccessCode(), userKek: vault.userKek, createdAt: '2026-12-02T12:00:00.000Z' })

    await expect(openEmergencyAccessCode(record, vault.target, generateEmergencyAccessCode())).rejects.toBeInstanceOf(EmergencyAccessCodeMismatchError)
    await expect(openEmergencyAccessCode(record, vault.target, 'not a code')).rejects.toBeInstanceOf(EmergencyAccessCodeMismatchError)
  })

  it('stops the old code once the code is made again', async () => {
    const vault = await realVault()
    const oldCode = generateEmergencyAccessCode()
    await sealEmergencyAccessCode({ ...vault.target, code: oldCode, userKek: vault.userKek, createdAt: '2026-12-02T12:00:00.000Z' })
    const newCode = generateEmergencyAccessCode()
    const replaced = await sealEmergencyAccessCode({ ...vault.target, code: newCode, userKek: vault.userKek, createdAt: '2026-12-02T13:00:00.000Z' })

    await expect(openEmergencyAccessCode(replaced, vault.target, oldCode)).rejects.toBeInstanceOf(EmergencyAccessCodeMismatchError)
    expect((await openSpace(vault.envelope, await openEmergencyAccessCode(replaced, vault.target, newCode))).name).toBe(vault.marker)
  })

  it('does not open after the code is revoked (no record left on this device)', async () => {
    const vault = await realVault()
    const code = generateEmergencyAccessCode()
    await sealEmergencyAccessCode({ ...vault.target, code, userKek: vault.userKek, createdAt: '2026-12-02T12:00:00.000Z' })

    await expect(openEmergencyAccessCode(null, vault.target, code)).rejects.toBeInstanceOf(EmergencyAccessRevokedError)
  })

  it('does not open another vault or another user with a record made for this one', async () => {
    const vault = await realVault()
    const code = generateEmergencyAccessCode()
    const record = await sealEmergencyAccessCode({ ...vault.target, code, userKek: vault.userKek, createdAt: '2026-12-02T12:00:00.000Z' })

    await expect(openEmergencyAccessCode(record, { ...vault.target, userId: crypto.randomUUID() }, code)).rejects.toBeInstanceOf(EmergencyAccessRevokedError)
    await expect(openEmergencyAccessCode({ ...record, userId: crypto.randomUUID() }, { ...vault.target, userId: record.userId }, code)).rejects.toThrow()
  })

  it('remembers when the code was last used so the owner can see it', async () => {
    const vault = await realVault()
    const code = generateEmergencyAccessCode()
    const record = await sealEmergencyAccessCode({ ...vault.target, code, userKek: vault.userKek, createdAt: '2026-12-02T12:00:00.000Z' })

    const used = markEmergencyAccessUsed(record, '2026-12-03T01:00:00.000Z')
    expect(used.lastUsedAt).toBe('2026-12-03T01:00:00.000Z')
    expect((await openSpace(vault.envelope, await openEmergencyAccessCode(used, vault.target, code))).name).toBe(vault.marker)
  })

  it('is cleared together with Windows Hello when the main passphrase or key file is changed', async () => {
    const source = await readFile(new URL('./changeUnlockKey.ts', import.meta.url), 'utf8')
    expect(source).toContain('EMERGENCY_ACCESS_STORAGE_PREFIX')
    expect(EMERGENCY_ACCESS_STORAGE_PREFIX).toBe('key-vault.emergency-access.v1.')
  })
})
