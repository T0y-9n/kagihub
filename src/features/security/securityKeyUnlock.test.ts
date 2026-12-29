import { describe, expect, it } from 'vitest'
import {
  decryptVaultEnvelope,
  deriveUserKek,
  encryptVaultDocument,
  generateSpaceDek,
  randomBytes,
  toBase64Url,
  unwrapSpaceKey,
  wrapSpaceKey,
  type VaultDocument,
  type VaultEnvelope,
} from '../../core'
import {
  MAX_SECURITY_KEYS,
  SecurityKeyMismatchError,
  SecurityKeyNotRegisteredError,
  openSecurityKey,
  securityKeyAssertionOptions,
  sealSecurityKey,
  securityKeySummaries,
  withSecurityKey,
  type SecurityKeyRecordV1,
} from './securityKeyUnlock'

/** A real vault space: passphrase + key file → user KEK (Argon2id) → wrapped space key → encrypted document. */
async function realVault() {
  const vaultId = crypto.randomUUID()
  const userId = crypto.randomUUID()
  const derived = await deriveUserKek(crypto.randomUUID(), randomBytes(32))
  const dek = generateSpaceDek()
  const wrapped = await wrapSpaceKey(dek, derived.key, 'user', userId, vaultId)
  const marker = crypto.randomUUID()
  const document: VaultDocument = {
    schemaVersion: 1, vaultId, spaceId: crypto.randomUUID(), name: marker,
    createdAt: '2026-12-03T00:00:00.000Z', updatedAt: '2026-12-03T00:00:00.000Z',
    entries: [], tombstones: [], changes: [], settings: {},
  }
  const envelope = await encryptVaultDocument(document, dek, [wrapped], derived.kdf)
  dek.fill(0)
  return { target: { vaultId, userId }, userKek: derived.key, envelope, marker }
}

async function openSpace(envelope: VaultEnvelope, userKek: Uint8Array): Promise<VaultDocument> {
  const dek = await unwrapSpaceKey(envelope.wrappedKeys[0]!, userKek, envelope.vaultId)
  try { return await decryptVaultEnvelope(envelope, dek) } finally { dek.fill(0) }
}

// The 32 bytes stand for what the key's hmac-secret returns for the entry's salt; only that key can make them again.
async function sealedFor(vault: Awaited<ReturnType<typeof realVault>>, label = 'YubiKey 5C NFC') {
  const credentialId = toBase64Url(randomBytes(64))
  const prfSalt = randomBytes(32)
  const prfOutput = randomBytes(32)
  const entry = await sealSecurityKey({
    ...vault.target, credentialId, label, prfSalt, prfOutput: new Uint8Array(prfOutput), userKek: vault.userKek, createdAt: '2026-12-03T02:30:00.000Z',
  })
  return { entry, credentialId, prfOutput, record: withSecurityKey(null, vault.target, entry) }
}

describe('security key slot (FIDO2 hmac-secret / WebAuthn PRF)', () => {
  it('opens the real vault with the bytes the registered key produces, without the passphrase or the key file', async () => {
    const vault = await realVault()
    const { credentialId, prfOutput, record } = await sealedFor(vault)
    const opened = await openSecurityKey(record, vault.target, credentialId, prfOutput)
    expect((await openSpace(vault.envelope, opened)).name).toBe(vault.marker)
  })

  it('refuses another key, another credential, and a record made for another vault or user', async () => {
    const vault = await realVault()
    const { credentialId, prfOutput, record } = await sealedFor(vault)
    await expect(openSecurityKey(record, vault.target, credentialId, randomBytes(32))).rejects.toBeInstanceOf(SecurityKeyMismatchError)
    await expect(openSecurityKey(record, vault.target, toBase64Url(randomBytes(64)), prfOutput)).rejects.toBeInstanceOf(SecurityKeyNotRegisteredError)
    await expect(openSecurityKey(record, { ...vault.target, userId: crypto.randomUUID() }, credentialId, prfOutput)).rejects.toBeInstanceOf(SecurityKeyNotRegisteredError)
    await expect(openSecurityKey(null, vault.target, credentialId, prfOutput)).rejects.toBeInstanceOf(SecurityKeyNotRegisteredError)
  })

  it('binds each wrapped key to its credential and creation time, so entries cannot be swapped', async () => {
    const vault = await realVault()
    const first = await sealedFor(vault, 'main')
    const second = await sealedFor(vault, 'spare')
    const both = withSecurityKey(first.record, vault.target, second.entry)
    // Move the first key's wrapped bytes under the second credential: the AAD no longer matches.
    const swapped: SecurityKeyRecordV1 = { ...both, keys: both.keys.map(entry => entry.credentialId === second.credentialId
      ? { ...entry, iv: first.entry.iv, wrappedKey: first.entry.wrappedKey, prfSalt: first.entry.prfSalt } : entry) }
    await expect(openSecurityKey(swapped, vault.target, second.credentialId, first.prfOutput)).rejects.toBeInstanceOf(SecurityKeyMismatchError)
    // Both untouched entries still open.
    expect((await openSpace(vault.envelope, await openSecurityKey(both, vault.target, first.credentialId, first.prfOutput))).name).toBe(vault.marker)
    expect((await openSpace(vault.envelope, await openSecurityKey(both, vault.target, second.credentialId, second.prfOutput))).name).toBe(vault.marker)
  })

  it('keeps the newest key first, replaces a re-registered credential, and caps how many keys one device holds', async () => {
    const vault = await realVault()
    const first = await sealedFor(vault, 'main')
    const second = await sealedFor(vault, 'spare')
    const both = withSecurityKey(first.record, vault.target, second.entry)
    expect(securityKeySummaries(both).map(summary => summary.label)).toEqual(['spare', 'main'])
    const again = withSecurityKey(both, vault.target, { ...first.entry, label: 'main again' })
    expect(securityKeySummaries(again).map(summary => summary.label)).toEqual(['main again', 'spare'])
    let full: SecurityKeyRecordV1 | null = null
    for (let index = 0; index < MAX_SECURITY_KEYS; index += 1) full = withSecurityKey(full, vault.target, (await sealedFor(vault, `key ${index}`)).entry)
    await expect((async () => withSecurityKey(full, vault.target, (await sealedFor(vault, 'one too many')).entry))()).rejects.toThrow(String(MAX_SECURITY_KEYS))
  })

  it('stores neither the user KEK nor the hmac-secret output, and summaries carry no secret material', async () => {
    const vault = await realVault()
    const { prfOutput, record } = await sealedFor(vault)
    const stored = JSON.stringify(record)
    expect(stored).not.toContain(toBase64Url(vault.userKek))
    expect(stored).not.toContain(toBase64Url(prfOutput))
    const summary = JSON.stringify(securityKeySummaries(record))
    expect(summary).not.toContain(record.keys[0]!.wrappedKey)
    expect(summary).not.toContain(record.keys[0]!.prfSalt)
  })

  it('rejects malformed entries', async () => {
    const vault = await realVault()
    const { entry } = await sealedFor(vault)
    expect(() => withSecurityKey(null, vault.target, { ...entry, wrappedKey: entry.wrappedKey.slice(0, 20) })).toThrow()
    expect(() => withSecurityKey(null, vault.target, { ...entry, label: ' ' })).toThrow()
    expect(() => withSecurityKey(null, vault.target, { ...entry, extra: 'x' } as typeof entry)).toThrow()
  })
})

describe('security key assertion options', () => {
  // 12-07: Windows sent the lock screen's assertion to Key-Vault's own passkey provider instead of
  // the YubiKey. The request must name the key's transports and hint a security key.
  it('asks Windows for a USB or NFC security key, with the PIN', () => {
    const credentialId = toBase64Url(randomBytes(32))
    const options = securityKeyAssertionOptions([{ credentialId, prfSalt: randomBytes(32) }], randomBytes(32))
    expect(options.allowCredentials).toHaveLength(1)
    expect(options.allowCredentials?.[0]?.transports).toEqual(['usb', 'nfc'])
    expect((options as { hints?: string[] }).hints).toEqual(['security-key'])
    expect(options.userVerification).toBe('required')
  })
})
