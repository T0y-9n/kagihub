import { parseEnv } from 'node:util'
import { describe, expect, it } from 'vitest'
import type { StoredVaultMetadata } from '../storage/encryptedVaultStore'
import { toBase64Url } from '../core/encoding'
import { bootstrapEnvironmentText, buildInitialSetupPackage, createOwnerSigningCandidate,
  ownerSigningFingerprint, validateInitialSetupPackage } from './bootstrapPackage'

const metadata: StoredVaultMetadata = {
  id: 'organization', organizationId: '00000000-0000-4000-8000-000000000001',
  userId: '00000000-0000-4000-8000-000000000002', ownerUserId: '00000000-0000-4000-8000-000000000002', role: 'owner',
  spaceIds: { shared: '00000000-0000-4000-8000-000000000101', personal: '00000000-0000-4000-8000-000000000102' },
  savedAt: '2026-08-14T00:00:00.000Z',
  wrappedManagementKey: { recipientType: 'user', recipientId: 'owner', algorithm: 'AES-GCM', iv: 'iv', ciphertext: 'ciphertext' },
}

describe('initial setup package', () => {
  it('says the device token is wrong when a damaged file leaves it out', () => {
    expect(() => validateInitialSetupPackage({ format: 'key-vault-xserver-bootstrap', version: 1, syncBaseUrl: 'https://vault.example.test/api',
      bootstrap: {}, serverEnvironment: {} })).toThrow('端末トークンが正しくありません。')
  })

  it('uses the encrypted management key and generated device identity', () => {
    const token = 'a'.repeat(43)
    const result = buildInitialSetupPackage(metadata, { organizationName: '見本株式会社', ownerEmail: 'owner@example.com', ownerDisplayName: 'Owner', ownerDeviceName: 'Owner PC', syncBaseUrl: 'https://vault.example.com/api/', allowedOrigin: 'https://vault.example.com/path' }, '00000000-0000-4000-8000-000000000003', token)
    expect(result.syncBaseUrl).toBe('https://vault.example.com/api')
    expect(result.bootstrap.encryptedManagementKey).toEqual(metadata.wrappedManagementKey)
    expect(result.bootstrap.ownerDeviceToken).toBe(token)
    expect(result.serverEnvironment.KV_ALLOWED_ORIGINS).toBe('https://vault.example.com')
    expect(validateInitialSetupPackage(result)).toBe(result)
    expect(bootstrapEnvironmentText(result)).toContain("KV_BOOTSTRAP_OWNER_TOKEN='")
  })

  // A quote trick that only a shell knows was cut at the apostrophe when an env file reader took the text.
  it('keeps a name with an apostrophe whole in the copied server settings', () => {
    const result = buildInitialSetupPackage(metadata, {
      organizationName: "O'Neil Home", ownerEmail: 'owner@example.test', ownerDisplayName: 'Owner', ownerDeviceName: 'PC',
      syncBaseUrl: 'https://vault.example.com/api', allowedOrigin: 'https://tauri.localhost',
    })
    const read = parseEnv(bootstrapEnvironmentText(result))
    expect(read.KV_BOOTSTRAP_ORGANIZATION_NAME).toBe("O'Neil Home")
    for (const [name, value] of Object.entries(result.serverEnvironment)) {
      if (typeof value === 'string') expect(read[name]).toBe(value)
    }
  })

  it('exports only the public Owner signing binding and keeps it consistent between both setup formats', async () => {
    const pair = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])
    const signer = {
      deviceId: '00000000-0000-4000-8000-000000000003', signingKeyId: crypto.randomUUID(), keyGeneration: 1,
      publicKeyBase64Url: toBase64Url(new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey))),
      privateKey: toBase64Url(new Uint8Array(await crypto.subtle.exportKey('pkcs8', pair.privateKey))),
    }
    const candidate = createOwnerSigningCandidate(metadata, signer)
    expect(Object.keys(candidate).sort()).toEqual(['deviceId', 'format', 'organizationId', 'signingKey', 'userId', 'version'])
    expect(Object.keys(candidate.signingKey).sort()).toEqual(['generation', 'publicKey', 'signingKeyId'])
    expect(JSON.stringify(candidate)).not.toContain(signer.privateKey)
    expect(await ownerSigningFingerprint(candidate.signingKey.publicKey)).toMatch(/^(?:[0-9A-F]{4}-){7}[0-9A-F]{4}$/u)
    const result = buildInitialSetupPackage(metadata, {
      organizationName: 'Example', ownerEmail: 'owner@example.test', ownerDisplayName: 'Owner',
      ownerDeviceName: 'Owner PC', syncBaseUrl: 'https://vault.example.test/api', allowedOrigin: 'https://vault.example.test',
    }, signer.deviceId, undefined, candidate.signingKey)
    expect(validateInitialSetupPackage(result)).toBe(result)
    expect(JSON.stringify(result)).not.toContain(signer.privateKey)
    result.serverEnvironment.KV_BOOTSTRAP_OWNER_DEVICE_ID = crypto.randomUUID()
    expect(() => validateInitialSetupPackage(result)).toThrow('署名鍵')
  })
})
