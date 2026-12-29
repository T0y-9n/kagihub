import { describe, expect, it } from 'vitest'
import { encryptPasswordCaptureEnvelope } from '../../../extension/password-capture-envelope.js'
import { createPasswordCaptureSession, createPasswordCaptureVaultBinding, decryptPasswordCaptureEnvelope } from './passwordCaptureCrypto'

const capturedAt = Date.now()
const candidate = {
  id: 'candidate-1', origin: 'https://login.example.test', tabId: 17, documentId: 'document-1',
  username: 'user-1', password: 'synthetic-capture-value', passwordKind: 'current' as const,
  capturedAt, expiresAt: capturedAt + 60_000,
}

describe('password capture envelope', () => {
  it('derives a stable non-secret binding from both vault identities', async () => {
    const firstVault = { identity: { spaceIds: { personal: 'personal-space', shared: 'shared-space' } },
      personal: { envelope: { vaultId: 'personal-vault-one' } }, shared: { envelope: { vaultId: 'shared-vault-one' } } }
    const first = await createPasswordCaptureVaultBinding(firstVault)
    expect(first).toMatch(/^[A-Za-z0-9_-]{43}$/u)
    expect(await createPasswordCaptureVaultBinding(firstVault)).toBe(first)
    expect(await createPasswordCaptureVaultBinding({ ...firstVault,
      personal: { envelope: { vaultId: 'personal-vault-two' } } })).not.toBe(first)
  })

  it('decrypts the maximum supported escaped password payload', async () => {
    const session = await createPasswordCaptureSession()
    const candidateWithLongPassword = { ...candidate, password: '\0'.repeat(10_000) }
    const envelope = await encryptPasswordCaptureEnvelope(candidateWithLongPassword, session.publicKey, session.id)
    expect(envelope.ciphertext.length).toBeLessThanOrEqual(100_000)
    await expect(decryptPasswordCaptureEnvelope(envelope, session)).resolves.toEqual(candidateWithLongPassword)
  })

  it('encrypts a candidate for one unlocked PWA session and decrypts it only with that session key', async () => {
    const session = await createPasswordCaptureSession()
    const envelope = await encryptPasswordCaptureEnvelope(candidate, session.publicKey, session.id)

    expect(JSON.stringify(envelope)).not.toContain(candidate.password)
    expect(await decryptPasswordCaptureEnvelope(envelope, session)).toEqual(candidate)
    await expect(decryptPasswordCaptureEnvelope(envelope, await createPasswordCaptureSession())).rejects.toThrow()
  })

  it('rejects a changed ciphertext', async () => {
    const session = await createPasswordCaptureSession()
    const envelope = await encryptPasswordCaptureEnvelope(candidate, session.publicKey, session.id)
    // Flip a middle character to a different one: the last base64url character may already be 'A', or may only
    // carry padding bits, and then the decoded bytes do not change at all.
    const middle = Math.floor(envelope.ciphertext.length / 2)
    const flipped = envelope.ciphertext[middle] === 'A' ? 'B' : 'A'
    const changed = { ...envelope, ciphertext: `${envelope.ciphertext.slice(0, middle)}${flipped}${envelope.ciphertext.slice(middle + 1)}` }

    await expect(decryptPasswordCaptureEnvelope(changed, session)).rejects.toThrow()
  })
})
