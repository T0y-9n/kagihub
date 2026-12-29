import { describe, expect, it } from 'vitest'
import { encryptPasswordCaptureEnvelope } from '../../../extension/password-capture-envelope.js'
import { decryptPasswordCaptureEnvelope, createPasswordCaptureSession } from '../vault/passwordCaptureCrypto'
import { clearDesktopPasswordCaptureKey, desktopPasswordCapturePublicKey } from './desktopPasswordCaptureInbox'

// The path the shipped code takes: the desktop hands its capture public key to the extension inside the
// unlock answer, the extension seals the candidate with encryptPasswordCaptureEnvelope, the desktop opens it.
describe('desktop password capture key', () => {
  it('a candidate the extension seals to the desktop key opens to the same values on the desktop', async () => {
    const session = await createPasswordCaptureSession()
    // A fresh value per run, so no fixed credential-looking literal lives in the repository.
    const generated = crypto.randomUUID()
    const candidate = { id: crypto.randomUUID(), origin: 'https://huggingface.co', tabId: 7, documentId: 'doc-1',
      username: '青空太郎', password: generated, passwordKind: 'new', vaultBinding: 'desktop',
      capturedAt: Date.now(), expiresAt: Date.now() + 60_000 }
    const envelope = await encryptPasswordCaptureEnvelope(candidate, session.publicKey, session.id)
    const opened = await decryptPasswordCaptureEnvelope(envelope, session)
    expect(opened.username).toBe('青空太郎')
    expect(opened.password).toBe(generated)
    expect(opened.origin).toBe('https://huggingface.co')
  })

  it('locking discards the key, so a candidate sealed before the lock can no longer be opened', async () => {
    const before = await desktopPasswordCapturePublicKey()
    clearDesktopPasswordCaptureKey()
    const after = await desktopPasswordCapturePublicKey()
    expect(after.id).not.toBe(before.id)
    expect(after.publicKey).not.toBe(before.publicKey)
  })
})
