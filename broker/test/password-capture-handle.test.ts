import { mkdir, mkdtemp, readFile, readdir, rename, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { encryptPasswordCaptureEnvelope } from '../../extension/password-capture-envelope.js'
import {
  UseOnlyFillHost, liveDeps, passkeyHeartbeatPath, passwordCaptureRequestDirectory, passwordCaptureResponseDirectory,
  relayPasswordCaptureRequest,
} from '../src/fill-host.js'

let home = ''
beforeEach(async () => {
  home = await mkdtemp(join(tmpdir(), 'kv-capture-handle-'))
  await mkdir(join(home, 'AppData', 'Roaming', 'Key Vault'), { recursive: true })
  await writeFile(passkeyHeartbeatPath(home), JSON.stringify({ schema_version: 1, updated_at_ms: Date.now() }))
})
afterEach(async () => { await rm(home, { recursive: true, force: true }) })

function host(): UseOnlyFillHost {
  return new UseOnlyFillHost({ ...liveDeps(), passwordCaptureRequest: (message) => relayPasswordCaptureRequest(message, { home, timeoutMs: 5_000 }) })
}

async function captureMessage() {
  const session = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])
  const publicKey = Buffer.from(await crypto.subtle.exportKey('raw', session.publicKey)).toString('base64url')
  const expiresAt = Date.now() + 60_000
  const capsule = await encryptPasswordCaptureEnvelope({
    id: 'candidate-1', origin: 'https://login.example.test', tabId: 3, documentId: 'document-1',
    username: 'alice', password: 'typed-by-the-test', passwordKind: 'new', vaultBinding: 'desktop',
    capturedAt: Date.now(), expiresAt,
  }, publicKey, 'session-1')
  return { type: 'vault.password_capture', capsule, expires_at_ms: expiresAt }
}

/** Answers the request file as the desktop app does, and returns what was on the disk. */
async function acceptFirstRequest(): Promise<string> {
  const requests = passwordCaptureRequestDirectory(home)
  const deadline = Date.now() + 5_000
  while (Date.now() < deadline) {
    const name = (await readdir(requests).catch(() => [])).find(item => item.endsWith('.json'))
    if (name) {
      const text = await readFile(join(requests, name), 'utf8')
      const responses = passwordCaptureResponseDirectory(home)
      await mkdir(responses, { recursive: true })
      await writeFile(join(responses, `${name}.tmp`), JSON.stringify({ schema_version: 1, request_id: JSON.parse(text).request_id, status: 'accepted' }))
      await rename(join(responses, `${name}.tmp`), join(responses, name))
      return text
    }
    await new Promise(resolve => setTimeout(resolve, 10))
  }
  throw new Error('request file was not written')
}

describe('vault.password_capture through the native host entry point', () => {
  it('passes the encrypted envelope of the extension to the desktop', async () => {
    const message = await captureMessage()
    const [reply, written] = await Promise.all([host().handle(message), acceptFirstRequest()])
    expect(reply).toEqual({ status: 'accepted' })
    expect(JSON.parse(written).capsule).toEqual(message.capsule)
    expect(written).not.toContain('typed-by-the-test')
  })

  it('refuses a clear value or an unknown field beside or inside the envelope, and writes no file', async () => {
    const message = await captureMessage()
    const { iv, ...withoutIv } = message.capsule
    for (const bad of [
      { ...message, password: 'clear' },
      { ...message, note: 'clear' },
      { ...message, capsule: { ...message.capsule, username: 'clear' } },
      { ...message, capsule: { ...message.capsule, note: 'clear' } },
      { ...message, capsule: { ...message.capsule, origin: { password: 'clear' } } },
      { ...message, capsule: { ...withoutIv, password: iv } },
      { ...message, capsule: withoutIv },
      { ...message, capsule: [] },
    ]) await expect(host().handle(bad)).rejects.toThrow('INVALID_REQUEST')
    await expect(readdir(passwordCaptureRequestDirectory(home))).rejects.toThrow('ENOENT')
  })
})
