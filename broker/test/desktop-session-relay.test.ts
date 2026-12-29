// The page's answer must pass the native host's own checks: the real relay (broker/src/fill-host.ts) writes
// a request file into a temporary home, the real page builder answers it through the same files the Tauri
// command writes, and the extension's real opener reads the capsule back.
import { mkdir, mkdtemp, readdir, readFile, rename, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { passkeyHeartbeatPath, relayVaultSessionRequest, vaultSessionRequestDirectory, vaultSessionResponseDirectory } from '../src/fill-host.js'
import { generateFillKeyPair, openUseOnlyCapsuleWeb } from '../../extension/use-only.js'
import { EMPTY_APP_ACCESS } from '../../src/features/appGrants/appGrants'
import { answerDesktopVaultSessionRequest, buildDesktopVaultSessionResponse, fingerprint, sessionAnswer, type DesktopTrustState, type PendingSessionRequest } from '../../src/features/browserExtension/desktopVaultSession'
import { createDesktopConnection } from '../../extension/desktop-connection.js'
import { createDesktopSigningKey, importDesktopSigningKey } from '../../extension/desktop-trust.js'

const homes: string[] = []
afterEach(async () => { await Promise.all(homes.splice(0).map(home => rm(home, { recursive: true, force: true }))) })

async function unlockedHome(): Promise<string> {
  const home = await mkdtemp(join(tmpdir(), 'kv-desktop-session-'))
  homes.push(home)
  await mkdir(join(passkeyHeartbeatPath(home), '..'), { recursive: true })
  await writeFile(passkeyHeartbeatPath(home), JSON.stringify({ schema_version: 1, updated_at_ms: Date.now() }))
  return home
}

const answeredNames = new Set<string>()

/** Answers the first waiting request the way vault_session_respond does: temporary file, then rename. */
async function answerFirstRequest(home: string, answer: (request: PendingSessionRequest) => Promise<Record<string, unknown>>) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const names = await readdir(vaultSessionRequestDirectory(home)).catch(() => [])
    const name = names.find(item => item.endsWith('.json') && !answeredNames.has(item))
    if (name) {
      answeredNames.add(name)
      const request = JSON.parse(await readFile(join(vaultSessionRequestDirectory(home), name), 'utf8')) as PendingSessionRequest
      await mkdir(vaultSessionResponseDirectory(home), { recursive: true })
      const target = join(vaultSessionResponseDirectory(home), name)
      await writeFile(`${target}.tmp`, JSON.stringify(await answer(request)))
      await rename(`${target}.tmp`, target)
      return
    }
    await new Promise(resolve => setTimeout(resolve, 20))
  }
  throw new Error('the relay never wrote a request')
}

/** The extension's own connection code, with its two stores kept in memory, over the real relay. */
async function extensionOver(home: string, timeoutMs = 5_000) {
  const key = await generateFillKeyPair()
  const stores: { app?: string; waiting?: unknown } = {}
  const connection = createDesktopConnection({
    send: message => relayVaultSessionRequest(message as never, { home, timeoutMs }),
    loadFillKey: async () => key,
    trustedApp: { get: async () => stores.app, set: async value => { stores.app = value } },
    waiting: { get: async () => stores.waiting, set: async value => { stores.waiting = value } },
  })
  return { key, stores, connection }
}

async function desktopSide() {
  const stored = await createDesktopSigningKey()
  const signing = { publicKey: stored.publicKey, privateKey: await importDesktopSigningKey(stored) }
  const trusted: Record<string, string> = {}
  const trust: DesktopTrustState = { trusted, denied: new Set(), pairings: new Map(), signingKey: async () => signing }
  const codes: string[] = []
  const answer = async (request: PendingSessionRequest) => {
    const result = await answerDesktopVaultSessionRequest(request, { entries: [], appAccess: EMPTY_APP_ACCESS, narrow: entries => entries }, trust)
    if (result.code) codes.push(result.code)
    return result.response
  }
  return { signing, trusted, codes, answer }
}

describe('connecting through the native host relay', () => {
  it('both sides show the same number, and the unlock passes only after both approvals', async () => {
    const home = await unlockedHome()
    const { key, stores, connection } = await extensionOver(home)
    const desktop = await desktopSide()

    await expect(connection.session()).rejects.toThrow('DESKTOP_NOT_CONNECTED')
    const starting = connection.start()
    await answerFirstRequest(home, desktop.answer)
    await answerFirstRequest(home, desktop.answer)
    const { code } = await starting
    expect(desktop.codes).toEqual([code])
    expect(stores.app).toBeUndefined()

    await connection.finish(true, code)
    expect(stores.app).toBe(desktop.signing.publicKey)
    const early = connection.session()
    early.catch(() => undefined)
    await answerFirstRequest(home, desktop.answer)
    await expect(early).rejects.toThrow('DESKTOP_NOT_CONNECTED')

    desktop.trusted[key.deviceFillKeyId] = await fingerprint(key.publicKeyBase64url)
    const asking = connection.session()
    await answerFirstRequest(home, desktop.answer)
    const { answer } = await asking
    const plain = await openUseOnlyCapsuleWeb(answer.capsule as Record<string, unknown>, key.privateKey, [])
    expect(JSON.parse(plain.fields[0]!.value).credentials).toEqual([])
  })

  it('an answer signed with a key the person did not connect is not used', async () => {
    const home = await unlockedHome()
    const { key, stores, connection } = await extensionOver(home)
    const [connected, another] = [await desktopSide(), await desktopSide()]
    stores.app = connected.signing.publicKey
    another.trusted[key.deviceFillKeyId] = await fingerprint(key.publicKeyBase64url)
    const asking = connection.session()
    asking.catch(() => undefined)
    await answerFirstRequest(home, another.answer)
    await expect(asking).rejects.toThrow('DESKTOP_ANSWER_UNTRUSTED')
  })

  it('a refused, wrong, or expired number connects nothing, and a silent desktop is named', async () => {
    const home = await unlockedHome()
    const { stores, connection } = await extensionOver(home, 200)
    const waiting = (expiresAt: number) => { stores.waiting = { appPublicKey: 'A'.repeat(87), code: '123456', expiresAt } }
    waiting(Date.now() + 60_000)
    await connection.finish(false, '123456')
    waiting(Date.now() + 60_000)
    await expect(connection.finish(true, '654321')).rejects.toThrow('DESKTOP_PAIRING_EXPIRED')
    waiting(Date.now() - 1)
    await expect(connection.finish(true, '123456')).rejects.toThrow('DESKTOP_PAIRING_EXPIRED')
    expect(stores.app).toBeUndefined()
    await expect(connection.start()).rejects.toThrow('DESKTOP_NO_ANSWER')
  })
})

describe('desktop session through the native host relay', () => {
  it('an allowed key receives a capsule only that extension opens', async () => {
    const home = await unlockedHome()
    const key = await generateFillKeyPair()
    const relayed = relayVaultSessionRequest({ type: 'vault.session_request', device_fill_key_id: key.deviceFillKeyId,
      public_key_base64url: key.publicKeyBase64url } as never, { home, timeoutMs: 5_000 })
    await answerFirstRequest(home, request => buildDesktopVaultSessionResponse(request, { entries: [], appAccess: EMPTY_APP_ACCESS, narrow: (entries) => entries }))
    const answer = await relayed as { status: string; capsule: unknown; expires_at: number }
    expect(answer.status).toBe('ok')
    expect(answer.expires_at).toBeGreaterThan(Date.now())
    const plain = await openUseOnlyCapsuleWeb(answer.capsule as Record<string, unknown>, key.privateKey, [])
    const payload = JSON.parse(plain.fields[0].value)
    expect(payload.credentials).toEqual([])
    expect(payload.fillItems).toEqual([])
    expect(payload.appGrants).toEqual([])
    expect(payload.passwordCapture.id).toMatch(/^[0-9a-f-]{36}$/u)
    expect(payload.passwordCapture.publicKey).toMatch(/^[A-Za-z0-9_-]{87}$/u)
    expect(await readdir(vaultSessionRequestDirectory(home))).toEqual([])
  })

  it('consent_required passes through unchanged', async () => {
    const home = await unlockedHome()
    const key = await generateFillKeyPair()
    const relayed = relayVaultSessionRequest({ type: 'vault.session_request', device_fill_key_id: key.deviceFillKeyId,
      public_key_base64url: key.publicKeyBase64url } as never, { home, timeoutMs: 5_000 })
    await answerFirstRequest(home, async request => sessionAnswer(request.request_id, 'consent_required'))
    expect((await relayed as { status: string }).status).toBe('consent_required')
  })
})
