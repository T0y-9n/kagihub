import { mkdir, readFile, readdir, rename, rm, unlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { passkeyHeartbeatPath, passkeyRequestDirectory, passkeyResponseDirectory, passwordCaptureRequestDirectory, passwordCaptureResponseDirectory, relayPasskeyRequest, relayPasswordCaptureRequest, relayVaultSessionRequest, relayVaultSessionState, vaultSessionRequestDirectory, vaultSessionResponseDirectory } from '../src/fill-host.js'

async function waitForRequest(directory: string): Promise<string> {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    const names = await readdir(directory).catch(() => [])
    const name = names.find(candidate => candidate.endsWith('.json'))
    if (name) return name
    await new Promise(resolve => setTimeout(resolve, 10))
  }
  throw new Error('request file was not written')
}

describe('passkey native messaging relay', () => {
  it('実ファイルで解錠中の頁へ要求を渡し、WebAuthn 応答だけを返す', async () => {
    const home = join(tmpdir(), `key-vault-passkey-${crypto.randomUUID()}`)
    const now = Date.now()
    await mkdir(join(home, 'AppData', 'Roaming', 'Key Vault'), { recursive: true })
    await writeFile(passkeyHeartbeatPath(home), JSON.stringify({ schema_version: 1, updated_at_ms: now }))

    const page = (async () => {
      const name = await waitForRequest(passkeyRequestDirectory(home))
      const request = JSON.parse(await readFile(join(passkeyRequestDirectory(home), name), 'utf8')) as { request_id: string; rp_id: string }
      expect(request.rp_id).toBe('login.example.test')
      await mkdir(passkeyResponseDirectory(home), { recursive: true })
      await writeFile(join(passkeyResponseDirectory(home), name), JSON.stringify({
        schema_version: 1, request_id: request.request_id, status: 'ok', response: { id: 'credential-id', type: 'public-key' },
      }))
    })()

    const result = await relayPasskeyRequest({
      type: 'passkey.get', origin: 'https://login.example.test', rp_id: 'login.example.test', challenge: 'AQ',
      user_verification: true, allow_credentials: [],
    }, { home, now: () => now, timeoutMs: 2_000 })
    await page

    expect(result).toEqual({ status: 'ok', response: { id: 'credential-id', type: 'public-key' } })
    await rm(home, { recursive: true, force: true })
  })

  it('解錠の印が無い時は要求ファイルを作らず fallback を返す', async () => {
    const home = join(tmpdir(), `key-vault-passkey-${crypto.randomUUID()}`)
    const result = await relayPasskeyRequest({
      type: 'passkey.create', origin: 'https://login.example.test', rp_id: 'login.example.test', challenge: 'AQ',
      user_verification: false, username: '利用者', user_handle: 'AQ',
    }, { home, now: () => Date.now(), timeoutMs: 100 })

    expect(result).toEqual({ status: 'fallback' })
    await expect(readdir(passkeyRequestDirectory(home))).rejects.toMatchObject({ code: 'ENOENT' })
  })

  it('待っている間に施錠された時は期限を待たず fallback を返す', async () => {
    const home = join(tmpdir(), `key-vault-passkey-${crypto.randomUUID()}`)
    const directory = join(home, 'AppData', 'Roaming', 'Key Vault')
    await mkdir(directory, { recursive: true })
    await writeFile(passkeyHeartbeatPath(home), JSON.stringify({ schema_version: 1, updated_at_ms: Date.now() }))
    const locked = (async () => {
      await waitForRequest(passkeyRequestDirectory(home))
      await unlink(passkeyHeartbeatPath(home))
    })()
    const startedAt = performance.now()
    const result = await relayPasskeyRequest({
      type: 'passkey.get', origin: 'https://login.example.test', rp_id: 'login.example.test', challenge: 'AQ',
      user_verification: true, allow_credentials: [],
    }, { home, timeoutMs: 2_000 })
    await locked

    expect(result).toEqual({ status: 'fallback' })
    expect(performance.now() - startedAt).toBeLessThan(500)
    await rm(home, { recursive: true, force: true })
  })
})

describe('desktop vault session relay', () => {
  const request = {
    type: 'vault.session_request',
    device_fill_key_id: '13dcaec9-bbed-4e68-9faa-654e13d5e721',
    public_key_base64url: `B${'A'.repeat(86)}`,
  }

  it('実ファイルの印が新しければ unlocked、古ければ locked を返す', async () => {
    const home = join(tmpdir(), `key-vault-session-state-${crypto.randomUUID()}`)
    const directory = join(home, 'AppData', 'Roaming', 'Key Vault')
    await mkdir(directory, { recursive: true })
    const now = Date.now()
    await writeFile(passkeyHeartbeatPath(home), JSON.stringify({ schema_version: 1, updated_at_ms: now }))
    await expect(relayVaultSessionState(home, () => now)).resolves.toEqual({ status: 'unlocked' })
    await writeFile(passkeyHeartbeatPath(home), JSON.stringify({ schema_version: 1, updated_at_ms: now - 5_001 }))
    await expect(relayVaultSessionState(home, () => now)).resolves.toEqual({ status: 'locked' })
    await rm(home, { recursive: true, force: true })
  })

  it('実ファイルで暗号文の返事を開かずに返す', async () => {
    const home = join(tmpdir(), `key-vault-session-${crypto.randomUUID()}`)
    await mkdir(join(home, 'AppData', 'Roaming', 'Key Vault'), { recursive: true })
    await writeFile(passkeyHeartbeatPath(home), JSON.stringify({ schema_version: 1, updated_at_ms: Date.now() }))
    const page = (async () => {
      const name = await waitForRequest(vaultSessionRequestDirectory(home))
      const pending = JSON.parse(await readFile(join(vaultSessionRequestDirectory(home), name), 'utf8')) as { request_id: string }
      await mkdir(vaultSessionResponseDirectory(home), { recursive: true })
      await writeFile(join(vaultSessionResponseDirectory(home), name), JSON.stringify({
        schema_version: 1, request_id: pending.request_id, status: 'ok', capsule: { ciphertext: 'opaque' }, expires_at: Date.now() + 60_000,
      }))
    })()
    await expect(relayVaultSessionRequest(request, { home, timeoutMs: 2_000 })).resolves.toMatchObject({ status: 'ok', capsule: { ciphertext: 'opaque' } })
    await page
    await rm(home, { recursive: true, force: true })
  })

  it('解錠の印が無い時は locked を返す', async () => {
    const home = join(tmpdir(), `key-vault-session-${crypto.randomUUID()}`)
    await expect(relayVaultSessionRequest(request, { home, timeoutMs: 20 })).resolves.toEqual({ status: 'locked' })
    await rm(home, { recursive: true, force: true })
  })

  it('頁から返事が無い時は timeout を返す', async () => {
    const home = join(tmpdir(), `key-vault-session-${crypto.randomUUID()}`)
    await mkdir(join(home, 'AppData', 'Roaming', 'Key Vault'), { recursive: true })
    await writeFile(passkeyHeartbeatPath(home), JSON.stringify({ schema_version: 1, updated_at_ms: Date.now() }))
    await expect(relayVaultSessionRequest(request, { home, timeoutMs: 20 })).resolves.toEqual({ status: 'timeout' })
    await rm(home, { recursive: true, force: true })
  })

  it('既定の依頼期限は30秒である', async () => {
    const home = join(tmpdir(), `key-vault-session-${crypto.randomUUID()}`)
    await mkdir(join(home, 'AppData', 'Roaming', 'Key Vault'), { recursive: true })
    await writeFile(passkeyHeartbeatPath(home), JSON.stringify({ schema_version: 1, updated_at_ms: Date.now() }))
    const requestDirectory = vaultSessionRequestDirectory(home)
    const responseDirectory = vaultSessionResponseDirectory(home)
    const startedAt = Date.now()
    const relay = relayVaultSessionRequest(request, { home })
    const page = (async () => {
      const name = await waitForRequest(requestDirectory)
      const observedAt = Date.now()
      const pending = JSON.parse(await readFile(join(requestDirectory, name), 'utf8')) as { request_id: string; expires_at_ms: number }
      const responsePath = join(responseDirectory, name)
      const temporaryPath = responsePath + '.tmp'
      await mkdir(responseDirectory, { recursive: true })
      await writeFile(temporaryPath, JSON.stringify({ schema_version: 1, request_id: pending.request_id, status: 'denied' }))
      await rename(temporaryPath, responsePath)
      return { pending, observedAt }
    })()
    try {
      const [result, { pending, observedAt }] = await Promise.all([relay, page])
      expect(result).toMatchObject({ request_id: pending.request_id, status: 'denied' })
      expect(pending.expires_at_ms).toBeGreaterThanOrEqual(startedAt + 30_000)
      expect(pending.expires_at_ms).toBeLessThanOrEqual(observedAt + 30_000)
    } finally {
      await rm(home, { recursive: true, force: true })
    }
  }, 35_000)
})

describe('desktop password capture relay', () => {
  it('実ファイルで暗号化済み候補をデスクトップへ渡し、受領結果だけを返す', async () => {
    const home = join(tmpdir(), `key-vault-capture-${crypto.randomUUID()}`)
    await mkdir(join(home, 'AppData', 'Roaming', 'Key Vault'), { recursive: true })
    await writeFile(passkeyHeartbeatPath(home), JSON.stringify({ schema_version: 1, updated_at_ms: Date.now() }))
    const page = (async () => {
      const name = await waitForRequest(passwordCaptureRequestDirectory(home))
      const pending = JSON.parse(await readFile(join(passwordCaptureRequestDirectory(home), name), 'utf8')) as { request_id: string; capsule: object }
      expect(pending.capsule).toEqual({ ciphertext: 'opaque' })
      await mkdir(passwordCaptureResponseDirectory(home), { recursive: true })
      await writeFile(join(passwordCaptureResponseDirectory(home), name), JSON.stringify({
        schema_version: 1, request_id: pending.request_id, status: 'accepted',
      }))
    })()
    await expect(relayPasswordCaptureRequest({ type: 'vault.password_capture', capsule: { ciphertext: 'opaque' }, expires_at_ms: Date.now() + 60_000 }, { home, timeoutMs: 2_000 }))
      .resolves.toEqual({ status: 'accepted' })
    await page
    await rm(home, { recursive: true, force: true })
  })
})
