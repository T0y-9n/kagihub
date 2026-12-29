import { createServer as createProbeServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { decodeBrokerToken, type BrokerConfig } from '../src/config.js'
import { challengeIssueHeaders, bodySha256, requestProof, type BrokerChallenge } from '../src/challenge-auth.js'
import { randomBytes } from 'node:crypto'
import { createHttpBridge, listenHttpBridge } from '../src/http-bridge.js'
import { RemoteBrokerOperations } from '../src/remote-operations.js'
import { BrokerStore } from '../src/store.js'

const TOKEN_TEXT = Buffer.alloc(32, 12).toString('base64url')
const EXTENSION_ORIGIN = `chrome-extension://${'a'.repeat(32)}`

interface TestResponse {
  status: number
  headers: Record<string, string | string[] | undefined>
  body: unknown
}

async function freePort(): Promise<number> {
  const probe = createProbeServer()
  await new Promise<void>((resolve) => probe.listen(0, '127.0.0.1', resolve))
  const port = (probe.address() as AddressInfo).port
  await new Promise<void>((resolve) => probe.close(() => resolve()))
  return port
}

describe('loopback HTTP bridge', () => {
  let port: number
  let store: BrokerStore
  let server: ReturnType<typeof createHttpBridge>
  let config: BrokerConfig

  beforeEach(async () => {
    port = await freePort()
    store = new BrokerStore()
    config = { port, token: decodeBrokerToken(TOKEN_TEXT), extensionOrigin: EXTENSION_ORIGIN }
    server = createHttpBridge(config, store)
    await listenHttpBridge(server, port)
  })

  afterEach(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()))
  })

  function rawCall(method: string, path: string, body?: unknown, overrides: Record<string, string> = {}): Promise<TestResponse> {
    const payload = body === undefined ? undefined : JSON.stringify(body)
    return new Promise((resolve, reject) => {
      const headers: Record<string, string> = {
        host: `127.0.0.1:${port}`,
        origin: EXTENSION_ORIGIN,
        ...(payload === undefined ? {} : {
          'content-type': 'application/json',
          'content-length': String(Buffer.byteLength(payload)),
        }),
        ...overrides,
      }
      if (headers.origin === '__omit__') delete headers.origin
      const request = httpRequest({
        host: '127.0.0.1',
        port,
        method,
        path,
        headers,
      }, (response) => {
        const chunks: Buffer[] = []
        response.on('data', (chunk: Buffer) => chunks.push(chunk))
        response.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8')
          resolve({
            status: response.statusCode ?? 0,
            headers: response.headers,
            body: text ? JSON.parse(text) : undefined,
          })
        })
      })
      request.on('error', reject)
      if (payload !== undefined) request.write(payload)
      request.end()
    })
  }

  async function call(method: string, path: string, body?: unknown, overrides: Record<string, string> = {}): Promise<TestResponse> {
    const clientNonce = randomBytes(24).toString('base64url')
    const issued = await rawCall('GET', `/v1/auth/challenge?client=extension&clientNonce=${clientNonce}`, undefined, {
      origin: '__omit__', ...challengeIssueHeaders(config.token, 'extension', 'extension', clientNonce),
    })
    if (issued.status !== 200) return issued
    const challenge = issued.body as BrokerChallenge & { serverProof: string }
    const payload = body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body))
    const hash = bodySha256(payload)
    const proofHeaders = {
      'x-kv-auth-version': '1', 'x-kv-boot-id': challenge.bootId, 'x-kv-challenge': challenge.challengeNonce,
      'x-kv-client-nonce': clientNonce, 'x-kv-expires-at': String(challenge.expiresAt), 'x-kv-body-sha256': hash,
      'x-kv-signature': requestProof(config.token, challenge, method, path, hash),
    }
    return rawCall(method, path, body, { ...proofHeaders, ...overrides })
  }

  const sessionBody = () => ({
    activeTab: { origin: 'https://example.com', tabId: 1, windowId: 2, documentId: 'document-1' },
    entries: [{ id: 'extension-only-id', origins: ['https://example.com'] }],
    expiresAt: Date.now() + 60_000,
  })

  it('requires the exact Host, challenge proof, extension Origin, and no forwarding headers', async () => {
    expect((await call('POST', '/v1/session', sessionBody(), { authorization: `Bearer ${TOKEN_TEXT}` })).status).toBe(403)
    expect((await call('POST', '/v1/session', sessionBody(), { host: `localhost:${port}` })).status).toBe(403)
    expect((await call('POST', '/v1/session', sessionBody(), { origin: `chrome-extension://${'b'.repeat(32)}` })).status).toBe(403)
    expect((await call('POST', '/v1/session', sessionBody(), { origin: '__omit__' })).status).toBe(403)
    expect((await call('POST', '/v1/session', sessionBody(), { 'x-forwarded-for': '127.0.0.1' })).status).toBe(403)
  })

  // Firefox gives each install a random moz-extension UUID, so the Origin cannot be pinned like Chromium's.
  // The token proof is the gate; a moz-extension Origin is accepted only on token-signed requests.
  it('accepts a Firefox moz-extension Origin on token-signed requests only', async () => {
    const firefoxOrigin = 'moz-extension://3f2a9c4e-8b1d-4e6f-9a7c-2d5b8e1f0a63'
    const created = await call('POST', '/v1/session', sessionBody(), { origin: firefoxOrigin })
    expect(created.status).toBe(201)
    const sessionId = (created.body as { sessionId: string }).sessionId
    expect((await call('GET', `/v1/requests/pending?sessionId=${sessionId}`, undefined, { origin: firefoxOrigin })).status).toBe(200)
    // A challenge for the extension may be fetched with the Firefox Origin too.
    const nonce = randomBytes(24).toString('base64url')
    expect((await rawCall('GET', `/v1/auth/challenge?client=extension&clientNonce=${nonce}`, undefined, { origin: firefoxOrigin })).status).toBe(401)
    expect((await rawCall('GET', `/v1/auth/challenge?client=extension&clientNonce=${nonce}`, undefined, {
      origin: firefoxOrigin, ...challengeIssueHeaders(config.token, 'extension', 'extension', nonce),
    })).status).toBe(200)
    // Without the proof the Firefox Origin buys nothing.
    expect((await rawCall('POST', '/v1/session', sessionBody(), { origin: firefoxOrigin })).status).toBe(401)
    // Look-alikes stay refused.
    for (const origin of ['moz-extension://not-a-uuid', 'moz-extension://3F2A9C4E-8B1D-4E6F-9A7C-2D5B8E1F0A63', `${firefoxOrigin}/`, 'moz-extension://3f2a9c4e-8b1d-4e6f-9a7c-2d5b8e1f0a63.evil']) {
      expect((await call('POST', '/v1/session', sessionBody(), { origin })).status).toBe(403)
    }
  })

  it('never hands the bootstrap token to a Firefox Origin', async () => {
    const firefoxConfig: BrokerConfig = { ...config, allowNonBrowserBootstrap: true }
    await new Promise<void>((resolve) => server.close(() => resolve()))
    server = createHttpBridge(firefoxConfig, store)
    await listenHttpBridge(server, port)
    const refused = await rawCall('POST', '/v1/auth/bootstrap', {}, { origin: 'moz-extension://3f2a9c4e-8b1d-4e6f-9a7c-2d5b8e1f0a63' })
    expect(refused.status).toBe(403)
    expect(JSON.stringify(refused.body ?? {})).not.toContain(TOKEN_TEXT)
  })

  it('allows an Origin-less authenticated GET because MV3 omits Origin on simple GET, but rejects a wrong Origin', async () => {
    const created = await call('POST', '/v1/session', sessionBody())
    const sessionId = (created.body as { sessionId: string }).sessionId
    expect((await call('GET', `/v1/requests/pending?sessionId=${sessionId}`, undefined, { origin: '__omit__' })).status).toBe(200)
    expect((await call('GET', `/v1/requests/pending?sessionId=${sessionId}`, undefined, { origin: `chrome-extension://${'b'.repeat(32)}` })).status).toBe(403)
  })

  it('provides authenticated Origin-less health and local MCP proxy routes without weakening extension POST Origin', async () => {
    const health = await call('GET', '/v1/health', undefined, { origin: '__omit__' })
    expect(health).toMatchObject({ status: 200, body: { status: 'ok', version: '0.2.0', bind: '127.0.0.1' } })
    expect((await rawCall('GET', '/v1/health', undefined, { origin: '__omit__' })).status).toBe(200)

    store.createSession(
      { origin: 'https://example.com', tabId: 1, windowId: 2, documentId: 'document-1' },
      [{ id: 'extension-private-id', origins: ['https://example.com'] }], Date.now() + 60_000,
    )
    const remote = new RemoteBrokerOperations(config)
    const candidates = await remote.candidatesForActiveTab()
    expect(candidates).toHaveLength(1)
    expect(JSON.stringify(candidates)).not.toContain('extension-private-id')
    const requested = await remote.requestFill(candidates[0]!.handle)
    expect(requested.status).toBe('PENDING_LOCAL_APPROVAL')
    expect((await remote.requestStatus(requested.requestHandle)).status).toBe('PENDING_LOCAL_APPROVAL')
    expect((await call('POST', '/v1/local-mcp/request-fill', { handle: candidates[0]!.handle })).status).toBe(403)

    const login = await remote.requestLogin('https://EXAMPLE.com:443/login', '仕事/Example', 'chrome_extension')
    expect(login.status).toBe('PENDING_EXECUTION')
    const session = store.createSession(
      { origin: 'https://example.com', tabId: 3, windowId: 2, documentId: 'document-login' },
      [], Date.now() + 60_000,
    )
    const pending = await call('GET', `/v1/requests/pending?sessionId=${session.id}`, undefined, { origin: '__omit__' })
    expect(pending.body).toMatchObject({ requests: [{
      kind: 'browser_login', targetUrl: 'https://example.com/login', entryPath: '仕事/Example',
    }] })
    expect(JSON.stringify(pending.body)).not.toMatch(/credentialId|username|password|entryId/)
    await expect(remote.requestLogin('http://example.com/login', null, 'chrome_extension')).rejects.toThrow(/INVALID_REQUEST/)
    await remote.close()
  })

  it('rejects secret-shaped registration fields and bodies larger than 64 KiB', async () => {
    const withSecret = sessionBody() as ReturnType<typeof sessionBody> & { entries: Array<Record<string, unknown>> }
    withSecret.entries[0]!.password = 'not-accepted'
    expect((await call('POST', '/v1/session', withSecret)).status).toBe(400)
    expect((await call('POST', '/v1/session', { padding: 'x'.repeat(65 * 1024) })).status).toBe(413)
  })

  it('supports session, pending approval, CAS execution, completion, and revocation', async () => {
    const created = await call('POST', '/v1/session', sessionBody())
    expect(created.status).toBe(201)
    expect(created.headers['access-control-allow-origin']).toBeUndefined()
    const sessionId = (created.body as { sessionId: string }).sessionId

    const candidate = store.candidatesForActiveTab()[0]!
    store.requestFill(candidate.handle)
    const pending = await call('GET', `/v1/requests/pending?sessionId=${sessionId}`)
    expect(pending.status).toBe(200)
    const requestId = (pending.body as { requests: Array<{ requestId: string; credentialId: string }> }).requests[0]!.requestId
    expect(JSON.stringify(pending.body)).toContain('extension-only-id')

    const executing = await call('POST', `/v1/requests/${requestId}/result`, { sessionId, status: 'executing' })
    expect(executing.status).toBe(200)
    const executionToken = (executing.body as { executionToken: string }).executionToken
    expect(executionToken).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect((await call('POST', `/v1/requests/${requestId}/result`, {
      sessionId,
      status: 'filled',
      executionToken,
    })).status).toBe(204)
    expect((await call('POST', `/v1/session/${sessionId}/revoke`, {})).status).toBe(204)
  })
})
