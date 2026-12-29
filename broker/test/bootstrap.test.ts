import { randomBytes } from 'node:crypto'
import { createServer as createProbeServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { afterEach, describe, expect, it } from 'vitest'
import { challengeIssueHeaders, bodySha256, requestProof, type BrokerChallenge } from '../src/challenge-auth.js'
import { authenticatedBrokerCall } from '../src/challenge-client.js'
import { decodeBrokerToken, type BrokerConfig } from '../src/config.js'
import { bootstrapConsumed, createHttpBridge, listenHttpBridge } from '../src/http-bridge.js'
import { BrokerStore } from '../src/store.js'

const TOKEN_TEXT = Buffer.alloc(32, 9).toString('base64url')
const EXTENSION_ORIGIN = `chrome-extension://${'d'.repeat(32)}`
const OTHER_ORIGIN = `chrome-extension://${'e'.repeat(32)}`

interface TestResponse { status: number; body: unknown }

async function freePort(): Promise<number> {
  const probe = createProbeServer()
  await new Promise<void>((resolve) => probe.listen(0, '127.0.0.1', resolve))
  const port = (probe.address() as AddressInfo).port
  await new Promise<void>((resolve) => probe.close(() => resolve()))
  return port
}

function rawCall(port: number, method: string, path: string, body: unknown, headers: Record<string, string>): Promise<TestResponse> {
  const payload = body === undefined ? undefined : JSON.stringify(body)
  return new Promise((resolve, reject) => {
    const request = httpRequest({ host: '127.0.0.1', port, method, path, headers: {
      host: `127.0.0.1:${port}`,
      ...(payload === undefined ? {} : { 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(payload)) }),
      ...headers,
    } }, (response) => {
      const chunks: Buffer[] = []
      response.on('data', (chunk: Buffer) => chunks.push(chunk))
      response.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8')
        resolve({ status: response.statusCode ?? 0, body: text ? JSON.parse(text) : undefined })
      })
    })
    request.on('error', reject)
    if (payload !== undefined) request.write(payload)
    request.end()
  })
}

describe('zero-touch extension bootstrap (POST /v1/auth/bootstrap)', () => {
  let server: ReturnType<typeof createHttpBridge> | undefined

  afterEach(async () => {
    if (server) await new Promise<void>((resolve) => server!.close(() => resolve()))
    server = undefined
  })

  async function start(extensionOrigin?: string, protectedBootstrap = false): Promise<{ port: number; config: BrokerConfig }> {
    const port = await freePort()
    // These cases test the Origin and one-shot rules from Node; the browser-peer rule is test/spoof-redteam.test.ts.
    const config: BrokerConfig = { port, token: decodeBrokerToken(TOKEN_TEXT), allowNonBrowserBootstrap: true, protectedBootstrap, ...(extensionOrigin ? { extensionOrigin } : {}) }
    server = createHttpBridge(config, new BrokerStore())
    await listenHttpBridge(server, port)
    return { port, config }
  }

  it('hands the token out exactly once, only to a POST carrying the exact extension Origin', async () => {
    const { port, config } = await start(EXTENSION_ORIGIN)
    expect(bootstrapConsumed(server!)).toBe(false)
    // GET never works: Chromium omits Origin on extension GET requests, so it cannot prove the caller.
    expect((await rawCall(port, 'GET', '/v1/auth/bootstrap', undefined, { origin: EXTENSION_ORIGIN })).status).toBe(401)
    // Wrong or missing Origin on POST is refused and does not consume the one shot.
    expect((await rawCall(port, 'POST', '/v1/auth/bootstrap', {}, { origin: OTHER_ORIGIN })).status).toBe(403)
    expect((await rawCall(port, 'POST', '/v1/auth/bootstrap', {}, {})).status).toBe(403)
    expect((await rawCall(port, 'POST', '/v1/auth/bootstrap?x=1', {}, { origin: EXTENSION_ORIGIN })).status).toBe(400)
    expect(bootstrapConsumed(server!)).toBe(false)
    const first = await rawCall(port, 'POST', '/v1/auth/bootstrap', {}, { origin: EXTENSION_ORIGIN })
    expect(first.status).toBe(200)
    const issuedToken = first.body as { version: number; token: string }
    expect(issuedToken.version).toBe(1)
    expect(issuedToken.token).toMatch(/^[A-Za-z0-9_-]{43}$/u)
    expect(issuedToken.token).not.toBe(TOKEN_TEXT)
    expect(bootstrapConsumed(server!)).toBe(true)
    // Second attempt from the very same origin is gone for the rest of the broker's life.
    expect((await rawCall(port, 'POST', '/v1/auth/bootstrap', {}, { origin: EXTENSION_ORIGIN })).status).toBe(404)

    // The handed-out token authenticates the extension client; the local app sees the pairing flag.
    const clientNonce = randomBytes(24).toString('base64url')
    const issued = await rawCall(port, 'GET', `/v1/auth/challenge?client=local&clientNonce=${clientNonce}`, undefined, challengeIssueHeaders(config.token, 'local', 'local-process', clientNonce))
    expect(issued.status).toBe(200)
    const challenge = issued.body as BrokerChallenge & { serverProof: string }
    const hash = bodySha256(Buffer.alloc(0))
    const verified = await rawCall(port, 'GET', '/v1/auth/verify', undefined, {
      'x-kv-auth-version': '1', 'x-kv-boot-id': challenge.bootId, 'x-kv-challenge': challenge.challengeNonce,
      'x-kv-client-nonce': clientNonce, 'x-kv-expires-at': String(challenge.expiresAt), 'x-kv-body-sha256': hash,
      'x-kv-signature': requestProof(config.token, challenge, 'GET', '/v1/auth/verify', hash),
    })
    expect(verified).toEqual({ status: 200, body: { authenticated: true, extensionPaired: true } })
  })

  it('limits the native extension token to extension operations over the real loopback bridge', async () => {
    const { port, config } = await start(EXTENSION_ORIGIN, true)
    const issued = await authenticatedBrokerCall(config, '/v1/auth/extension-token', 'GET')
    expect(issued.status).toBe(200)
    const credential = JSON.parse(issued.bodyText) as { version: number; token: string }
    expect(credential.version).toBe(2)
    expect(credential.token).not.toBe(TOKEN_TEXT)
    const token = decodeBrokerToken(credential.token)

    async function extensionCall(method: string, path: string, body?: unknown) {
      const nonce = randomBytes(24).toString('base64url')
      const reply = await rawCall(port, 'GET', `/v1/auth/challenge?client=extension&clientNonce=${nonce}`, undefined,
        challengeIssueHeaders(token, 'extension', 'extension', nonce))
      expect(reply.status).toBe(200)
      const challenge = reply.body as BrokerChallenge
      const hash = bodySha256(Buffer.from(body === undefined ? '' : JSON.stringify(body)))
      return rawCall(port, method, path, body, {
        ...(method === 'GET' ? {} : { origin: EXTENSION_ORIGIN }),
        'x-kv-auth-version': '1', 'x-kv-boot-id': challenge.bootId, 'x-kv-challenge': challenge.challengeNonce,
        'x-kv-client-nonce': nonce, 'x-kv-expires-at': String(challenge.expiresAt), 'x-kv-body-sha256': hash,
        'x-kv-signature': requestProof(token, challenge, method, path, hash),
      })
    }

    expect((await extensionCall('GET', '/v1/apps/paired')).status).toBe(200)
    expect((await extensionCall('GET', '/v1/signing/session')).status).toBe(403)
    expect((await extensionCall('POST', '/v1/server-install/request', {})).status).toBe(403)
    expect((await extensionCall('GET', '/v1/local-mcp/candidates')).status).toBe(401)
    expect((await extensionCall('GET', '/v1/auth/extension-token')).status).toBe(401)
    const nonce = randomBytes(24).toString('base64url')
    const admin = await rawCall(port, 'GET', `/v1/auth/challenge?client=local&clientNonce=${nonce}`, undefined,
      challengeIssueHeaders(token, 'local', 'local-process', nonce))
    expect(admin.status).toBe(401)
  })

  it('is absent (404) when no extension origin is configured', async () => {
    const { port } = await start()
    expect((await rawCall(port, 'POST', '/v1/auth/bootstrap', {}, { origin: EXTENSION_ORIGIN })).status).toBe(404)
    expect((await rawCall(port, 'POST', '/v1/auth/bootstrap', {}, {})).status).toBe(404)
    expect(bootstrapConsumed(server!)).toBe(false)
  })

  it('closes the old browser and CLI entry points on a managed broker', async () => {
    const { port, config } = await start(EXTENSION_ORIGIN, true)
    const bootstrap = await rawCall(port, 'POST', '/v1/auth/bootstrap', {}, { origin: EXTENSION_ORIGIN })
    expect(bootstrap).toEqual({ status: 403, body: { error: 'EXTENSION_UPDATE_REQUIRED' } })
    const pair = await rawCall(port, 'POST', '/v1/apps/pair-request', { appId: 'key-vault-cli', displayName: 'CLI' }, {})
    expect(pair).toEqual({ status: 403, body: { error: 'CLI_UPDATE_REQUIRED' } })
    const path = '/v1/local-mcp/cli-pairing'
    const identity = { path: 'C:/Program Files/Key-Vault/cli/key-vault-cli.exe', sha256: 'c'.repeat(64) }
    expect((await rawCall(port, 'POST', path, identity, {})).status).toBe(401)
    const call = (endpoint: string, value: unknown) => authenticatedBrokerCall(config, endpoint, 'POST', JSON.stringify(value))
    expect((await call(path + '/identity', identity)).status).toBe(404)
    const numbered = await call(path, { ...identity, showsCode: true })
    expect((JSON.parse(numbered.bodyText) as { code: string }).code).toMatch(/^[0-9]{6}$/u)
    const trusted = await call(path, identity)
    expect(trusted.status).toBe(202)
    const { pairingId } = JSON.parse(trusted.bodyText) as { pairingId: string }
    expect((await call(`/v1/apps/pairings/${pairingId}/result`, { status: 'approve' })).status).toBe(200)
    expect((await rawCall(port, 'GET', `/v1/apps/pair-request/${pairingId}`, undefined, {})).status).toBe(403)
    expect((await call(path + '/claim', { ...identity, sha256: 'd'.repeat(64), pairingId })).status).toBe(403)
    const claim = await call(path + '/claim', { ...identity, pairingId })
    expect(claim.status).toBe(200)
    expect((JSON.parse(claim.bodyText) as { token: string }).token).toMatch(/^[A-Za-z0-9_-]{43}$/u)
    expect((await call(path + '/claim', { ...identity, pairingId })).status).toBe(409)
  })

  it('keeps signed challenge issuance available when the legacy app pool is full', async () => {
    const { port, config } = await start(EXTENSION_ORIGIN, true)
    const issuePath = (nonce: string) => `/v1/auth/challenge?client=local&clientNonce=${nonce}`
    const nonces = Array.from({ length: 129 }, () => randomBytes(24).toString('base64url'))
    const legacy = await Promise.all(nonces.map(nonce =>
      rawCall(port, 'GET', issuePath(nonce) + '&app=code-rei-adapter-host', undefined, {})))
    expect(legacy.filter(reply => reply.status === 200)).toHaveLength(128)
    expect(legacy.filter(reply => reply.status === 429)).toHaveLength(1)
    const nonce = randomBytes(24).toString('base64url')
    const signed = await rawCall(port, 'GET', issuePath(nonce), undefined,
      challengeIssueHeaders(config.token, 'local', 'local-process', nonce))
    expect(signed.status).toBe(200)
  })
})
