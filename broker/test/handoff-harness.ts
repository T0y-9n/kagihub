import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { createServer, request as httpRequest, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { challengeIssueHeaders, bodySha256, requestProof, type BrokerChallenge } from '../src/challenge-auth.js'
import { decodeBrokerToken, type BrokerConfig } from '../src/config.js'
import { createHttpBridge, listenHttpBridge } from '../src/http-bridge.js'
import { openDelivery, protectedDeliveryBinding, signReceipt, type ProtectedDelivery } from '../src/protected-delivery.js'
import { BrokerStore } from '../src/store.js'

// Shared by every real-HTTP handoff test (app-handoff, rotation): one broker on a real loopback port,
// one authenticated caller per client kind, and one loopback receiver standing in for Mail-Thunder.
// No stand-ins for the broker itself - the tests drive the same server the daemon starts.

export interface TestResponse { status: number; body: unknown }

export type ClientKind = 'local' | 'extension'

export async function freePort(): Promise<number> {
  const probe = createServer()
  await new Promise<void>((resolve) => probe.listen(0, '127.0.0.1', resolve))
  const port = (probe.address() as AddressInfo).port
  await new Promise<void>((resolve) => probe.close(() => resolve()))
  return port
}

export interface BrokerHarness {
  port: number
  store: BrokerStore
  server: Server
  config: BrokerConfig
  rawCall(method: string, path: string, body: unknown, headers: Record<string, string>): Promise<TestResponse>
  call(client: ClientKind, method: string, path: string, body?: unknown, options?: { omitOrigin?: boolean }): Promise<TestResponse>
  close(): Promise<void>
}

export async function startBroker(tokenText: string, extensionOrigin: string): Promise<BrokerHarness> {
  const port = await freePort()
  const store = new BrokerStore()
  const config: BrokerConfig = { port, token: decodeBrokerToken(tokenText), extensionOrigin }
  const server = createHttpBridge(config, store)
  await listenHttpBridge(server, port)

  function rawCall(method: string, path: string, body: unknown, headers: Record<string, string>): Promise<TestResponse> {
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

  async function call(client: ClientKind, method: string, path: string, body?: unknown, options: { omitOrigin?: boolean } = {}): Promise<TestResponse> {
    const clientNonce = randomBytes(24).toString('base64url')
    const issued = await rawCall('GET', `/v1/auth/challenge?client=${client}&clientNonce=${clientNonce}`, undefined,
      challengeIssueHeaders(config.token, client, client === 'extension' ? 'extension' : 'local-process', clientNonce))
    if (issued.status !== 200) return issued
    const challenge = issued.body as BrokerChallenge & { serverProof: string }
    const payload = body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body))
    const hash = bodySha256(payload)
    return rawCall(method, path, body, {
      ...(client === 'extension' && !options.omitOrigin ? { origin: extensionOrigin } : {}),
      'x-kv-auth-version': '1', 'x-kv-boot-id': challenge.bootId, 'x-kv-challenge': challenge.challengeNonce,
      'x-kv-client-nonce': clientNonce, 'x-kv-expires-at': String(challenge.expiresAt), 'x-kv-body-sha256': hash,
      'x-kv-signature': requestProof(config.token, challenge, method, path, hash),
    })
  }

  return { port, store, server, config, rawCall, call, close: () => new Promise<void>((resolve) => server.close(() => resolve())) }
}

export interface Receiver {
  server: Server
  port: number
  accepted: string[]
  bodies: string[]
  readonly rejected: number
}

/**
 * Minimal real loopback receiver standing in for the Mail-Thunder /v1/keyvault/deliver endpoint.
 * It verifies the contract signature and enforces one-time acceptance per handoffId.
 */
export function startReceiver(deliverKey: Buffer, mode = 'legacy', appId = 'mail-thunder'): Promise<Receiver> {
  const accepted: string[] = []
  const bodies: string[] = []
  const state = { rejected: 0 }
  const server = createServer((request, response) => {
    const chunks: Buffer[] = []
    request.on('data', (chunk: Buffer) => chunks.push(chunk))
    request.on('end', () => {
      const body = Buffer.concat(chunks)
      const handoffId = String(request.headers['x-kv-handoff'] ?? '')
      if (mode !== 'legacy') {
        const binding = protectedDeliveryBinding(request.headers, appId)
        const envelope = JSON.parse(body.toString('utf8')) as ProtectedDelivery
        const now = Date.now()
        const cleartext = binding && openDelivery(deliverKey, binding, envelope, now, now + 60_000)
        if (request.url !== '/v1/keyvault/deliver' || !binding || !cleartext || accepted.includes(handoffId)) {
          state.rejected += 1
          response.writeHead(403).end()
          return
        }
        accepted.push(handoffId)
        bodies.push(cleartext.toString('utf8'))
        cleartext.fill(0)
        response.writeHead(200, { 'content-type': 'application/json' })
        response.end(JSON.stringify(mode === 'invalid-receipt' ? { accepted: true } : signReceipt(deliverKey, binding, envelope)))
        return
      }
      const timestamp = String(request.headers['x-kv-timestamp'] ?? '')
      const signature = String(request.headers['x-kv-signature'] ?? '')
      const expected = createHmac('sha256', deliverKey).update(`${handoffId}\n${timestamp}\n${body.toString('utf8')}`).digest()
      const provided = Buffer.from(signature, 'base64url')
      const valid = request.url === '/v1/keyvault/deliver' && request.headers['x-kv-app'] === appId
        && provided.length === expected.length && timingSafeEqual(provided, expected) && !accepted.includes(handoffId)
      if (!valid) { state.rejected += 1; response.writeHead(403, { 'content-type': 'application/json' }); response.end('{"accepted":false}'); return }
      accepted.push(handoffId)
      bodies.push(body.toString('utf8'))
      response.writeHead(200, { 'content-type': 'application/json' })
      response.end('{"accepted":true}')
    })
  })
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => {
    resolve({ server, port: (server.address() as AddressInfo).port, accepted, bodies, get rejected() { return state.rejected } })
  }))
}

/** Posts one delivery to the receiver exactly as extension/background/handoff.js does. */
export function deliverToReceiver(receiverPort: number, handoffId: string, timestamp: string, key: Buffer, payload: string): Promise<number> {
  return new Promise<number>((resolve, reject) => {
    const signature = createHmac('sha256', key).update(`${handoffId}\n${timestamp}\n${payload}`).digest('base64url')
    const request = httpRequest({ host: '127.0.0.1', port: receiverPort, method: 'POST', path: '/v1/keyvault/deliver', headers: {
      'content-type': 'application/json', 'content-length': String(Buffer.byteLength(payload)),
      'x-kv-app': 'mail-thunder', 'x-kv-handoff': handoffId, 'x-kv-timestamp': timestamp, 'x-kv-signature': signature,
    } }, (response) => { response.resume(); response.on('end', () => resolve(response.statusCode ?? 0)) })
    request.on('error', reject); request.write(payload); request.end()
  })
}
