import { connect, createServer, type Socket } from 'node:net'
import { createServer as createHttpServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, expect, it } from 'vitest'
import { decodeBrokerToken } from '../src/config.js'
import { authenticatedBrokerCall, parseChallenge } from '../src/challenge-client.js'
import { BrokerChallengeStore } from '../src/challenge-auth.js'
import { startBroker } from './handoff-harness.js'

const token = decodeBrokerToken(Buffer.alloc(32, 4).toString('base64url'))

async function freePort(): Promise<number> {
  const server = createServer(); await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  const port = (server.address() as AddressInfo).port; await new Promise<void>((resolve) => server.close(() => resolve())); return port
}

describe('loopback impersonation response limits', () => {
  it.each([
    ['/v1/apps/register', undefined, false],
    ['/v1/local-mcp/request-install', undefined, false],
    ['/v1/local-mcp/candidates', undefined, true],
    ['/v1/apps/register', 200, true],
  ])('selects the response deadline for %s with override %s', async (path, timeoutMs, aborts) => {
    const broker = await startBroker(token.toString('base64url'), `chrome-extension://${'e'.repeat(32)}`)
    const sockets = new Set<Socket>()
    const timers = new Set<NodeJS.Timeout>()
    const proxy = createServer((client) => {
      const upstream = connect(broker.port, '127.0.0.1')
      sockets.add(client); sockets.add(upstream)
      client.on('close', () => { sockets.delete(client); upstream.destroy() })
      upstream.on('close', () => { sockets.delete(upstream) })
      client.on('error', () => upstream.destroy())
      upstream.on('error', () => client.destroy())
      let request = ''
      let delayResponse = false
      client.on('data', (chunk: Buffer) => {
        request = (request + chunk.toString('latin1')).slice(-4096)
        if (request.includes(`POST ${path} HTTP/1.1\r\n`)) delayResponse = true
        upstream.write(chunk)
      })
      upstream.on('data', (chunk: Buffer) => {
        if (!delayResponse) { client.write(chunk); return }
        const timer = setTimeout(() => { timers.delete(timer); if (!client.destroyed) client.write(chunk) }, 3200)
        timers.add(timer)
      })
    })
    await new Promise<void>((resolve) => proxy.listen(0, '127.0.0.1', resolve))
    const port = (proxy.address() as AddressInfo).port
    broker.config.port = port
    try {
      const call = authenticatedBrokerCall({ port, token }, path, 'POST', '{}', undefined, undefined, timeoutMs)
      if (aborts) await expect(call).rejects.toThrow('aborted')
      else expect((await call).status).toBe(400)
    } finally {
      for (const timer of timers) clearTimeout(timer)
      for (const socket of sockets) socket.destroy()
      await new Promise<void>((resolve) => proxy.close(() => resolve()))
      await broker.close()
    }
  }, 10_000)

  it('uses the caller response deadline with a real broker', async () => {
    const broker = await startBroker(token.toString('base64url'), `chrome-extension://${'e'.repeat(32)}`)
    const sockets = new Set<Socket>()
    let requestStarted = false
    const proxy = createServer((client) => {
      const upstream = connect(broker.port, '127.0.0.1')
      sockets.add(client); sockets.add(upstream)
      client.on('close', () => { sockets.delete(client); upstream.destroy() })
      upstream.on('close', () => { sockets.delete(upstream); client.destroy() })
      client.on('error', () => upstream.destroy())
      upstream.on('error', () => client.destroy())
      let prefix = ''
      let holdResponse = false
      client.on('data', (chunk: Buffer) => {
        prefix = (prefix + chunk.toString('latin1')).slice(-4096)
        if (!holdResponse && prefix.includes('GET /v1/local-mcp/candidates HTTP/1.1\r\n')) { requestStarted = true; holdResponse = true }
        upstream.write(chunk)
      })
      upstream.on('data', (chunk: Buffer) => { if (!holdResponse) client.write(chunk) })
    })
    await new Promise<void>((resolve) => proxy.listen(0, '127.0.0.1', resolve))
    const address = proxy.address() as AddressInfo
    broker.config.port = address.port
    try {
      await expect(authenticatedBrokerCall({ port: address.port, token }, '/v1/local-mcp/candidates', 'GET', '', undefined, undefined, 200)).rejects.toMatchObject({ name: 'AbortError' })
      expect(requestStarted).toBe(true)
    } finally {
      for (const socket of sockets) socket.destroy()
      await new Promise<void>((resolve) => proxy.close(() => resolve()))
      await broker.close()
    }
  }, 10_000)

  it('rejects an oversized fake challenge before sending any proof or body', async () => {
    const port = await freePort(); const received: Array<{ authorization?: string; signature?: string; url?: string }> = []
    const server = createHttpServer((request, response) => {
      received.push({ authorization: request.headers.authorization, signature: request.headers['x-kv-signature'] as string | undefined, url: request.url })
      response.writeHead(200, { 'content-length': '5000' }); response.end('x'.repeat(5000))
    })
    await new Promise<void>((resolve) => server.listen(port, '127.0.0.1', resolve))
    try { await expect(authenticatedBrokerCall({ port, token }, '/v1/local-mcp/candidates')).rejects.toThrow('BROKER_RESPONSE_TOO_LARGE') }
    finally { await new Promise<void>((resolve) => server.close(() => resolve())) }
    expect(received).toHaveLength(1); expect(received[0]).toMatchObject({ authorization: undefined, signature: undefined })
  })

  it('aborts a fake challenge that never completes', async () => {
    const port = await freePort(); const sockets = new Set<Socket>()
    const server = createHttpServer(() => undefined); server.on('connection', (socket) => { sockets.add(socket); socket.on('close', () => sockets.delete(socket)) })
    await new Promise<void>((resolve) => server.listen(port, '127.0.0.1', resolve))
    const started = Date.now()
    try { await expect(authenticatedBrokerCall({ port, token }, '/v1/local-mcp/candidates')).rejects.toThrow() }
    finally { for (const socket of sockets) socket.destroy(); await new Promise<void>((resolve) => server.close(() => resolve())) }
    expect(Date.now() - started).toBeLessThan(5000)
  })
})

// CR-BUG-0176: on the PC the daemon's pairing wait ended with a bare
// "INVALID_BROKER_CHALLENGE" three times, and nobody could tell which check
// failed. A challenge the real store issued must be refused with the check's
// name and, for the clock checks, by how many ms.
describe('challenge rejection names the failed check', () => {
  const clientNonce = Buffer.alloc(24, 7).toString('base64url')
  const issued = (): Record<string, unknown> => JSON.parse(JSON.stringify(new BrokerChallengeStore().issue(token, clientNonce, 'local', 'test'))) as Record<string, unknown>

  it('accepts a fresh challenge', () => {
    const value = issued()
    expect(parseChallenge(value, clientNonce, token, value.expiresAt as number - 9_000).expiresAt).toBe(value.expiresAt)
  })

  it('says how long ago an expired challenge ran out', () => {
    const value = issued()
    expect(() => parseChallenge(value, clientNonce, token, value.expiresAt as number + 812)).toThrow('INVALID_BROKER_CHALLENGE: expired 812 ms ago')
  })

  it('says how far ahead a challenge from the future was', () => {
    const value = issued()
    expect(() => parseChallenge(value, clientNonce, token, value.expiresAt as number - 20_000)).toThrow('INVALID_BROKER_CHALLENGE: expires 20000 ms ahead (limit 15000)')
  })

  it('names the field that does not match', () => {
    expect(() => parseChallenge(issued(), Buffer.alloc(24, 8).toString('base64url'), token)).toThrow('INVALID_BROKER_CHALLENGE: clientNonce')
    const extra = { ...issued(), extra: 1 }
    expect(() => parseChallenge(extra, clientNonce, token)).toThrow('INVALID_BROKER_CHALLENGE: 8 keys')
  })
})
