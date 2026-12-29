import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { afterEach, describe, expect, it } from 'vitest'
import { SyncHttpError } from '../src/sync/syncClient'
import { isTransientSigningStartFailure, startSigningWithRetry } from '../src/features/security/codeReiSigning'

// The vault was unlocked while the PC's internet dropped for ~20 s. The first request to the sync server
// failed with "Failed to fetch", the red band stayed, and signing never started again until the vault was
// locked and unlocked. These tests drive real loopback HTTP, not a fake fetch.

const servers: Server[] = []
afterEach(async () => {
  await Promise.all(servers.splice(0).map((server) => new Promise<void>((resolve) => server.close(() => resolve()))))
})

async function freePort(): Promise<number> {
  const probe = createServer()
  await new Promise<void>((resolve) => probe.listen(0, '127.0.0.1', () => resolve()))
  const port = (probe.address() as AddressInfo).port
  await new Promise<void>((resolve) => probe.close(() => resolve()))
  return port
}

async function listen(port: number, statuses: number[]): Promise<{ hits: () => number }> {
  let hits = 0
  const server = createServer((_request, response) => {
    const status = statuses[Math.min(hits, statuses.length - 1)]!
    hits += 1
    response.writeHead(status, { 'Content-Type': 'application/json' }).end('{}')
  })
  servers.push(server)
  await new Promise<void>((resolve) => server.listen(port, '127.0.0.1', () => resolve()))
  return { hits: () => hits }
}

/** One step of the real start: a request to the sync server that throws the way listOwnDevices does. */
function requestTo(port: number): () => Promise<void> {
  return async () => {
    const response = await fetch(`http://127.0.0.1:${port}/api/devices`)
    if (!response.ok) throw new SyncHttpError(response.status, `端末一覧を取得できませんでした (${response.status})`)
  }
}

describe('Code:Rei signing start retries a dropped connection by itself (CR-BUG-0178)', () => {
  it('waits while the sync server cannot be reached, then starts once it answers', async () => {
    const port = await freePort()
    let attempts = 0
    const waiting: string[] = []
    let server: { hits: () => number } | null = null
    const step = requestTo(port)
    await startSigningWithRetry({
      attempt: async () => { attempts += 1; await step() },
      isCurrent: () => true,
      onWaiting: (message) => { waiting.push(message) },
      wait: async () => { server ??= await listen(port, [200]) },
    })
    expect(attempts).toBe(2)
    expect(server!.hits()).toBe(1)
    expect(waiting).toHaveLength(1)
    expect(waiting[0]).toContain('自動で取り直します')
  })

  it('retries a 503 from the sync server and starts on the next 200', async () => {
    const port = await freePort()
    const server = await listen(port, [503, 200])
    await startSigningWithRetry({ attempt: requestTo(port), isCurrent: () => true, onWaiting: () => {}, wait: async () => {} })
    expect(server.hits()).toBe(2)
  })

  it('does not retry a failure that a retry cannot fix, and hands it back', async () => {
    let attempts = 0
    await expect(startSigningWithRetry({
      attempt: async () => { attempts += 1; throw new Error('CURRENT_DEVICE_UNAVAILABLE') },
      isCurrent: () => true, onWaiting: () => {}, wait: async () => {},
    })).rejects.toThrow('CURRENT_DEVICE_UNAVAILABLE')
    expect(attempts).toBe(1)
  })

  it('stops retrying once the vault is locked again', async () => {
    const port = await freePort()
    let attempts = 0
    let current = true
    const step = requestTo(port)
    await startSigningWithRetry({
      attempt: async () => { attempts += 1; await step() },
      isCurrent: () => current,
      onWaiting: () => {},
      wait: async () => { current = false },
    })
    expect(attempts).toBe(1)
  })

  it('doubles the wait from 2 s up to 30 s', async () => {
    const port = await freePort()
    const delays: number[] = []
    const step = requestTo(port)
    await startSigningWithRetry({
      attempt: step,
      isCurrent: () => delays.length < 6,
      onWaiting: () => {},
      wait: async (ms) => { delays.push(ms) },
    })
    expect(delays).toEqual([2_000, 4_000, 8_000, 16_000, 30_000, 30_000])
  })

  it('names only network drops and 408, 429 and 5xx as worth retrying', async () => {
    const port = await freePort()
    const dropped = await requestTo(port)().then(() => null, (error: unknown) => error)
    expect(isTransientSigningStartFailure(dropped)).toBe(true)
    expect(isTransientSigningStartFailure(new SyncHttpError(503, 'x'))).toBe(true)
    expect(isTransientSigningStartFailure(new SyncHttpError(429, 'x'))).toBe(true)
    expect(isTransientSigningStartFailure(new SyncHttpError(408, 'x'))).toBe(true)
    expect(isTransientSigningStartFailure(new SyncHttpError(401, 'x'))).toBe(false)
    expect(isTransientSigningStartFailure(new SyncHttpError(409, 'x'))).toBe(false)
    expect(isTransientSigningStartFailure(new TypeError("Cannot read properties of undefined (reading 'id')"))).toBe(false)
    expect(isTransientSigningStartFailure(new Error('SIGNING_REGISTRY_BINDING_MISMATCH'))).toBe(false)
  })
})
