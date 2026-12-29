/**
 * §25.10.8: identifying the registering app must never outlast the caller's patience.
 *
 * The register caller gives up after EXTENDED_BROKER_CALL_TIMEOUT_MS (10 s). On Windows the lookup can go
 * helper (4 s on a cold start) -> netstat (4 s) -> PowerShell (4 s) -> hashing the executable, which on a busy
 * PC exceeded 10 s: the caller aborted and the registration was lost (seen 2026-12-01 as AbortError in
 * extension/app-grant.node-test.mjs, 2 of 20 tests at about 12 s). An identity that cannot be measured in time
 * is "unknown" - the same answer as a platform that will not say - so the register reply still arrives.
 *
 * Real loopback sockets and the real OS lookup; only the deadline is shortened so the run is short.
 */
import { createServer, connect, type Socket } from 'node:net'
import { expect, test } from 'vitest'
import { IDENTITY_DEADLINE_MS, observeAppIdentity } from '../src/app-identity.js'
import { EXTENDED_BROKER_CALL_TIMEOUT_MS } from '../src/challenge-client.js'

test('the identity deadline leaves the register caller time to receive the reply', () => {
  expect(typeof IDENTITY_DEADLINE_MS).toBe('number')
  // Room for hashing a cached executable, writing the reply and the caller's own challenge round trip.
  expect(IDENTITY_DEADLINE_MS + 2000).toBeLessThanOrEqual(EXTENDED_BROKER_CALL_TIMEOUT_MS)
})

test('an identity that is not measured before the deadline is unknown, and the answer comes at the deadline', async () => {
  const accepted: Socket[] = []
  const server = createServer((socket) => { accepted.push(socket) })
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()))
  const serverPort = (server.address() as { port: number }).port
  const client = connect(serverPort, '127.0.0.1')
  await new Promise<void>((resolve) => client.once('connect', () => resolve()))
  try {
    const started = Date.now()
    const identity = await observeAppIdentity(client.localPort, serverPort, 1)
    const elapsed = Date.now() - started
    expect(identity).toBeNull()
    expect(elapsed).toBeLessThan(1000)
  } finally {
    client.destroy()
    for (const socket of accepted) socket.destroy()
    await new Promise<void>((resolve) => server.close(() => resolve()))
  }
}, 30_000)
