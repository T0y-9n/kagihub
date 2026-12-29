/**
 * §25.10.8 on Windows: naming the executable behind a loopback connection must not start new processes on every
 * register. Starting netstat.exe and powershell.exe per lookup took 0.3-4.1 s each on a busy PC (2026-12-01,
 * measured during the broker suite), which pushed pairing past its deadline (503 APP_IDENTITY_UNAVAILABLE) and
 * the real-HTTP tests past theirs. Real sockets, a real PowerShell, no stand-ins.
 */
import { connect, createServer, type Server, type Socket } from 'node:net'
import { performance } from 'node:perf_hooks'
import { stat } from 'node:fs/promises'
import { win32 } from 'node:path'
import { afterEach, describe, expect, it } from 'vitest'
import { observeAppIdentity, peerExecutablePath, spawnedExecutablePath, spawnedProcessImage } from '../src/app-identity.js'
import { WindowsPeerLookup } from '../src/windows-peer-lookup.js'
import { fillInjectSpawnPlan } from '../src/fill-inject.js'

const cleanups: Array<() => void> = []
afterEach(() => { for (const cleanup of cleanups.splice(0)) cleanup() })

async function loopbackPair(): Promise<{ peerPort: number; brokerPort: number }> {
  const accepted: Socket[] = []
  const server: Server = createServer((socket) => accepted.push(socket))
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()))
  const brokerPort = (server.address() as { port: number }).port
  const client = await new Promise<Socket>((resolve) => { const socket = connect(brokerPort, '127.0.0.1', () => resolve(socket)) })
  cleanups.push(() => { client.destroy(); for (const socket of accepted) socket.destroy(); server.close() })
  return { peerPort: client.localPort!, brokerPort }
}

describe.runIf(process.platform === 'win32')('Windows peer executable lookup', () => {
  it('reads the PID and process creation time from the owner of each real connection', async () => {
    const helper = new WindowsPeerLookup()
    try {
      const endpoints = await Promise.all([loopbackPair(), loopbackPair()])
      const owners = await Promise.all(endpoints.map(({ peerPort, brokerPort }) => helper.lookup(peerPort, brokerPort)))
      expect(owners[0]).toMatchObject({ kind: 'found', path: process.execPath, pid: process.pid, startedAt: expect.stringMatching(/^\d+$/u) })
      expect(owners[1]).toEqual(owners[0])
      const owner = owners[0]
      if (owner?.kind !== 'found' || !('startedAt' in owner)) throw new Error('process creation time was not returned')
      const startedAtMs = Number(BigInt(String(owner.startedAt)) / 10_000n - 11_644_473_600_000n)
      expect(Math.abs(startedAtMs - (Date.now() - process.uptime() * 1000))).toBeLessThan(10_000)
    } finally { helper.stop() }
  }, 30_000)

  it('observes the same complete digest on concurrent live connections and rejects an unknown peer', async () => {
    const pairs = await Promise.all(Array.from({ length: 16 }, loopbackPair))
    const all = await Promise.all(pairs.map(({ peerPort, brokerPort }) => observeAppIdentity(peerPort, brokerPort)))
    expect(all[0]).toMatchObject({ path: process.execPath, sha256: expect.stringMatching(/^[0-9a-f]{64}$/u) })
    expect(all).toEqual(pairs.map(() => all[0]))
    expect(await observeAppIdentity(pairs[0]!.peerPort, pairs[0]!.brokerPort + 1)).toBeNull()
  }, 30_000)

  it('resolves the fill helper to the installed system PowerShell', async () => {
    const { command } = fillInjectSpawnPlan()
    expect(win32.isAbsolute(command)).toBe(true)
    expect(command).toBe(win32.join(process.env.SystemRoot!, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'))
    expect((await stat(command)).isFile()).toBe(true)
  })

  it('names this executable twenty times within a second once warm, and nobody for a free port pair', async () => {
    const { peerPort, brokerPort } = await loopbackPair()
    // The first lookup may pay for starting whatever does the work; it must already be right.
    expect(await peerExecutablePath(peerPort, brokerPort)).toBe(process.execPath)

    const started = performance.now()
    for (let i = 0; i < 20; i++) expect(await peerExecutablePath(peerPort, brokerPort)).toBe(process.execPath)
    const elapsed = performance.now() - started
    expect(elapsed, `20 warm lookups took ${Math.round(elapsed)} ms`).toBeLessThan(1000)

    expect(await peerExecutablePath(peerPort, brokerPort + 1)).toBeNull()
  }, 60_000)

  it('answers failed when the helper exits at once, so the caller falls back', async () => {
    const { peerPort, brokerPort } = await loopbackPair()
    const helper = new WindowsPeerLookup('exit 3', 10_000)
    try {
      expect(await helper.lookup(peerPort, brokerPort)).toEqual({ kind: 'failed' })
    } finally { helper.stop() }
  }, 30_000)

  it('answers failed by its deadline when the helper never answers', async () => {
    const { peerPort, brokerPort } = await loopbackPair()
    const helper = new WindowsPeerLookup("[Console]::Out.WriteLine('READY'); Start-Sleep -Seconds 60", 1500)
    try {
      const started = performance.now()
      expect(await helper.lookup(peerPort, brokerPort)).toEqual({ kind: 'failed' })
      expect(performance.now() - started).toBeLessThan(5000)
    } finally { helper.stop() }
  }, 30_000)

  it('keeps the per-question netstat and Get-Process lookup working as the fallback', async () => {
    const { peerPort, brokerPort } = await loopbackPair()
    expect(await spawnedExecutablePath(peerPort, brokerPort)).toBe(process.execPath)
    expect(await spawnedExecutablePath(peerPort, brokerPort + 1)).toBeNull()
  }, 30_000)

  it('names a known process with one Get-Process, the same as the helper, and nobody for a pid that is not there', async () => {
    const helper = new WindowsPeerLookup()
    try {
      expect(await spawnedProcessImage(process.pid, 30_000)).toEqual(await helper.lookupPid(process.pid, 30_000))
      expect(await spawnedProcessImage(2_147_483_644, 30_000)).toEqual({ kind: 'none' })
      expect(await spawnedProcessImage(process.pid, 1)).toEqual({ kind: 'failed' })
    } finally { helper.stop() }
  }, 90_000)
})
