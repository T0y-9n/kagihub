import { randomBytes, randomUUID } from 'node:crypto'
import { execFileSync, spawn, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, rmdirSync, writeFileSync } from 'node:fs'
import { connect, createServer, type Socket, type Server } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { freePort, startBroker, type BrokerHarness } from './handoff-harness.js'
import { ServerInstallCoordinator } from '../src/server-install.js'
import { parseServerInstallDestination } from '../src/server-install-destination.js'
import { loadConfig } from '../src/config.js'
import { authenticatedBrokerCall } from '../src/challenge-client.js'
import { bodySha256, responseProof, type BrokerChallenge } from '../src/challenge-auth.js'
import { sealDelivery, verifyReceipt } from '../src/protected-delivery.js'
import { parseSshHostKey, sshInstallOptions, systemOpenSsh } from '../src/server-install-host-key.js'

// The spawned daemon must not read or write the real broker state under ~/.key-vault-broker: that is the
// user's own pairing ledger and signing queue (thousands of records, slow to load at start-up).
const isolatedBrokerState = mkdtempSync(join(tmpdir(), 'kv-server-install-state-'))
process.once('exit', () => rmSync(isolatedBrokerState, { recursive: true, force: true }))
const isolatedBrokerEnv = {
  KV_BROKER_PAIRING_PATH: join(isolatedBrokerState, 'paired-apps.json'),
  KV_BROKER_SIGNING_STATE_PATH: join(isolatedBrokerState, 'signing-queue'),
}

const ssh = systemOpenSsh('ssh')
let localHostPublicKey: string | undefined

function fixtureHostKey() {
  if (!localHostPublicKey) {
    const path = join(isolatedBrokerState, 'test-host-key')
    execFileSync(systemOpenSsh('ssh-keygen'), ['-q', '-t', 'ed25519', '-N', '', '-f', path], { windowsHide: true })
    localHostPublicKey = readFileSync(`${path}.pub`, 'utf8').trim().split(/\s+/u).slice(0, 2).join(' ')
  }
  return localHostPublicKey
}

function liveSshOptions(identity: string, remote: string) {
  const knownHosts = process.env.KV_INSTALL_LIVE_SSH_KNOWN_HOSTS
  return [...(knownHosts ? sshInstallOptions(identity, knownHosts) :
    ['-F', 'none', '-i', identity, '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8', '-o', 'StrictHostKeyChecking=yes']),
    remote, '--']
}

describe('destination validation', () => {
  it.each(['deploy@192.0.2.10:/srv/app/.config/acme/api_token', 'deploy_1@host.example:/etc/app/key.pem', 'ａｂｃ@192.0.2.10:/tmp/x'])('accepts %s', (value) => {
    expect(parseServerInstallDestination(value).dest).toBe(value.normalize('NFKC'))
  })
  it.each(['Deploy@192.0.2.10:/a', 'user@Host.example:/a', 'user@host:relative/path', 'user@host:/', 'user@host:/a/', 'user@host:/a/../b', 'user@host:/a/./b', 'user@host:/a b', 'user@host:/a;rm', 'user@host:/a$HOME', "user@host:/a'b", 'user@host:/a"b', '@host:/a', 'user@:/a', `${'a'.repeat(33)}@host:/a`])('rejects %s', (value) => {
    expect(() => parseServerInstallDestination(value)).toThrow('DEST_INVALID')
  })
})

describe('offline broker process disclosure', () => {
  it('keeps values and lengths out of failure outputs without a remote destination', async () => {
    const port = await freePort()
    const token = randomBytes(32).toString('base64url')
    const env = { ...process.env, ...isolatedBrokerEnv, KV_BROKER_TOKEN: token, KV_BROKER_PORT: String(port), KV_SERVER_INSTALL_IDENTITIES: '{}', KV_SERVER_INSTALL_REQUEST_TTL_MS: '30000' }
    const config = loadConfig(env)
    const broker = spawn(process.execPath, [join(import.meta.dirname, '..', 'dist', 'daemon.js')], { env, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true })
    let output = ''
    broker.stdout.on('data', (chunk: Buffer) => { output += chunk.toString('utf8') })
    broker.stderr.on('data', (chunk: Buffer) => { output += chunk.toString('utf8') })
    const secrets: string[] = []
    const snapshots: string[] = []
    let client: Client | undefined
    try {
      const deadline = Date.now() + 15_000
      let ready = false
      while (Date.now() < deadline && !ready) {
        try { ready = (await fetch(`http://127.0.0.1:${port}/v1/health`)).ok } catch { await new Promise((resolve) => setTimeout(resolve, 100)) }
      }
      expect(ready).toBe(true)
      const call = async (path: string, body?: unknown) => {
        const response = await authenticatedBrokerCall(config, path, body === undefined ? 'GET' : 'POST', body === undefined ? '' : JSON.stringify(body))
        return { status: response.status, body: (response.bodyText ? JSON.parse(response.bodyText) : {}) as Record<string, any> }
      }
      const cli = (args: string[]) => {
        const result = spawnSync(process.execPath, [join(import.meta.dirname, '..', 'dist', 'cli.js'), ...args], { env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true })
        if (result.error) throw result.error
        return `${result.stdout}${result.stderr}`
      }
      const transport = new StdioClientTransport({ command: process.execPath, args: [join(import.meta.dirname, '..', 'dist', 'mcp-proxy.js')], env: Object.fromEntries(Object.entries(env).filter((entry): entry is [string, string] => typeof entry[1] === 'string')), stderr: 'pipe' })
      transport.stderr?.on('data', (chunk: Buffer) => { output += chunk.toString('utf8') })
      client = new Client({ name: 'offline-disclosure-check', version: '1' })
      await client.connect(transport)
      const invalid = await call('/v1/local-mcp/request-install', { dest: 'invalid', operationKey: randomUUID() })
      expect(invalid.body.error).toBe('DEST_INVALID')
      snapshots.push(JSON.stringify(invalid.body), cli(['credential', 'install', '--dest', 'invalid']), JSON.stringify(await client.callTool({ name: 'credentials.install_to_server', arguments: { dest: 'invalid' } })))
      expect(snapshots.at(-2)).toContain('DEST_INVALID')
      expect(snapshots.at(-1)).toContain('DEST_INVALID')
      const run = async (dest: string, deliveredDest: string, expected: string, expire: boolean) => {
        const started = await call('/v1/local-mcp/request-install', { dest, operationKey: randomUUID() })
        expect(started.status).toBe(200)
        const pending = await call('/v1/apps/pending')
        const handoff = (pending.body.handoffs as Array<{ handoffId: string; requestId: string }>).find((item) => item.handoffId === started.body.requestHandle)!
        const approved = await call(`/v1/apps/code-rei-server-install/handoff/${handoff.handoffId}/result`, { status: 'approve', deliveryProtocol: 2 })
        expect(approved.status).toBe(200)
        const secret = randomBytes(32).toString('hex')
        secrets.push(secret)
        if (expire) await new Promise((resolve) => setTimeout(resolve, 30_100))
        const delivered = await sendDelivery(approved.body as { deliverUrl: string; deliverKeyB64: string }, handoff, deliveredDest, secret)
        expect(delivered.status).toBe(409)
        const report = delivered.status === 200 ? { status: 'delivered', executionToken: approved.body.executionToken } : { status: 'failed', executionToken: approved.body.executionToken, errorCode: 'INTERNAL_ERROR' }
        if (!expire) expect((await call(`/v1/apps/code-rei-server-install/handoff/${handoff.handoffId}/result`, report)).status).toBe(204)
        const status = await call('/v1/local-mcp/request-status', { requestHandle: handoff.handoffId })
        expect(status.body.resultCode).toBe(expected)
        snapshots.push(JSON.stringify(status.body), cli(['status', handoff.handoffId]), JSON.stringify(await client!.callTool({ name: 'credentials.request_status', arguments: { requestHandle: handoff.handoffId } })))
        expect(snapshots.at(-2)).toContain(expected)
        expect(snapshots.at(-1)).toContain(expected)
      }
      await run('user@host.example:/tmp/key', 'user@host.example:/tmp/other', 'CONFLICT', false)
      await run('user@host.example:/tmp/key', 'user@host.example:/tmp/key', 'SSH_IDENTITY_NOT_CONFIGURED', false)
      await run('user@host.example:/tmp/key', 'user@host.example:/tmp/key', 'EXPIRED', true)
    } finally {
      await client?.close()
      broker.kill()
      await new Promise<void>((resolve) => { if (broker.exitCode !== null) resolve(); else broker.once('exit', () => resolve()) })
    }
    const observed = `${output}${snapshots.join('')}`
    expect(secrets.some((secret) => observed.includes(secret))).toBe(false)
    expect(/"[^"\n]*(?:length|size|bytes)[^"\n]*"\s*:/iu.test(observed)).toBe(false)
  }, 150_000)
})

describe.skipIf(process.env.KV_INSTALL_LIVE_SSH !== '1')('real broker process disclosure', () => {
  it('keeps values and lengths out of broker, status, CLI and MCP output', async () => {
    const remote = process.env.KV_INSTALL_LIVE_SSH_REMOTE ?? ''
    const identity = process.env.KV_INSTALL_LIVE_SSH_IDENTITY ?? ''
    const base = process.env.KV_INSTALL_LIVE_SSH_BASE ?? ''
    if (!remote || !identity || !base) throw new Error('KV_INSTALL_LIVE_SSH_REMOTE, KV_INSTALL_LIVE_SSH_IDENTITY and KV_INSTALL_LIVE_SSH_BASE are required')
    const target = parseServerInstallDestination(`${remote}:${base}/kv-install-test-check`)
    const directory = `${base}/kv-install-test-${randomBytes(12).toString('hex')}`
    const sshArgs = liveSshOptions(identity, remote)
    execFileSync(ssh, [...sshArgs, `mkdir -m 700 '${directory}'`])
    const port = await freePort()
    const token = randomBytes(32).toString('base64url')
    const env = { ...process.env, ...isolatedBrokerEnv, KV_BROKER_TOKEN: token, KV_BROKER_PORT: String(port), KV_SERVER_INSTALL_IDENTITIES: JSON.stringify({ [target.host]: identity, '192.0.2.1': identity }), KV_SERVER_INSTALL_SSH_TIMEOUT_MS: '3000', KV_SERVER_INSTALL_REQUEST_TTL_MS: '7000' }
    const config = loadConfig(env)
    const broker = spawn(process.execPath, [join(import.meta.dirname, '..', 'dist', 'daemon.js')], { env, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true })
    let output = ''
    broker.stdout.on('data', (chunk: Buffer) => { output += chunk.toString('utf8') })
    broker.stderr.on('data', (chunk: Buffer) => { output += chunk.toString('utf8') })
    const secrets: string[] = []
    const snapshots: string[] = []
    let client: Client | undefined
    try {
      const deadline = Date.now() + 15_000
      let ready = false
      while (Date.now() < deadline && !ready) {
        try { ready = (await fetch(`http://127.0.0.1:${port}/v1/health`)).ok } catch { await new Promise((resolve) => setTimeout(resolve, 100)) }
      }
      expect(ready).toBe(true)
      const call = async (path: string, body?: unknown) => {
        const response = await authenticatedBrokerCall(config, path, body === undefined ? 'GET' : 'POST', body === undefined ? '' : JSON.stringify(body))
        return { status: response.status, body: (response.bodyText ? JSON.parse(response.bodyText) : {}) as Record<string, any> }
      }
      const cli = (args: string[]) => {
        const result = spawnSync(process.execPath, [join(import.meta.dirname, '..', 'dist', 'cli.js'), ...args], { env, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true })
        if (result.error) throw result.error
        return `${result.stdout}${result.stderr}`
      }
      snapshots.push(cli(['credential', 'install', '--dest', 'invalid']))
      expect(snapshots.at(-1)).toContain('DEST_INVALID')
      const transport = new StdioClientTransport({ command: process.execPath, args: [join(import.meta.dirname, '..', 'dist', 'mcp-proxy.js')], env: Object.fromEntries(Object.entries(env).filter((entry): entry is [string, string] => typeof entry[1] === 'string')), stderr: 'pipe' })
      transport.stderr?.on('data', (chunk: Buffer) => { output += chunk.toString('utf8') })
      client = new Client({ name: 'disclosure-check', version: '1' })
      await client.connect(transport)
      const run = async (dest: string, deliveredDest: string, expected: string) => {
        const started = await call('/v1/local-mcp/request-install', { dest, operationKey: randomUUID() })
        expect(started.body.error ?? started.status).toBe(200)
        const pending = await call('/v1/apps/pending')
        const handoff = (pending.body.handoffs as Array<{ handoffId: string; requestId: string }>).find((item) => item.handoffId === started.body.requestHandle)!
        const approved = await call(`/v1/apps/code-rei-server-install/handoff/${handoff.handoffId}/result`, { status: 'approve', deliveryProtocol: 2 })
        expect(approved.status).toBe(200)
        const secret = randomBytes(32).toString('hex')
        secrets.push(secret)
        const delivered = await sendDelivery(approved.body as { deliverUrl: string; deliverKeyB64: string }, handoff, deliveredDest, secret)
        const report = delivered.status === 200 ? { status: 'delivered', executionToken: approved.body.executionToken } : { status: 'failed', executionToken: approved.body.executionToken, errorCode: 'INTERNAL_ERROR' }
        expect((await call(`/v1/apps/code-rei-server-install/handoff/${handoff.handoffId}/result`, report)).status).toBe(204)
        const status = await call('/v1/local-mcp/request-status', { requestHandle: handoff.handoffId })
        expect(status.body.resultCode).toBe(expected)
        snapshots.push(JSON.stringify(status.body), cli(['status', handoff.handoffId]), JSON.stringify(await client!.callTool({ name: 'credentials.request_status', arguments: { requestHandle: handoff.handoffId } })))
      }
      await run(`${remote}:${directory}/secret`, `${remote}:${directory}/secret`, 'INSTALLED')
      await run(`${remote}:${directory}/conflict`, `${remote}:${directory}/other`, 'CONFLICT')
      await run(`${remote}:${directory}/missing/secret`, `${remote}:${directory}/missing/secret`, 'REMOTE_DIR_MISSING')
      await run('user@192.0.2.1:/tmp/secret', 'user@192.0.2.1:/tmp/secret', 'SSH_TIMEOUT_RESULT_UNKNOWN')
      const expiredDest = `${remote}:${directory}/expired`
      const expired = await call('/v1/local-mcp/request-install', { dest: expiredDest, operationKey: randomUUID() })
      const pending = await call('/v1/apps/pending')
      const expiredHandoff = (pending.body.handoffs as Array<{ handoffId: string; requestId: string }>).find((item) => item.handoffId === expired.body.requestHandle)!
      const approval = await call(`/v1/apps/code-rei-server-install/handoff/${expiredHandoff.handoffId}/result`, { status: 'approve', deliveryProtocol: 2 })
      expect(approval.status).toBe(200)
      const expiredSecret = randomBytes(32).toString('hex')
      secrets.push(expiredSecret)
      await new Promise((resolve) => setTimeout(resolve, 7200))
      expect((await sendDelivery(approval.body as { deliverUrl: string; deliverKeyB64: string }, expiredHandoff, expiredDest, expiredSecret)).status).toBe(409)
      const status = await call('/v1/local-mcp/request-status', { requestHandle: expired.body.requestHandle })
      expect(status.body.resultCode).toBe('EXPIRED')
      snapshots.push(JSON.stringify(status.body), cli(['status', expired.body.requestHandle]), JSON.stringify(await client.callTool({ name: 'credentials.request_status', arguments: { requestHandle: expired.body.requestHandle } })))
      expect(snapshots.some((text) => /"[^"\n]*length[^"\n]*"\s*:/iu.test(text))).toBe(false)
    } finally {
      await client?.close()
      broker.kill()
      await new Promise<void>((resolve) => { if (broker.exitCode !== null) resolve(); else broker.once('exit', () => resolve()) })
      execFileSync(ssh, [...sshArgs, `rm -rf -- '${directory}'`])
    }
    expect(secrets.some((secret) => `${output}${snapshots.join('')}`.includes(secret))).toBe(false)
  }, 150_000)
})

async function approvedDelivery(broker: BrokerHarness, coordinator: ServerInstallCoordinator, dest: string) {
  const started = await coordinator.requestInstall(dest, null, randomUUID())
  const pending = await broker.call('extension', 'GET', '/v1/apps/pending')
  const list = (pending.body as { handoffs: Array<{ handoffId: string; requestId: string }> }).handoffs
  const handoff = list.find((item) => item.handoffId === started.requestHandle)!
  const approved = await broker.call('extension', 'POST', `/v1/apps/code-rei-server-install/handoff/${handoff.handoffId}/result`, { status: 'approve', deliveryProtocol: 2 })
  expect(approved.status).toBe(200)
  const delivery = approved.body as { deliverUrl: string; deliverKeyB64: string }
  return { handoff, delivery, started }
}

async function sendDelivery(delivery: { deliverUrl: string; deliverKeyB64: string }, handoff: { handoffId: string; requestId: string }, dest: string, value: string, options?: { timestamp?: number; signingKey?: Buffer; headerHandoff?: string; hostKey?: string | null }) {
  const hostPublicKey = options?.hostKey === undefined
    ? process.env.KV_INSTALL_LIVE_SSH_HOST_KEY ?? fixtureHostKey() : options.hostKey
  const target = hostPublicKey === null ? { dest } : { dest, hostKeyVersion: 1, hostPublicKey }
  const body = JSON.stringify({ requestId: handoff.requestId, handoffId: handoff.handoffId, purpose: 'server_secret_install', target, secret: { value } })
  const headerHandoff = options?.headerHandoff ?? handoff.handoffId
  const key = options?.signingKey ?? Buffer.from(delivery.deliverKeyB64, 'base64url')
  const binding = { ...handoff, handoffId: headerHandoff, appId: 'code-rei-server-install' }
  const envelope = sealDelivery(key, binding, Buffer.from(body), options?.timestamp ?? Date.now())
  const result = await fetch(delivery.deliverUrl, { method: 'POST', headers: {
    'content-type': 'application/json', 'x-kv-app': binding.appId, 'x-kv-handoff': headerHandoff, 'x-kv-request': handoff.requestId, 'x-kv-delivery-protocol': '2',
  }, body: JSON.stringify(envelope) })
  if (result.ok) expect(verifyReceipt(key, binding, envelope, await result.clone().json())).toBe(true)
  return result
}

async function startHandoffResponseDropProxy(port: number, listenPort: number, mode: 'drop' | 'unavailable', token: Buffer): Promise<{ port: number; rejectedRequestId: () => string | null; close: () => Promise<void> }> {
  const sockets = new Set<Socket>()
  let dropped = false
  let rejectedRequestId: string | null = null
  const server: Server = createServer((client) => {
    const upstream = connect(port, '127.0.0.1')
    sockets.add(client)
    sockets.add(upstream)
    client.on('close', () => { sockets.delete(client); upstream.destroy() })
    upstream.on('close', () => { sockets.delete(upstream); client.destroy() })
    client.on('error', () => upstream.destroy())
    upstream.on('error', () => client.destroy())
    let pending = Buffer.alloc(0)
    let remaining = 0
    let dropResponse = false
    client.on('data', (chunk: Buffer) => {
      pending = Buffer.concat([pending, chunk])
      while (pending.length) {
        if (remaining) {
          const size = Math.min(remaining, pending.length)
          upstream.write(pending.subarray(0, size))
          pending = pending.subarray(size)
          remaining -= size
          continue
        }
        const end = pending.indexOf('\r\n\r\n')
        if (end < 0) break
        const header = pending.subarray(0, end + 4).toString('latin1')
        const length = Number(/\r\ncontent-length:\s*(\d+)/iu.exec(header)?.[1] ?? 0)
        const isHandoff = header.startsWith('POST /v1/apps/code-rei-server-install/handoff HTTP/1.1\r\n')
        if (!dropped && isHandoff && mode === 'unavailable') {
          if (pending.length < end + 4 + length) break
          const payload = JSON.parse(pending.subarray(end + 4, end + 4 + length).toString('utf8')) as { requestId: string }
          rejectedRequestId = payload.requestId
          const field = (name: string) => new RegExp(`\\r\\n${name}:\\s*([^\\r\\n]+)`, 'iu').exec(header)?.[1] ?? ''
          const challenge: BrokerChallenge = { version: 1, clientKind: 'local', bootId: field('x-kv-boot-id'), challengeNonce: field('x-kv-challenge'), clientNonce: field('x-kv-client-nonce'), expiresAt: Number(field('x-kv-expires-at')) }
          const body = '{"error":"BROKER_UNAVAILABLE"}'
          const signature = responseProof(token, challenge, 503, bodySha256(Buffer.from(body)))
          dropped = true
          client.end(`HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nX-KV-Response-Proof: ${signature}\r\nConnection: close\r\n\r\n${body}`, () => upstream.destroy())
          return
        }
        if (!dropped && isHandoff && mode === 'drop') { dropped = true; dropResponse = true }
        upstream.write(pending.subarray(0, end + 4))
        pending = pending.subarray(end + 4)
        remaining = length
      }
    })
    upstream.on('data', (chunk: Buffer) => {
      if (dropResponse) { client.destroy(); upstream.destroy(); return }
      client.write(chunk)
    })
  })
  await new Promise<void>((resolve) => server.listen(listenPort, '127.0.0.1', resolve))
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('PROXY_ADDRESS_UNAVAILABLE')
  return { port: address.port, rejectedRequestId: () => rejectedRequestId, close: () => new Promise<void>((resolve) => { for (const socket of sockets) socket.destroy(); server.close(() => resolve()) }) }
}

describe('real receiver and broker', () => {
  let broker: BrokerHarness
  let coordinator: ServerInstallCoordinator
  let proxy: Awaited<ReturnType<typeof startHandoffResponseDropProxy>> | undefined
  beforeEach(async () => {
    broker = await startBroker(randomBytes(32).toString('base64url'), `chrome-extension://${'e'.repeat(32)}`)
    coordinator = new ServerInstallCoordinator(broker.config)
  })
  afterEach(async () => { await coordinator.close(); if (proxy) await proxy.close(); proxy = undefined; await broker.close() })

  async function dropNextHandoffResponse(mode: 'drop' | 'unavailable' = 'drop'): Promise<void> {
    await coordinator.close()
    const actualPort = await freePort()
    await new Promise<void>((resolve, reject) => broker.server.close((error) => error ? reject(error) : resolve()))
    await new Promise<void>((resolve) => broker.server.listen(actualPort, '127.0.0.1', resolve))
    proxy = await startHandoffResponseDropProxy(actualPort, broker.port, mode, broker.config.token)
    coordinator = new ServerInstallCoordinator({ ...broker.config, port: proxy.port })
  }

  it('does not expose the test-only handoff response switch in production source', () => {
    const switchName = ['discard', 'Handoff', 'Response', 'Once'].join('')
    for (const file of ['../src/config.ts', '../src/server-install.ts']) {
      expect(readFileSync(new URL(file, import.meta.url), 'utf8').includes(switchName)).toBe(false)
    }
  })

  it('binds retries and pending metadata to the authenticated requester and destination', async () => {
    const operationKey = randomUUID()
    const dest = 'user@host:/fixture'
    const requester = { appId: 'key-vault-cli', identity: { path: 'C:/Key-Vault/kv.exe', sha256: 'a'.repeat(64) } }
    const initial = await coordinator.requestInstall(dest, null, operationKey, requester)
    expect(await coordinator.requestInstall(dest, null, operationKey, requester)).toEqual(initial)
    expect(() => coordinator.requestInstall(dest, null, operationKey, { ...requester, appId: 'code-rei-adapter-host' })).toThrow('CONFLICT')
    const pending = broker.store.pendingHandoffs().find(handoff => handoff.handoffId === initial.requestHandle)!
    expect(coordinator.requesterForHandoff(pending)).toEqual(requester)
    expect(coordinator.requesterForHandoff({ ...pending, target: { dest: 'user@host:/elsewhere' } })).toBeNull()
    expect(coordinator.requestStatus(initial.requestHandle, 'code-rei-adapter-host')).toBeNull()
    expect(coordinator.requestStatus(initial.requestHandle, 'key-vault-cli')).toEqual(initial)
    expect(coordinator.matchesReceiver(initial.requestHandle, { deliverUrl: 'http://127.0.0.1:9/v1/keyvault/deliver' })).toBe(false)
  })

  it('retries an operation after the broker rejects its handoff', async () => {
    const operationKey = randomUUID()
    broker.config.serverInstall = { identities: {}, requestTtlMs: -1000 }
    await expect(coordinator.requestInstall('user@host:/a', null, operationKey)).rejects.toThrow('BROKER_UNAVAILABLE')
    broker.config.serverInstall.requestTtlMs = 30_000
    const result = await coordinator.requestInstall('user@host:/a', null, operationKey)
    expect(result.requestHandle).toMatch(/^[A-Za-z0-9_-]{43}$/u)
  })

  it('retries the same request after an authenticated handoff 503', async () => {
    const operationKey = randomUUID()
    const dest = 'user@host:/a'
    broker.config.serverInstall = { identities: {} }
    await dropNextHandoffResponse('unavailable')
    await expect(coordinator.requestInstall(dest, null, operationKey)).rejects.toThrow('BROKER_UNAVAILABLE')
    const rejectedRequestId = proxy!.rejectedRequestId()
    expect(rejectedRequestId).toMatch(/^[0-9a-f-]{36}$/u)
    const started = await coordinator.requestInstall(dest, null, operationKey)
    const pending = await broker.call('extension', 'GET', '/v1/apps/pending')
    const handoffs = (pending.body as { handoffs: Array<{ handoffId: string; requestId: string }> }).handoffs
    expect(handoffs).toHaveLength(1)
    expect(handoffs[0]).toEqual(expect.objectContaining({ handoffId: started.requestHandle, requestId: rejectedRequestId }))
    const handoff = handoffs[0]!
    const approved = await broker.call('extension', 'POST', `/v1/apps/code-rei-server-install/handoff/${handoff.handoffId}/result`, { status: 'approve', deliveryProtocol: 2 })
    expect(approved.status).toBe(200)
    const delivery = approved.body as { deliverUrl: string; deliverKeyB64: string }
    const value = randomBytes(31).toString('hex')
    let processed = 0
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const before = coordinator.requestStatus(started.requestHandle)?.status
      expect((await sendDelivery(delivery, handoff, dest, value)).status).toBe(409)
      const after = coordinator.requestStatus(started.requestHandle)
      if (before === 'PENDING_LOCAL_APPROVAL' && after?.status === 'FAILED') processed += 1
      expect(after?.resultCode).toBe('SSH_IDENTITY_NOT_CONFIGURED')
    }
    expect(processed).toBe(1)
  }, 15_000)

  it('renews the deadline when retrying a rejected handoff after request expiry', async () => {
    const operationKey = randomUUID()
    const destination = 'user@host:/a'
    broker.config.serverInstall = { identities: {}, requestTtlMs: 1500 }
    await dropNextHandoffResponse('unavailable')
    await expect(coordinator.requestInstall(destination, null, operationKey)).rejects.toThrow('BROKER_UNAVAILABLE')
    const requestId = proxy!.rejectedRequestId()
    const operations = (coordinator as unknown as { operations: Map<string, { item: { expiresAt: number; retainUntil: number } }> }).operations
    const item = operations.get(operationKey)!.item
    await new Promise((resolve) => setTimeout(resolve, Math.max(0, item.expiresAt - Date.now()) + 20))
    expect(Date.now()).toBeLessThan(item.retainUntil)
    const started = await coordinator.requestInstall(destination, null, operationKey)
    const pending = await broker.call('extension', 'GET', '/v1/apps/pending')
    const handoffs = (pending.body as { handoffs: Array<{ requestId: string; handoffId: string }> }).handoffs
    expect(handoffs).toHaveLength(1)
    expect(handoffs[0]).toEqual(expect.objectContaining({ requestId, handoffId: started.requestHandle }))
  }, 15_000)

  it('rejects a signed delivery after its expiry', async () => {
    broker.config.serverInstall = { identities: {}, requestTtlMs: 500 }
    const dest = 'user@host:/a'
    const { handoff, delivery, started } = await approvedDelivery(broker, coordinator, dest)
    await new Promise((resolve) => setTimeout(resolve, 600))
    expect((await sendDelivery(delivery, handoff, dest, randomBytes(31).toString('hex'))).status).toBe(409)
    expect(coordinator.requestStatus(started.requestHandle)?.resultCode).toBe('EXPIRED')
  })

  it('clears completed and expired request records', async () => {
    broker.config.serverInstall = { identities: {}, requestTtlMs: 300 }
    const first = await approvedDelivery(broker, coordinator, 'user@host:/a')
    await sendDelivery(first.delivery, first.handoff, 'user@host:/a', randomBytes(31).toString('hex'))
    await coordinator.requestInstall('user@host:/b', null, randomUUID())
    await new Promise((resolve) => setTimeout(resolve, 750))
    const records = coordinator as unknown as { requests: Map<string, unknown>; operations: Map<string, unknown>; handles: Map<string, unknown> }
    expect(records.requests.size).toBe(0)
    expect(records.operations.size).toBe(0)
    expect(records.handles.size).toBe(0)
  })

  it('retains expired status until the record retention deadline', async () => {
    broker.config.serverInstall = { identities: {}, requestTtlMs: 200 }
    const started = await coordinator.requestInstall('user@host:/retention', null, randomUUID())
    await new Promise((resolve) => setTimeout(resolve, 230))
    expect(coordinator.requestStatus(started.requestHandle)?.resultCode).toBe('EXPIRED')
    await new Promise((resolve) => setTimeout(resolve, 250))
    const records = coordinator as unknown as { requests: Map<string, unknown>; operations: Map<string, unknown>; handles: Map<string, unknown> }
    expect(records.requests.size).toBe(0)
    expect(records.operations.size).toBe(0)
    expect(records.handles.size).toBe(0)
    expect(coordinator.requestStatus(started.requestHandle)).toBeNull()
  })

  it('releases operation records after handoff expiry', async () => {
    const requestTtlMs = 200
    const retentionPeriods = 2
    const timerMarginMs = 100
    broker.config.serverInstall = { identities: {}, requestTtlMs }
    await coordinator.requestInstall('user@host.example:/tmp/key', null, randomUUID())
    await new Promise((resolve) => setTimeout(resolve, requestTtlMs * retentionPeriods + timerMarginMs))
    expect((coordinator as unknown as { operations: Map<string, unknown> }).operations.size).toBe(0)
  })

  it('retains a rejected operation without accumulating request records', async () => {
    const requestTtlMs = 200
    const retentionPeriods = 2
    const timerMarginMs = 100
    broker.config.serverInstall = { identities: {}, requestTtlMs }
    const operationKey = randomUUID()
    for (let attempt = 0; attempt < 4; attempt += 1) {
      await expect(coordinator.requestInstall('user@host:/a', 'a'.repeat(513), operationKey)).rejects.toThrow('BROKER_UNAVAILABLE')
    }
    const records = coordinator as unknown as { requests: Map<string, unknown>; operations: Map<string, unknown> }
    expect(records.requests.size).toBe(1)
    expect(records.operations.size).toBe(1)
    await new Promise((resolve) => setTimeout(resolve, requestTtlMs * retentionPeriods + timerMarginMs))
    expect(records.operations.size).toBe(0)
  })

  it('recovers a handoff after its response is lost', async () => {
    const operationKey = randomUUID()
    broker.config.serverInstall = { identities: {} }
    await dropNextHandoffResponse()
    await expect(coordinator.requestInstall('user@host:/a', null, operationKey)).rejects.toThrow('fetch failed')
    const before = await broker.call('extension', 'GET', '/v1/apps/pending')
    const handoffs = (before.body as { handoffs: Array<{ requestId: string; handoffId: string }> }).handoffs
    expect(handoffs).toHaveLength(1)
    const retried = await coordinator.requestInstall('user@host:/a', null, operationKey)
    expect(retried.requestHandle).toBe(handoffs[0]!.handoffId)
    const after = await broker.call('extension', 'GET', '/v1/apps/pending')
    expect((after.body as { handoffs: unknown[] }).handoffs).toHaveLength(1)
    const handoff = handoffs[0]!
    const approved = await broker.call('extension', 'POST', `/v1/apps/code-rei-server-install/handoff/${handoff.handoffId}/result`, { status: 'approve', deliveryProtocol: 2 })
    expect(approved.status).toBe(200)
    const delivery = approved.body as { deliverUrl: string; deliverKeyB64: string }
    const value = randomBytes(31).toString('hex')
    expect((await sendDelivery(delivery, handoff, 'user@host:/a', value)).status).toBe(409)
    expect(coordinator.requestStatus(retried.requestHandle)?.resultCode).toBe('SSH_IDENTITY_NOT_CONFIGURED')
    expect((await sendDelivery(delivery, handoff, 'user@host:/a', value)).status).toBe(409)
    expect(coordinator.requestStatus(retried.requestHandle)?.resultCode).toBe('SSH_IDENTITY_NOT_CONFIGURED')
  })

  it('does not recreate an approved handoff whose response was lost', async () => {
    const operationKey = randomUUID()
    broker.config.serverInstall = { identities: {} }
    await dropNextHandoffResponse()
    await expect(coordinator.requestInstall('user@host:/a', null, operationKey)).rejects.toThrow('fetch failed')
    const before = await broker.call('extension', 'GET', '/v1/apps/pending')
    const handoff = (before.body as { handoffs: Array<{ handoffId: string }> }).handoffs[0]!
    expect((await broker.call('extension', 'POST', `/v1/apps/code-rei-server-install/handoff/${handoff.handoffId}/result`, { status: 'approve', deliveryProtocol: 2 })).status).toBe(200)
    await expect(coordinator.requestInstall('user@host:/a', null, operationKey)).rejects.toThrow('HANDOFF_LOST')
    await expect(coordinator.requestInstall('user@host:/a', null, operationKey)).rejects.toThrow('HANDOFF_LOST')
    const after = await broker.call('extension', 'GET', '/v1/apps/pending')
    expect((after.body as { handoffs: unknown[] }).handoffs).toHaveLength(0)
    const records = coordinator as unknown as { requests: Map<string, unknown> }
    expect(records.requests.size).toBe(1)
  })

  it('retains a lost handoff failure until expiry and then starts one new handoff', async () => {
    const operationKey = randomUUID()
    broker.config.serverInstall = { identities: {}, requestTtlMs: 1000 }
    await dropNextHandoffResponse()
    await expect(coordinator.requestInstall('user@host:/a', null, operationKey)).rejects.toThrow('fetch failed')
    const pending = await broker.call('extension', 'GET', '/v1/apps/pending')
    const handoff = (pending.body as { handoffs: Array<{ handoffId: string }> }).handoffs[0]!
    expect((await broker.call('extension', 'POST', `/v1/apps/code-rei-server-install/handoff/${handoff.handoffId}/result`, { status: 'approve', deliveryProtocol: 2 })).status).toBe(200)
    await expect(coordinator.requestInstall('user@host:/a', null, operationKey)).rejects.toThrow('HANDOFF_LOST')
    await expect(coordinator.requestInstall('user@host:/a', null, operationKey)).rejects.toThrow('HANDOFF_LOST')
    await new Promise((resolve) => setTimeout(resolve, 2100))
    const restarted = await coordinator.requestInstall('user@host:/a', null, operationKey)
    expect(restarted.requestHandle).not.toBe(handoff.handoffId)
    const next = await broker.call('extension', 'GET', '/v1/apps/pending')
    expect((next.body as { handoffs: unknown[] }).handoffs).toHaveLength(1)
    expect((coordinator as unknown as { operations: Map<string, unknown> }).operations.size).toBe(1)
  }, 15_000)

  it('uses the default ssh deadline from real configuration', () => {
    expect(loadConfig({ KV_BROKER_TOKEN: randomBytes(32).toString('base64url') }).serverInstall?.sshTimeoutMs).toBe(20_000)
  })

  it('checks the real ssh timeout without live destination settings', async () => {
    const keygen = join(dirname(ssh), process.platform === 'win32' ? 'ssh-keygen.exe' : 'ssh-keygen')
    if (!existsSync(ssh)) throw new Error('SSH_EXECUTABLE_MISSING')
    if (!existsSync(keygen)) throw new Error('SSH_KEYGEN_EXECUTABLE_MISSING')
    const directory = mkdtempSync(join(tmpdir(), 'kv-ssh-timeout-'))
    const identity = join(directory, 'identity')
    try {
      execFileSync(keygen, ['-q', '-t', 'ed25519', '-N', '', '-f', identity], { stdio: 'ignore', windowsHide: true })
      broker.config.serverInstall = { identities: { '192.0.2.1': identity }, sshTimeoutMs: 1 }
      const dest = 'user@192.0.2.1:/tmp/secret'
      const { handoff, delivery, started } = await approvedDelivery(broker, coordinator, dest)
      const start = performance.now()
      expect((await sendDelivery(delivery, handoff, dest, randomBytes(31).toString('hex'))).status).toBe(409)
      const elapsed = performance.now() - start
      expect(coordinator.requestStatus(started.requestHandle)?.resultCode).toBe('SSH_TIMEOUT_RESULT_UNKNOWN')
      console.info(`SSH_TIMEOUT_RESULT_UNKNOWN elapsed: ${(elapsed / 1000).toFixed(3)} seconds`)
    } finally {
      rmSync(identity, { force: true })
      rmSync(`${identity}.pub`, { force: true })
      rmdirSync(directory)
    }
  }, 15_000)

  it('retries the same operation after registration was unavailable', async () => {
    const operationKey = randomUUID()
    const actualPort = broker.config.port
    broker.config.port = 1
    await expect(coordinator.requestInstall('user@host:/a', null, operationKey)).rejects.toThrow()
    broker.config.port = actualPort
    const retried = await coordinator.requestInstall('user@host:/a', null, operationKey)
    expect(retried.requestHandle).toMatch(/^[A-Za-z0-9_-]{43}$/u)
  })

  it('rejects invalid ciphertext, stale timestamps and different handoffs', async () => {
    const dest = 'user@host:/a'
    const { handoff, delivery, started } = await approvedDelivery(broker, coordinator, dest)
    const value = randomBytes(31).toString('hex')
    expect((await sendDelivery(delivery, handoff, dest, value, { signingKey: randomBytes(32) })).status).toBe(403)
    expect((await sendDelivery(delivery, handoff, dest, value, { timestamp: Date.now() - 31_000 })).status).toBe(403)
    expect((await sendDelivery(delivery, handoff, dest, value, { headerHandoff: randomBytes(32).toString('base64url') })).status).toBe(409)
    expect(JSON.stringify(coordinator.requestStatus(started.requestHandle)).includes(value)).toBe(false)
  })

  it('rejects missing identity without disclosing the value', async () => {
    const dest = 'user@host:/a'
    const { handoff, delivery, started } = await approvedDelivery(broker, coordinator, dest)
    const value = randomBytes(31).toString('hex')
    expect((await sendDelivery(delivery, handoff, dest, value)).status).toBe(409)
    const status = coordinator.requestStatus(started.requestHandle)
    expect(status?.resultCode).toBe('SSH_IDENTITY_NOT_CONFIGURED')
    expect(JSON.stringify(status).includes(value)).toBe(false)
  })

  it.each([null, 'invalid'])('rejects an old or invalid host-key payload (%s)', async (hostKey) => {
    const dest = 'user@host:/a'
    const { handoff, delivery, started } = await approvedDelivery(broker, coordinator, dest)
    expect((await sendDelivery(delivery, handoff, dest, randomBytes(31).toString('hex'), { hostKey })).status).toBe(409)
    expect(coordinator.requestStatus(started.requestHandle)?.resultCode).toBe('HOST_KEY_REQUIRED')
  })

  it('reports a spawn error without leaving the request executing', async () => {
    broker.config.serverInstall = { identities: { host: 'invalid\0path' } }
    const dest = 'user@host:/a'
    const { handoff, delivery, started } = await approvedDelivery(broker, coordinator, dest)
    const value = randomBytes(31).toString('hex')
    await sendDelivery(delivery, handoff, dest, value)
    const status = coordinator.requestStatus(started.requestHandle)
    expect(status).toMatchObject({ status: 'FAILED', resultCode: 'SSH_FAILED' })
    expect(JSON.stringify(status).includes(value)).toBe(false)
  })

  it('expires using actual elapsed time', async () => {
    broker.config.serverInstall = { identities: {}, requestTtlMs: 100 }
    const started = await coordinator.requestInstall('user@host:/a', null, randomUUID())
    await new Promise((resolve) => setTimeout(resolve, 150))
    expect(coordinator.requestStatus(started.requestHandle)?.resultCode).toBe('EXPIRED')
  })

  it('renews an expired application registration before the next request', async () => {
    const first = await coordinator.requestInstall('user@host:/a', null, randomUUID())
    expect(first.requestHandle).toBeTruthy()
    const registration = await broker.call('local', 'POST', '/v1/apps/register', {
      appId: 'code-rei-server-install', displayName: 'Server Install',
      deliverUrl: `http://127.0.0.1:${broker.port}/v1/health`,
      deliverKeyB64: randomBytes(32).toString('base64url'), expiresAt: Date.now() + 5_000,
    })
    expect(registration.status).toBe(200)
    await new Promise((resolve) => setTimeout(resolve, 5_100))
    const second = await coordinator.requestInstall('user@host:/b', null, randomUUID())
    expect(second.requestHandle).toMatch(/^[A-Za-z0-9_-]{43}$/u)
  }, 20_000)
})

describe.skipIf(process.env.KV_INSTALL_LIVE_SSH !== '1')('real remote installation', () => {
  let broker: BrokerHarness
  let coordinator: ServerInstallCoordinator
  let directory: string
  let remote: string
  let sshArgs: string[]
  let user: string
  beforeEach(async () => {
    remote = process.env.KV_INSTALL_LIVE_SSH_REMOTE ?? ''
    const identity = process.env.KV_INSTALL_LIVE_SSH_IDENTITY ?? ''
    const base = process.env.KV_INSTALL_LIVE_SSH_BASE ?? ''
    if (!remote || !identity || !base) throw new Error('KV_INSTALL_LIVE_SSH_REMOTE, KV_INSTALL_LIVE_SSH_IDENTITY and KV_INSTALL_LIVE_SSH_BASE are required')
    const target = parseServerInstallDestination(`${remote}:${base}/kv-install-test-check`)
    user = target.user
    directory = `${base}/kv-install-test-${randomBytes(12).toString('hex')}`
    sshArgs = liveSshOptions(identity, remote)
    execFileSync(ssh, [...sshArgs, `mkdir -m 700 '${directory}'`])
    broker = await startBroker(randomBytes(32).toString('base64url'), `chrome-extension://${'e'.repeat(32)}`)
    broker.config.serverInstall = { identities: { [target.host]: identity } }
    coordinator = new ServerInstallCoordinator(broker.config)
  })
  afterEach(async () => {
    try { if (coordinator) await coordinator.close(); if (broker) await broker.close() }
    finally { if (directory) execFileSync(ssh, [...sshArgs, `rm -rf -- '${directory}'`]) }
  })
  it('installs a generated value with owner-only permissions', async () => {
    const dest = `${remote}:${directory}/secret`
    const { handoff, delivery, started } = await approvedDelivery(broker, coordinator, dest)
    const value = randomBytes(31).toString('hex')
    expect((await sendDelivery(delivery, handoff, dest, value)).status).toBe(200)
    expect(coordinator.requestStatus(started.requestHandle)?.resultCode).toBe('INSTALLED')
    const metadata = execFileSync(ssh, [...sshArgs, `stat -c '%a %U' '${directory}/secret'`], { encoding: 'utf8' }).trim()
    expect(metadata).toBe(`600 ${user}`)
    execFileSync(ssh, [...sshArgs, `cmp -s /dev/stdin '${directory}/secret'`], { input: value, stdio: ['pipe', 'ignore', 'ignore'] })
    expect(JSON.stringify(coordinator.requestStatus(started.requestHandle)).includes(value)).toBe(false)
  }, 30_000)

  it('reads a real hashed known-hosts entry only when migrating an authenticated handoff', async () => {
    const profile = join(isolatedBrokerState, 'migration-profile')
    const homeVariable = process.platform === 'win32' ? 'USERPROFILE' : 'HOME'
    const previousHome = process.env[homeVariable]
    const { host } = parseServerInstallDestination(`${remote}:${directory}/migrate`)
    const publicKey = process.env.KV_INSTALL_LIVE_SSH_HOST_KEY
    const parsed = parseSshHostKey(publicKey)
    expect(parsed).not.toBeNull()
    const knownHosts = join(profile, '.ssh', 'known_hosts')
    try {
      process.env[homeVariable] = profile
      mkdirSync(dirname(knownHosts), { recursive: true })
      writeFileSync(knownHosts, `${host} ${publicKey}\n`)
      execFileSync(systemOpenSsh('ssh-keygen'), ['-H', '-f', knownHosts], { stdio: 'ignore', windowsHide: true })
      const dest = `${remote}:${directory}/migrate`
      const started = await broker.call('local', 'POST', '/v1/local-mcp/request-install', { dest, operationKey: randomUUID() })
      expect(started.status).toBe(200)
      const { requestHandle } = started.body as { requestHandle: string }
      const path = `/v1/server-install/${requestHandle}/host-keys`
      expect((await broker.call('extension', 'GET', path, undefined, { omitOrigin: true })).status).toBe(401)
      expect((await broker.call('local', 'GET', `${path}?host=example.test`)).status).toBe(400)
      const migration = await broker.call('local', 'GET', `${path}?migration=1`)
      expect(migration.status).toBe(200)
      expect(migration.body).toEqual({ observed: expect.arrayContaining([parsed]), known: [parsed] })
      const fixed = await broker.call('local', 'GET', path)
      expect(fixed.body).toEqual({ observed: expect.arrayContaining([parsed]), known: [] })
      const handoff = broker.store.pendingHandoffs().find(item => item.handoffId === requestHandle)!
      const approval = await broker.call('local', 'POST', `/v1/apps/code-rei-server-install/handoff/${requestHandle}/result`, {
        status: 'approve', deliveryProtocol: 2,
      })
      expect(approval.status).toBe(200)
      expect((await sendDelivery(approval.body as { deliverUrl: string; deliverKeyB64: string }, handoff, dest,
        randomBytes(31).toString('hex'), { hostKey: fixtureHostKey() })).status).toBe(409)
      const result = await broker.call('local', 'GET', `/v1/server-install/${requestHandle}/result`)
      expect(result.body).toEqual({ code: 'HOST_KEY_CHANGED' })
      execFileSync(ssh, [...sshArgs, `test ! -e '${directory}/migrate'`])
    } finally {
      if (previousHome === undefined) delete process.env[homeVariable]
      else process.env[homeVariable] = previousHome
    }
  }, 30_000)

  it('stops on a changed host key', async () => {
    const dest = `${remote}:${directory}/changed`
    const { handoff, delivery, started } = await approvedDelivery(broker, coordinator, dest)
    expect((await sendDelivery(delivery, handoff, dest, randomBytes(31).toString('hex'), { hostKey: fixtureHostKey() })).status).toBe(409)
    expect(coordinator.requestStatus(started.requestHandle)?.resultCode).toBe('HOST_KEY_CHANGED')
    execFileSync(ssh, [...sshArgs, `test ! -e '${directory}/changed'`])
  }, 30_000)

  it('distinguishes client authentication failure from a host key change', async () => {
    fixtureHostKey()
    const dest = `${remote}:${directory}/bad-authentication`
    const { host } = parseServerInstallDestination(dest)
    broker.config.serverInstall!.identities[host] = join(isolatedBrokerState, 'test-host-key')
    const { handoff, delivery, started } = await approvedDelivery(broker, coordinator, dest)
    expect((await sendDelivery(delivery, handoff, dest, randomBytes(31).toString('hex'))).status).toBe(409)
    expect(coordinator.requestStatus(started.requestHandle)?.resultCode).toBe('SSH_AUTH_FAILED')
    execFileSync(ssh, [...sshArgs, `test ! -e '${directory}/bad-authentication'`])
  }, 30_000)
  it('does not write for a destination conflict and reports missing parent', async () => {
    const dest = `${remote}:${directory}/secret`
    const first = await approvedDelivery(broker, coordinator, dest)
    expect((await sendDelivery(first.delivery, first.handoff, `${remote}:${directory}/other`, randomBytes(31).toString('hex'))).status).toBe(409)
    expect(coordinator.requestStatus(first.started.requestHandle)?.resultCode).toBe('CONFLICT')
    execFileSync(ssh, [...sshArgs, `test ! -e '${directory}/secret' && test ! -e '${directory}/other'`])
    const missing = `${remote}:${directory}/missing/secret`
    const second = await approvedDelivery(broker, coordinator, missing)
    expect((await sendDelivery(second.delivery, second.handoff, missing, randomBytes(31).toString('hex'))).status).toBe(409)
    expect(coordinator.requestStatus(second.started.requestHandle)?.resultCode).toBe('REMOTE_DIR_MISSING')
  }, 30_000)
  it('reports an unwritable remote directory', async () => {
    execFileSync(ssh, [...sshArgs, `mkdir -m 500 '${directory}/readonly'`])
    const dest = `${remote}:${directory}/readonly/secret`
    const { handoff, delivery, started } = await approvedDelivery(broker, coordinator, dest)
    expect((await sendDelivery(delivery, handoff, dest, randomBytes(31).toString('hex'))).status).toBe(409)
    expect(coordinator.requestStatus(started.requestHandle)?.resultCode).toBe('REMOTE_WRITE_FAILED')
  }, 30_000)
  it('reports unreachable ssh hosts', async () => {
    broker.config.serverInstall!.identities['192.0.2.1'] = process.env.KV_INSTALL_LIVE_SSH_IDENTITY!
    const dest = 'user@192.0.2.1:/tmp/secret'
    const { handoff, delivery, started } = await approvedDelivery(broker, coordinator, dest)
    expect((await sendDelivery(delivery, handoff, dest, randomBytes(31).toString('hex'))).status).toBe(409)
    expect(coordinator.requestStatus(started.requestHandle)?.resultCode).toBe('SSH_UNREACHABLE')
  }, 30_000)
})

describe('server secret handoff', () => {
  let broker: BrokerHarness

  beforeEach(async () => {
    broker = await startBroker(randomBytes(32).toString('base64url'), `chrome-extension://${'e'.repeat(32)}`)
    const registration = await broker.call('local', 'POST', '/v1/apps/register', {
      appId: 'code-rei-server-install', displayName: 'Server Install',
      deliverUrl: `http://127.0.0.1:${broker.port}/v1/health`,
      deliverKeyB64: randomBytes(32).toString('base64url'), expiresAt: Date.now() + 60_000,
    })
    expect(registration.status).toBe(200)
  })

  afterEach(async () => { await broker.close() })

  it('labels a managed install from the common client for manual approval', async () => {
    const result = await broker.call('local', 'POST', '/v1/local-mcp/request-install', {
      dest: 'fixture-user@fixture-host:/tmp/fixture-key', operationKey: randomUUID(),
    })
    expect(result.status).toBe(200)
    const { requestHandle } = result.body as { requestHandle: string }
    const pending = await broker.call('extension', 'GET', '/v1/apps/pending')
    expect(pending.body).toMatchObject({ handoffs: [expect.objectContaining({
      handoffId: requestHandle, installRequester: expect.objectContaining({ appId: null }),
    })] })
  })

  it('accepts an install handoff and exposes its normalized destination', async () => {
    const result = await broker.call('local', 'POST', '/v1/apps/code-rei-server-install/handoff', {
      requestId: randomUUID(), purpose: 'server_secret_install', match: { profileHint: '' },
      target: { dest: 'ａｂｃ@192.0.2.10:/tmp/x' }, expiresAt: Date.now() + 30_000,
    })
    expect(result.status).toBe(202)
    const pending = await broker.call('extension', 'GET', '/v1/apps/pending')
    expect(pending.body).toMatchObject({ handoffs: [{ purpose: 'server_secret_install', target: { dest: 'abc@192.0.2.10:/tmp/x' } }] })
    const { handoffs } = pending.body as { handoffs: object[] }
    expect(handoffs[0]).not.toHaveProperty('installRequester')
  })

  it('rejects a destination on a different purpose', async () => {
    const result = await broker.call('local', 'POST', '/v1/apps/code-rei-server-install/handoff', {
      requestId: randomUUID(), purpose: 'site_login', match: { email: '', hosts: ['example.com'] },
      target: { dest: 'user@host:/a' }, expiresAt: Date.now() + 30_000,
    })
    expect(result.status).toBe(400)
  })

  it('rejects duplicate handoffs with the same request ID', async () => {
    const request = { requestId: randomUUID(), purpose: 'server_secret_install', match: { profileHint: '' }, target: { dest: 'user@host:/a' }, expiresAt: Date.now() + 30_000 }
    const first = await broker.call('local', 'POST', '/v1/apps/code-rei-server-install/handoff', request)
    const second = await broker.call('local', 'POST', '/v1/apps/code-rei-server-install/handoff', request)
    expect(first.status).toBe(202)
    expect(second.status).toBe(409)
    expect(second.body).toEqual({ error: 'DUPLICATE_REQUEST_ID' })
    const pending = await broker.call('extension', 'GET', '/v1/apps/pending')
    expect((pending.body as { handoffs: Array<{ requestId: string }> }).handoffs.filter((item) => item.requestId === request.requestId)).toHaveLength(1)
  })
})
