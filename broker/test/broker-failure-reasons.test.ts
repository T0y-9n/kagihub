import { execFile } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtemp, rm } from 'node:fs/promises'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, test } from 'vitest'
import { authenticatedBrokerCall } from '../src/challenge-client.js'
import { describeFailure } from '../src/failure-line.js'
import { createHttpBridge, listenHttpBridge } from '../src/http-bridge.js'
import { RemoteBrokerOperations } from '../src/remote-operations.js'
import { BrokerStore } from '../src/store.js'
import { freePort, startBroker } from './handoff-harness.js'

const root = join(import.meta.dirname, '..', '..')
const origin = `chrome-extension://${'a'.repeat(32)}`

async function runDaemon(env: Record<string, string>): Promise<string> {
  const workspace = await mkdtemp(join(tmpdir(), 'kv-daemon-failure-'))
  try {
    return await new Promise(resolve => execFile(process.execPath, ['--import', 'tsx', join(root, 'broker', 'src', 'daemon.ts')], {
      cwd: root, windowsHide: true, timeout: 40_000, env: { ...process.env, KV_BROKER_TOKEN: randomBytes(32).toString('base64url'),
        KV_BROKER_EXTENSION_ORIGIN: origin, KV_BROKER_PAIRING_PATH: join(workspace, 'pairings.json'),
        KV_BROKER_SIGNING_STATE_PATH: join(workspace, 'signing'), ...env },
    }, (_error, _stdout, stderr) => resolve(stderr)))
  } finally { await rm(workspace, { recursive: true, force: true }) }
}

test('a daemon that cannot start says why', async () => {
  const taken = createServer()
  await new Promise<void>(resolve => taken.listen(0, '127.0.0.1', resolve))
  try {
    expect(await runDaemon({ KV_BROKER_PORT: String((taken.address() as AddressInfo).port) })).toMatch(/could not start.*EADDRINUSE/u)
  } finally { await new Promise<void>(resolve => { taken.close(() => resolve()) }) }
  expect(await runDaemon({ KV_BROKER_PORT: 'abc' })).toContain('configuration is invalid: KV_BROKER_PORT must be')
}, 90_000)

test('the tools tell a stopped broker from a refused key', async () => {
  const stopped = new RemoteBrokerOperations({ port: await freePort(), token: randomBytes(32), extensionOrigin: origin })
  await expect(stopped.candidatesForActiveTab()).rejects.toMatchObject({ code: 'BROKER_UNREACHABLE' })
  await expect(stopped.requestStatus('A'.repeat(43))).rejects.toMatchObject({ code: 'BROKER_UNREACHABLE' })
  const broker = await startBroker(randomBytes(32).toString('base64url'), origin)
  try {
    const other = new RemoteBrokerOperations({ port: broker.port, token: randomBytes(32), extensionOrigin: origin })
    await expect(other.candidatesForActiveTab()).rejects.toMatchObject({ code: 'BROKER_UNAUTHORIZED' })
  } finally { await broker.close() }
})

test('a failure line names the kind and the place, never the message', () => {
  let line = ''
  try { JSON.parse('{"password":"typed-by-the-test"') } catch (error) { line = describeFailure(error) }
  expect(line).toMatch(/^SyntaxError at broker-failure-reasons\.test\.ts:\d+$/u)
  expect(line).not.toContain('typed-by-the-test')
})

test('a full request queue answers 429 and not 404', async () => {
  const broker = await startBroker(randomBytes(32).toString('base64url'), origin)
  try {
    expect((await broker.call('local', 'POST', '/v1/apps/register', { appId: 'mail-thunder', displayName: 'Mail-Thunder',
      deliverUrl: 'http://127.0.0.1:5000/v1/keyvault/deliver', deliverKeyB64: randomBytes(32).toString('base64url'), expiresAt: Date.now() + 600_000 })).status).toBeLessThan(300)
    const ask = () => broker.call('local', 'POST', '/v1/apps/mail-thunder/handoff', { requestId: randomUUID(), purpose: 'mail_account',
      match: { email: 'a@b.test', hosts: ['b.test'] }, expiresAt: Date.now() + 60_000 })
    for (let index = 0; index < 3; index += 1) expect((await ask()).status).toBeLessThan(300)
    expect(await ask()).toEqual({ status: 429, body: { error: 'REQUEST_QUEUE_FULL' } })
  } finally { await broker.close() }
}, 30_000)

test('an unknown handle answers 400 and not 404', async () => {
  const broker = await startBroker(randomBytes(32).toString('base64url'), origin)
  try {
    expect(await broker.call('local', 'POST', '/v1/local-mcp/request-fill', { handle: randomBytes(32).toString('base64url') }))
      .toEqual({ status: 400, body: { error: 'INVALID_HANDLE' } })
  } finally { await broker.close() }
}, 30_000)

test('the small body limit also holds after the signature check read the body', async () => {
  const config = { port: await freePort(), token: randomBytes(32), extensionOrigin: origin, protectedBootstrap: true }
  const server = createHttpBridge(config, new BrokerStore())
  await listenHttpBridge(server, config.port)
  try {
    const answer = await authenticatedBrokerCall(config, '/v1/local-mcp/desktop-pairing', 'POST', `{}${' '.repeat(2000)}`)
    expect({ status: answer.status, body: answer.bodyText }).toEqual({ status: 413, body: '{"error":"BODY_TOO_LARGE"}' })
  } finally { await new Promise<void>(resolve => { server.close(() => resolve()) }) }
}, 30_000)
