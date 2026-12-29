/**
 * §25.10.8: the broker must identify a registering app by the executable that holds the loopback
 * connection, not by the `appId` it typed into the body.
 *
 * Everything here is real: a real broker daemon child process, real loopback TCP connections, and two
 * *different real executables* - this process's own `node`, and a byte-for-byte copy of it with an
 * appended overlay so that the copy has both a different path and a different SHA-256 while still being
 * a runnable program. The second registration is what an impersonator looks like: same `appId`, same
 * protocol, different binary. The broker has to report that difference.
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { execFile, spawn } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { appendFile, copyFile, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { authenticatedBrokerCall } from '../src/challenge-client.js'
import { decodeBrokerToken } from '../src/config.js'
import { windowsSystemTool } from '../src/windows-system-tools.js'

// The spawned daemon must not read or write the real broker state under ~/.key-vault-broker: that is the
// user's own pairing ledger and signing queue (thousands of records, slow to load at start-up).
const isolatedBrokerState = mkdtempSync(join(tmpdir(), 'kv-app-identity-state-'))
process.once('exit', () => rmSync(isolatedBrokerState, { recursive: true, force: true }))
const isolatedBrokerEnv = {
  KV_BROKER_PAIRING_PATH: join(isolatedBrokerState, 'paired-apps.json'),
  KV_BROKER_SIGNING_STATE_PATH: join(isolatedBrokerState, 'signing-queue'),
}

const daemonEntry = join(import.meta.dirname, '..', 'dist', 'daemon.js')

async function freePort(): Promise<number> {
  const server = createServer()
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()))
  const port = (server.address() as { port: number }).port
  await new Promise<void>((resolve) => server.close(() => resolve()))
  return port
}

async function sha256Of(path: string): Promise<string> {
  return createHash('sha256').update(await readFile(path)).digest('hex')
}

async function healthy(port: number): Promise<boolean> {
  try { return (await fetch(`http://127.0.0.1:${port}/v1/health`)).ok } catch { return false }
}

let port = 0
let tokenText = ''
let daemon: ReturnType<typeof spawn> | null = null
let workspace = ''

beforeAll(async () => {
  port = await freePort()
  tokenText = randomBytes(32).toString('base64url')
  workspace = await mkdtemp(join(tmpdir(), 'kv-app-identity-'))
  daemon = spawn(process.execPath, [daemonEntry], {
    env: { ...process.env, ...isolatedBrokerEnv, KV_BROKER_TOKEN: tokenText, KV_BROKER_PORT: String(port) },
    stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true,
  })
  const started = Date.now()
  while (Date.now() - started < 15_000 && !(await healthy(port))) await new Promise((resolve) => setTimeout(resolve, 100))
  expect(await healthy(port)).toBe(true)
}, 60_000)

afterAll(async () => {
  daemon?.kill()
  if (workspace) await rm(workspace, { recursive: true, force: true }).catch(() => undefined)
})

function registerBody(appId: string) {
  return {
    appId, displayName: 'Identity probe',
    deliverUrl: 'http://127.0.0.1:5999/v1/keyvault/deliver',
    deliverKeyB64: randomBytes(32).toString('base64url'),
    expiresAt: Date.now() + 60 * 60 * 1000,
  }
}

test('register reports the executable that owns the loopback connection', async () => {
  const config = { port, token: decodeBrokerToken(tokenText) } as Parameters<typeof authenticatedBrokerCall>[0]
  if (process.platform === 'win32') {
    expect(daemon?.pid).toBeDefined()
    const { stdout } = await promisify(execFile)(windowsSystemTool('powershell.exe'), [
      '-NoProfile', '-NonInteractive', '-Command',
      `Get-CimInstance Win32_Process -Filter "ParentProcessId = ${daemon!.pid} AND Name = 'powershell.exe'" | Select-Object -ExpandProperty ProcessId`,
    ], { timeout: 15_000, windowsHide: true })
    expect(stdout.trim(), 'the broker has a lookup helper before its first registration').toMatch(/^\d+$/u)
  }
  const started = performance.now()
  const reply = await authenticatedBrokerCall(config, '/v1/apps/register', 'POST', JSON.stringify(registerBody('fax-desktop')))
  if (process.platform === 'win32') {
    const elapsed = Math.round(performance.now() - started)
    console.info(`First registration after broker startup: ${elapsed} ms`)
    expect(elapsed).toBeLessThan(5000)
  }
  expect(reply.status).toBe(200)
  const body = JSON.parse(reply.bodyText) as { appIdentity: { path: string; sha256: string } | null }
  // A platform that will not name the peer is allowed to answer null - but this suite runs where it can.
  expect(body.appIdentity, 'this platform must be able to name the loopback peer for §25.10.8 to hold').not.toBeNull()
  expect(body.appIdentity?.path.toLowerCase()).toBe(process.execPath.toLowerCase())
  expect(body.appIdentity?.sha256).toBe(await sha256Of(process.execPath))
}, 120_000)

test('the same appId from a different executable reports a different identity', async () => {
  const impostor = join(workspace, process.platform === 'win32' ? 'node-impostor.exe' : 'node-impostor')
  await copyFile(process.execPath, impostor)
  // Overlay bytes after the last section: the loader ignores them, so the copy still runs, but the file
  // hash is different. This is the shape of "someone rebuilt (or replaced) the app" that grants must catch.
  await appendFile(impostor, randomBytes(32))
  const script = join(workspace, 'register.mjs')
  await writeFile(script, [
    `import { authenticatedBrokerCall } from ${JSON.stringify(pathUrl(join(import.meta.dirname, '..', 'dist', 'challenge-client.js')))};`,
    `import { decodeBrokerToken } from ${JSON.stringify(pathUrl(join(import.meta.dirname, '..', 'dist', 'config.js')))};`,
    `const config = { port: ${port}, token: decodeBrokerToken(${JSON.stringify(tokenText)}) };`,
    `const reply = await authenticatedBrokerCall(config, "/v1/apps/register", "POST", JSON.stringify(${JSON.stringify(registerBody('fax-desktop'))}));`,
    'process.stdout.write(reply.bodyText);',
  ].join('\n'), 'utf8')

  const output = await new Promise<string>((resolve, reject) => {
    const child = spawn(impostor, [script], { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true })
    let stdout = ''; let stderr = ''
    child.stdout.on('data', (chunk) => { stdout += String(chunk) })
    child.stderr.on('data', (chunk) => { stderr += String(chunk) })
    child.on('error', reject)
    child.on('exit', (code) => code === 0 ? resolve(stdout) : reject(new Error(`impostor exited ${code}: ${stderr}`)))
  })
  const body = JSON.parse(output) as { appIdentity: { path: string; sha256: string } | null }
  expect(body.appIdentity).not.toBeNull()
  expect(body.appIdentity?.path.toLowerCase()).toBe(impostor.toLowerCase())
  expect(body.appIdentity?.sha256).toBe(await sha256Of(impostor))
  expect(body.appIdentity?.sha256).not.toBe(await sha256Of(process.execPath))
}, 180_000)

function pathUrl(path: string): string {
  return new URL(`file:///${path.replace(/\\/gu, '/')}`).href
}
