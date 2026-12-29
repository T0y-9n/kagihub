import { mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { randomBytes } from 'node:crypto'
import { execFileSync, spawn, type ChildProcess } from 'node:child_process'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeAll, beforeEach, expect, test } from 'vitest'

import { authenticatedBrokerCall } from '../../broker/src/challenge-client.js'
import { challengeIssueHeaders, bodySha256, requestProof, serverChallengeProof, type BrokerChallenge } from '../../broker/src/challenge-auth.js'
import { decodeBrokerToken } from '../../broker/src/config.js'
import { freePort } from '../../broker/test/handoff-harness.js'
import { sealDelivery, verifyReceipt } from '../../broker/src/protected-delivery.js'
import { cliExitCode, pairingWaitLine, runCli } from './cli.js'
import { decryptVaultEnvelope, encryptVaultDocument, generateSpaceDek } from '../../src/core/crypto.js'
import type { VaultEnvelope } from '../../src/core/types.js'
import { candidatesForPending, credentialDeliveryArguments } from '../../src/integrations/desktopAppHandoff.js'
import { parsePendingAppPairing } from '../../src/integrations/desktopAppPairing.js'
import { documentFor, viewEntriesFromDocument } from '../../src/storage/vaultPersistence.js'

const CLI_TEST_POLL_MS = 100
const EXTENSION_ORIGIN = 'chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
const APP_ROOT = join(import.meta.dirname, '..', '..')

// The broker runs as its real daemon from broker/dist. Build it from the current source first so a stale
// dist cannot make these tests pass or fail for the wrong reason.
beforeAll(() => {
  execFileSync(process.execPath, [join(APP_ROOT, 'node_modules', 'typescript', 'bin', 'tsc'), '-p', join(APP_ROOT, 'broker', 'tsconfig.json')],
    { stdio: 'pipe', windowsHide: true })
}, 120_000)

// Every test keeps the CLI's saved pairing token in a throwaway folder, never in the real %LOCALAPPDATA%\Key Vault.
let stateDir = ''
beforeEach(async () => {
  stateDir = await mkdtemp(join(tmpdir(), 'kv-cli-state-'))
  process.env.KV_CLI_STATE_DIR = stateDir
})
afterEach(async () => {
  delete process.env.KV_CLI_STATE_DIR
  await rm(stateDir, { recursive: true, force: true })
})

interface TestBroker {
  port: number
  /** The broker root token the desktop vault holds (it reports open/closed with it). */
  rootToken: string
  call(method: string, path: string, body?: unknown): Promise<{ status: number; body: Record<string, unknown> }>
  close(): Promise<void>
}

async function startBrokerProcess(): Promise<TestBroker> {
  const workspace = await mkdtemp(join(tmpdir(), 'kv-cli-broker-'))
  const port = await freePort()
  const token = randomBytes(32).toString('base64url')
  const child: ChildProcess = spawn(process.execPath, [join(APP_ROOT, 'broker', 'dist', 'daemon.js')], {
    env: { ...process.env, KV_BROKER_TOKEN: token, KV_BROKER_PORT: String(port), KV_BROKER_EXTENSION_ORIGIN: EXTENSION_ORIGIN,
      KV_BROKER_PAIRING_PATH: join(workspace, 'pairings.json'), KV_BROKER_SIGNING_STATE_PATH: join(workspace, 'signing') },
    stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true,
  })
  const started = Date.now()
  let healthy = false
  while (!healthy && Date.now() - started < 15_000) {
    try { healthy = (await fetch(`http://127.0.0.1:${port}/v1/health`)).ok } catch { /* daemon is still starting */ }
    if (!healthy) await new Promise((resolve) => setTimeout(resolve, 50))
  }
  if (!healthy) { child.kill('SIGKILL'); await rm(workspace, { recursive: true, force: true }); throw new Error('BROKER_DID_NOT_START') }
  const call = async (method: string, path: string, body?: unknown) => {
    const clientNonce = randomBytes(24).toString('base64url')
    const challengeResponse = await fetch(`http://127.0.0.1:${port}/v1/auth/challenge?client=extension&clientNonce=${encodeURIComponent(clientNonce)}`, {
      headers: { Accept: 'application/json', Origin: EXTENSION_ORIGIN, ...challengeIssueHeaders(decodeBrokerToken(token), 'extension', 'extension', clientNonce) },
    })
    const issued = await challengeResponse.json() as BrokerChallenge & { serverProof: string }
    const challenge: BrokerChallenge = { version: 1, clientKind: 'extension', bootId: issued.bootId,
      challengeNonce: issued.challengeNonce, clientNonce, expiresAt: issued.expiresAt }
    expect(serverChallengeProof(decodeBrokerToken(token), challenge)).toBe(issued.serverProof)
    const payload = body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body), 'utf8')
    const hash = bodySha256(payload)
    const response = await fetch(`http://127.0.0.1:${port}${path}`, { method, headers: {
      Accept: 'application/json', Origin: EXTENSION_ORIGIN, ...(payload.length ? { 'content-type': 'application/json' } : {}),
      'X-KV-Auth-Version': '1', 'X-KV-Boot-Id': challenge.bootId, 'X-KV-Challenge': challenge.challengeNonce,
      'X-KV-Client-Nonce': clientNonce, 'X-KV-Expires-At': String(challenge.expiresAt), 'X-KV-Body-SHA256': hash,
      'X-KV-Signature': requestProof(decodeBrokerToken(token), challenge, method, path, hash),
    }, ...(payload.length ? { body: payload } : {}) })
    const text = await response.text()
    return { status: response.status, body: text ? JSON.parse(text) as Record<string, unknown> : {} }
  }
  return { port, rootToken: token, call, async close() {
    child.kill()
    await Promise.race([new Promise<void>((resolve) => child.once('exit', () => resolve())), new Promise<void>((resolve) => setTimeout(() => { child.kill('SIGKILL'); resolve() }, 5_000))])
    await rm(workspace, { recursive: true, force: true })
  } }
}

/**
 * Posts an encrypted delivery and verifies the receiver's signed receipt.
 */
async function deliver(urlText: string, key: Buffer, binding: { appId: string; requestId: string; handoffId: string }, payload: string): Promise<'accepted' | 'rejected'> {
  const envelope = sealDelivery(key, binding, Buffer.from(payload), Date.now())
  const response = await fetch(urlText, { method: 'POST', redirect: 'error', headers: {
    'content-type': 'application/json', 'x-kv-app': binding.appId, 'x-kv-request': binding.requestId,
    'x-kv-handoff': binding.handoffId, 'x-kv-delivery-protocol': '2',
  }, body: JSON.stringify(envelope) })
  return response.ok && verifyReceipt(key, binding, envelope, await response.json()) ? 'accepted' : 'rejected'
}

/** The extension's answer to the CLI's pairing request. */
async function answerCliPairing(harness: TestBroker, status: 'approve' | 'locked'): Promise<void> {
  const deadline = Date.now() + 15_000
  while (true) {
    if (Date.now() > deadline) throw new Error('PAIRING_NOT_OBSERVED')
    const response = await harness.call('GET', '/v1/apps/pairings')
    const pairing = (response.body as { pairings: Array<{ pairingId: string; appId: string }> }).pairings.find((item) => item.appId === 'key-vault-cli')
    if (pairing) {
      expect((await harness.call('POST', `/v1/apps/pairings/${pairing.pairingId}/result`, { status })).status).toBe(200)
      return
    }
    await new Promise((resolve) => setTimeout(resolve, CLI_TEST_POLL_MS))
  }
}

async function plain(port: number, method: string, path: string, body?: unknown): Promise<Record<string, unknown>> {
  const init: RequestInit = { method, headers: body === undefined ? {} : { 'content-type': 'application/json' } }
  if (body !== undefined) init.body = JSON.stringify(body)
  const response = await fetch(`http://127.0.0.1:${port}${path}`, init)
  return await response.json() as Record<string, unknown>
}

interface Desktop { token: string; lock(): Promise<void> }

/** Pairs a desktop app and publishes the unlocked signer session, as the unlocked desktop does. */
async function unlockedDesktop(harness: TestBroker): Promise<Desktop> {
  const requested = await plain(harness.port, 'POST', '/v1/apps/pair-request', { appId: 'key-vault-desktop', displayName: 'Key-Vault Desktop' })
  if (typeof requested.pairingId !== 'string') throw new Error(`DESKTOP_PAIR_REQUEST_${JSON.stringify(requested)}`)
  const deadline = Date.now() + 15_000
  while (true) {
    if (Date.now() > deadline) throw new Error('DESKTOP_PAIRING_NOT_OBSERVED')
    const pending = await harness.call('GET', '/v1/apps/pairings')
    const pairing = (pending.body as { pairings: Array<{ pairingId: string; appId: string }> }).pairings.find((item) => item.appId === 'key-vault-desktop')
    if (pairing) { await harness.call('POST', `/v1/apps/pairings/${pairing.pairingId}/result`, { status: 'approve' }); break }
    await new Promise((resolve) => setTimeout(resolve, CLI_TEST_POLL_MS))
  }
  const token = String((await plain(harness.port, 'GET', `/v1/apps/pair-request/${requested.pairingId}`)).token)
  const publish = async (session: Record<string, unknown>) => {
    const published = await authenticatedBrokerCall({ port: harness.port, token: decodeBrokerToken(token) } as Parameters<typeof authenticatedBrokerCall>[0],
      '/v1/signing/session', 'PUT', JSON.stringify(session), undefined, 'key-vault-desktop')
    expect(published.status).toBe(200)
  }
  await publish({ schema_version: 1, kind: 'key_vault.signer_session.unlocked', signer_session_id: crypto.randomUUID(),
    unlock_epoch: 1, signer_binding_revision: 1, signer_binding_sha256: randomBytes(32).toString('hex'),
    key_id: `kv-ed25519-${randomBytes(8).toString('hex')}`, public_key_base64url: randomBytes(32).toString('base64url') })
  // A lock report carries the generation it closes; the broker ignores a bare lock while a session is unlocked.
  return { token, lock: () => publish({ schema_version: 1, kind: 'key_vault.signer_session.locked', unlock_epoch: 1, signer_binding_revision: 1 }) }
}

interface RealVault { path: string; dek: Uint8Array; secret: string; dir: string }

async function writeRealVault(): Promise<RealVault> {
  const dir = await mkdtemp(join(tmpdir(), 'kv-cli-vault-'))
  const path = join(dir, 'vault.json')
  const secret = randomBytes(18).toString('base64url')
  const dek = generateSpaceDek()
  const at = new Date().toISOString()
  const document = documentFor('personal', [{ id: 'login-1', parentId: null, kind: 'login', title: 'Example', description: '', environment: 'other', ownerLabel: '',
    url: 'https://example.test', fields: [
      { id: 'username', label: 'Username', purpose: 'username', value: 'alice', sensitive: false, autofill: true },
      { id: 'password', label: 'Password', purpose: 'password', value: secret, sensitive: true, autofill: true },
    ], tags: [], favorite: false, createdAt: at, updatedAt: at, space: 'personal' }], crypto.randomUUID())
  const envelope = await encryptVaultDocument(document, dek, [], { name: 'argon2id', salt: 'salt', userKekSalt: 'user-salt', memoryKiB: 8, iterations: 1, parallelism: 1 })
  await writeFile(path, JSON.stringify(envelope), 'utf8')
  return { path, dek, secret, dir }
}

/**
 * The desktop's side of one CLI handoff: decrypt the real vault file, build candidates with the desktop's own
 * handoff code, report the candidate count, then act as the person at the screen (select, deny) or as the
 * vault locking between approval and delivery.
 */
async function desktopAnswers(harness: TestBroker, vault: RealVault, action: 'select' | 'deny' | 'lock'): Promise<void> {
  let pending: { appId: string; handoffId: string } | undefined
  const deadline = Date.now() + 15_000
  while (!pending) {
    if (Date.now() > deadline) throw new Error('HANDOFF_NOT_OBSERVED')
    const response = await harness.call('GET', '/v1/apps/pending')
    pending = (response.body as { handoffs: Array<{ appId: string; handoffId: string }> }).handoffs.find((item) => item.appId === 'key-vault-cli')
    if (!pending) await new Promise((resolve) => setTimeout(resolve, CLI_TEST_POLL_MS))
  }
  const resultPath = `/v1/apps/key-vault-cli/handoff/${pending.handoffId}/result`
  const envelope = JSON.parse(await readFile(vault.path, 'utf8')) as VaultEnvelope
  const entries = viewEntriesFromDocument(await decryptVaultEnvelope(envelope, vault.dek), 'personal')
  const built = candidatesForPending(entries, pending)
  if (!built) throw new Error('DESKTOP_REJECTED_PENDING_HANDOFF')
  expect((await harness.call('POST', resultPath, { status: 'seen', candidateCount: built.candidates.length })).status).toBe(204)
  if (built.candidates.length === 0) return
  if (action === 'deny') { expect((await harness.call('POST', resultPath, { status: 'denied' })).status).toBe(204); return }
  const approved = await harness.call('POST', resultPath, { status: 'approve', deliveryProtocol: 2 })
  expect(approved.status).toBe(200)
  const grant = approved.body as { executionToken?: string; deliverUrl?: string; deliverKeyB64?: string }
  if (action === 'lock') {
    expect((await harness.call('POST', resultPath, { status: 'failed', executionToken: grant.executionToken, errorCode: 'LOCKED' })).status).toBe(204)
    return
  }
  const delivery = credentialDeliveryArguments(built.handoff, built.candidates[0]!.credential)
  const payload = JSON.stringify({ credential: { username: delivery.username, password: delivery.password, totpSeed: null }, siteOrigin: '',
    requestId: delivery.requestId, handoffId: delivery.handoffId })
  expect(await deliver(grant.deliverUrl!, Buffer.from(grant.deliverKeyB64!, 'base64url'), {
    appId: pending.appId, requestId: delivery.requestId, handoffId: pending.handoffId,
  }, payload)).toBe('accepted')
  expect((await harness.call('POST', resultPath, { status: 'delivered', executionToken: grant.executionToken })).status).toBe(204)
}

async function cliError(args: string[], port: number): Promise<Error> {
  try { await runCli(args, { brokerPort: port, timeoutMs: 5_000 }) } catch (error) { return error as Error }
  throw new Error('CLI_SUCCEEDED_UNEXPECTEDLY')
}

test('実broker・実HTTP・実ファイル金庫で list と get を通す', async () => {
  const harness = await startBrokerProcess()
  const vault = await writeRealVault()
  try {
    await unlockedDesktop(harness)
    const pairing = answerCliPairing(harness, 'approve')
    const listApproval = desktopAnswers(harness, vault, 'select')
    const list = await runCli(['list'], { brokerPort: harness.port, timeoutMs: 5_000 })
    await pairing
    await listApproval
    expect(list.stdout).toBe('Example\talice\thttps://example.test\n')
    expect(list.stdout).not.toContain(vault.secret)
    const jsonApproval = desktopAnswers(harness, vault, 'select')
    const listedJson = await runCli(['list', '--json'], { brokerPort: harness.port, timeoutMs: 5_000 })
    await jsonApproval
    expect(JSON.parse(listedJson.stdout)).toEqual([{ name: 'Example', username: 'alice', url: 'https://example.test' }])
    expect(listedJson.stdout).not.toContain(vault.secret)
    const getApproval = desktopAnswers(harness, vault, 'select')
    const get = await runCli(['get', 'login-1', '--field', 'password'], { brokerPort: harness.port, timeoutMs: 5_000 })
    await getApproval
    expect(get.stdout).toBe(`${vault.secret}\n`)
    const byName = desktopAnswers(harness, vault, 'select')
    const username = await runCli(['get', 'Example', '--field', 'username', '--json'], { brokerPort: harness.port, timeoutMs: 5_000 })
    await byName
    expect(JSON.parse(username.stdout)).toEqual({ value: 'alice' })
  } finally {
    await harness.close()
    await rm(vault.dir, { recursive: true, force: true })
  }
}, 60_000)

test('two kv runs that wait at the same time both get their own value', async () => {
  const harness = await startBrokerProcess()
  const vault = await writeRealVault()
  const waiting = async (count: number): Promise<void> => {
    const deadline = Date.now() + 15_000
    while (((await harness.call('GET', '/v1/apps/pending')).body as { handoffs: unknown[] }).handoffs.length < count) {
      if (Date.now() > deadline) throw new Error('HANDOFF_NOT_OBSERVED')
      await new Promise((resolve) => setTimeout(resolve, CLI_TEST_POLL_MS))
    }
  }
  try {
    await unlockedDesktop(harness)
    const pairing = answerCliPairing(harness, 'approve')
    await runCli(['status'], { brokerPort: harness.port, timeoutMs: 5_000 })
    await pairing
    const first = runCli(['get', 'login-1', '--field', 'password'], { brokerPort: harness.port, timeoutMs: 20_000 }).then((result) => result.stdout, String)
    await waiting(1)
    const second = runCli(['get', 'login-1', '--field', 'username'], { brokerPort: harness.port, timeoutMs: 20_000 }).then((result) => result.stdout, String)
    await waiting(2)
    await desktopAnswers(harness, vault, 'select')
    await desktopAnswers(harness, vault, 'select')
    expect(await first).toBe(`${vault.secret}\n`)
    expect(await second).toBe('alice\n')
  } finally {
    await harness.close()
    await rm(vault.dir, { recursive: true, force: true })
  }
}, 60_000)

test('a saved token with no broker, and another program on the port, give a fixed code', async () => {
  const port = await freePort()
  await expect(runCli(['status'], { brokerPort: port, brokerToken: randomBytes(32).toString('base64url') })).rejects.toThrow('BROKER_UNREACHABLE')
  const other = createServer((_request, response) => { response.writeHead(200, { 'content-type': 'text/html' }).end('<html></html>') })
  await new Promise<void>((resolve) => other.listen(port, '127.0.0.1', resolve))
  try {
    expect((await cliError(['status'], port)).message).toBe('BROKER_REPLY_INVALID')
  } finally {
    await new Promise<void>((resolve) => { other.close(() => resolve()); other.closeAllConnections() })
  }
}, 30_000)

test('the waiting line follows the language, and --help is not an error', async () => {
  expect(pairingWaitLine('ja-JP', 120_000, '123456')).toContain('番号 123 456')
  const english = pairingWaitLine('de-DE', 120_000, '123456')
  expect(english).toContain('123 456')
  expect(english).not.toMatch(/[\u3040-\u30ff\u4e00-\u9fff]/u)
  const help = await runCli(['--help'])
  expect(help.exitCode).toBe(0)
  expect(help.stdout).toContain('Usage: kv')
})

test('status はペアリング時に閉じている金庫を locked と返す', async () => {
  const harness = await startBrokerProcess()
  try {
    const locked = answerCliPairing(harness, 'locked')
    const status = await runCli(['status', '--json'], { brokerPort: harness.port, timeoutMs: 5_000 })
    await locked
    expect(status.stdout).toBe('{"status":"locked"}\n')
    expect(status.exitCode).toBe(0)
  } finally { await harness.close() }
}, 30_000)

test.each([['lock', 'VAULT_LOCKED', 2], ['deny', 'PERMISSION_DENIED', 4]] as const)('%s は値を返さない', async (action, message, exitCode) => {
  const harness = await startBrokerProcess()
  const vault = await writeRealVault()
  try {
    await unlockedDesktop(harness)
    const pairing = answerCliPairing(harness, 'approve')
    const answer = desktopAnswers(harness, vault, action)
    const caught = await cliError(['get', 'login-1', '--field', 'password'], harness.port)
    await pairing
    await answer
    expect(caught).toBeInstanceOf(Error)
    expect(caught.message).toBe(message)
    expect(caught.message).not.toContain(vault.secret)
    expect(cliExitCode(caught)).toBe(exitCode)
  } finally {
    await harness.close()
    await rm(vault.dir, { recursive: true, force: true })
  }
}, 30_000)

test('見つからない名前は終了コード3', async () => {
  const harness = await startBrokerProcess()
  const vault = await writeRealVault()
  try {
    await unlockedDesktop(harness)
    const pairing = answerCliPairing(harness, 'approve')
    const answer = desktopAnswers(harness, vault, 'select')
    const missing = await cliError(['get', 'missing', '--field', 'password'], harness.port)
    await pairing
    await answer
    expect(missing.message).toBe('CREDENTIAL_NOT_FOUND')
    expect(cliExitCode(missing)).toBe(3)
  } finally {
    await harness.close()
    await rm(vault.dir, { recursive: true, force: true })
  }
}, 30_000)

test('デスクトップが施錠した後は get も list も値を頼まず終了コード2、status は locked', async () => {
  const harness = await startBrokerProcess()
  const vault = await writeRealVault()
  try {
    const desktop = await unlockedDesktop(harness)
    const pairing = answerCliPairing(harness, 'approve')
    const first = desktopAnswers(harness, vault, 'select')
    await runCli(['get', 'login-1'], { brokerPort: harness.port, timeoutMs: 5_000 })
    await pairing
    await first
    await desktop.lock()
    const get = await cliError(['get', 'login-1'], harness.port)
    expect(get.message).toBe('VAULT_LOCKED')
    expect(cliExitCode(get)).toBe(2)
    expect(cliExitCode(await cliError(['list'], harness.port))).toBe(2)
    expect((await harness.call('GET', '/v1/apps/pending')).body).toEqual({ handoffs: [] })
    expect((await runCli(['status', '--json'], { brokerPort: harness.port, timeoutMs: 5_000 })).stdout).toBe('{"status":"locked"}\n')
  } finally {
    await harness.close()
    await rm(vault.dir, { recursive: true, force: true })
  }
}, 60_000)

test('broker 不在を終了コード5へ分ける', async () => {
  const absent = await cliError(['list'], await freePort())
  expect(absent.message).toBe('BROKER_UNREACHABLE')
  expect(cliExitCode(absent)).toBe(5)
})

interface ProcessResult { stdout: string; stderr: string; exitCode: number | null }

/** Runs `kv` as its own node process (bin/key-vault.mjs), so nothing held in this test process's memory can help it. */
async function runCliProcess(args: string[], port: number, limitMs = 20_000): Promise<ProcessResult> {
  // Typed the way a person does: plain `node <path>` from a folder that has no node_modules (12-06 07:0x the
  // user ran it from C:\Users\<name> and `--import tsx` could not find tsx there).
  const child = spawn(process.execPath, [join(APP_ROOT, 'bin', 'key-vault.mjs'), ...args], {
    cwd: tmpdir(), env: { ...process.env, KV_BROKER_PORT: String(port), KV_CLI_STATE_DIR: stateDir },
    stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true,
  })
  let stdout = ''
  let stderr = ''
  child.stdout!.on('data', (chunk: Buffer) => { stdout += chunk.toString('utf8') })
  child.stderr!.on('data', (chunk: Buffer) => { stderr += chunk.toString('utf8') })
  const timer = setTimeout(() => child.kill('SIGKILL'), limitMs)
  const exitCode = await new Promise<number | null>((resolve) => child.once('close', (code) => resolve(code)))
  clearTimeout(timer)
  return { stdout, stderr, exitCode }
}

async function cliPairingsSeen(harness: TestBroker): Promise<number> {
  const response = await harness.call('GET', '/v1/apps/pairings')
  return (response.body as { pairings: Array<{ appId: string }> }).pairings.filter((item) => item.appId === 'key-vault-cli').length
}

/** Opens the saved file with the same Windows account's DPAPI, as only this user can. */
function dpapiUnprotect(sealedB64: string): string {
  const script = 'Add-Type -AssemblyName System.Security;$raw=[Convert]::FromBase64String([Console]::In.ReadToEnd());' +
    '$out=[Security.Cryptography.ProtectedData]::Unprotect($raw,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser);' +
    '[Console]::Out.Write([Text.Encoding]::UTF8.GetString($out))'
  return execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-WindowStyle', 'Hidden', '-Command', script],
    { input: sealedB64, encoding: 'utf8', windowsHide: true })
}

async function savedTokenFile(): Promise<{ text: string; sealed: string }> {
  const names = (await readdir(stateDir)).filter((name) => name.endsWith('.json'))
  expect(names).toHaveLength(1)
  const text = await readFile(join(stateDir, names[0]!), 'utf8')
  const parsed = JSON.parse(text) as { token_dpapi_b64?: unknown }
  expect(typeof parsed.token_dpapi_b64).toBe('string')
  return { text, sealed: parsed.token_dpapi_b64 as string }
}

test.runIf(process.platform === 'win32')('1 回ペアリングすれば、次の kv (別プロセス) はペアリングを頼まずに list が通る', async () => {
  const harness = await startBrokerProcess()
  const vault = await writeRealVault()
  try {
    await unlockedDesktop(harness)
    const pairing = answerCliPairing(harness, 'approve')
    const first = desktopAnswers(harness, vault, 'select')
    await runCli(['list'], { brokerPort: harness.port, timeoutMs: 5_000 })
    await pairing
    await first
    // The broker takes 3 pair-requests a minute (the desktop and the first kv used 2). A kv that asked to pair
    // again on every run would be refused RATE_LIMITED here; one that reuses the saved token never asks.
    for (let run = 0; run < 3; run += 1) {
      const status = await runCliProcess(['status'], harness.port)
      expect(status.stderr).toBe('')
      expect(status.stdout).toBe('unlocked\n')
      expect(status.exitCode).toBe(0)
    }
    const second = desktopAnswers(harness, vault, 'select')
    const listed = await runCliProcess(['list'], harness.port)
    expect(listed.stderr).toBe('')
    expect(listed.exitCode).toBe(0)
    await second
    expect(listed.stdout).toBe('Example\talice\thttps://example.test\n')
    expect(await cliPairingsSeen(harness)).toBe(0)
  } finally {
    await harness.close()
    await rm(vault.dir, { recursive: true, force: true })
  }
}, 60_000)

test.runIf(process.platform === 'win32')('保存したファイルに token の平文が無く、DPAPI で開くと broker に通る token が入っている', async () => {
  const harness = await startBrokerProcess()
  try {
    await unlockedDesktop(harness)
    const pairing = answerCliPairing(harness, 'approve')
    await runCli(['status'], { brokerPort: harness.port, timeoutMs: 5_000 })
    await pairing
    const saved = await savedTokenFile()
    const token = dpapiUnprotect(saved.sealed)
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/u)
    expect(saved.text).not.toContain(token)
    expect(Buffer.from(saved.sealed, 'base64').includes(Buffer.from(token, 'utf8'))).toBe(false)
    const status = await authenticatedBrokerCall({ port: harness.port, token: decodeBrokerToken(token) } as Parameters<typeof authenticatedBrokerCall>[0],
      '/v1/cli/status', 'GET', '', undefined, 'key-vault-cli')
    expect(status.status).toBe(200)
  } finally { await harness.close() }
}, 30_000)

test.runIf(process.platform === 'win32')('保存した token を broker が断ったら 1 回だけペアリングし直して通る', async () => {
  const harness = await startBrokerProcess()
  const vault = await writeRealVault()
  try {
    await unlockedDesktop(harness)
    const pairing = answerCliPairing(harness, 'approve')
    await runCli(['status'], { brokerPort: harness.port, timeoutMs: 5_000 })
    await pairing
    const before = await savedTokenFile()
    expect((await harness.call('POST', '/v1/apps/paired/key-vault-cli/revoke', {})).status).toBe(200)
    const repair = answerCliPairing(harness, 'approve')
    const answer = desktopAnswers(harness, vault, 'select')
    const listed = await runCliProcess(['list'], harness.port)
    // Pairing again waits for a person, so it says where to approve; nothing else goes to stderr.
    expect(listed.stderr).toMatch(/^鍵ハブのデスクトップで「KagiHub CLI」の接続を許可してください（120 秒まで待ちます）\n番号 [0-9]{3} [0-9]{3} が同じ時だけ許可してください\n$/u)
    expect(listed.exitCode).toBe(0)
    await repair
    await answer
    expect(listed.stdout).toBe('Example\talice\thttps://example.test\n')
    expect(await cliPairingsSeen(harness)).toBe(0)
    const after = await savedTokenFile()
    expect(dpapiUnprotect(after.sealed)).not.toBe(dpapiUnprotect(before.sealed))
  } finally {
    await harness.close()
    await rm(vault.dir, { recursive: true, force: true })
  }
}, 60_000)

test('ペアリングの承認を待つ間、どこで何を許すかを標準エラーへ先に出す', async () => {
  const harness = await startBrokerProcess()
  const child = spawn(process.execPath, [join(APP_ROOT, 'bin', 'key-vault.mjs'), 'status'], {
    cwd: tmpdir(), env: { ...process.env, KV_BROKER_PORT: String(harness.port), KV_CLI_STATE_DIR: stateDir },
    stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true,
  })
  try {
    let stdout = ''
    let stderr = ''
    child.stdout!.on('data', (chunk: Buffer) => { stdout += chunk.toString('utf8') })
    child.stderr!.on('data', (chunk: Buffer) => { stderr += chunk.toString('utf8') })
    const closed = new Promise<number | null>((resolve) => child.once('close', (code) => resolve(code)))
    const deadline = Date.now() + 15_000
    while (!stderr.includes('接続を許可') && Date.now() < deadline) await new Promise((resolve) => setTimeout(resolve, 20))
    // Nothing has been approved yet: the line must come while kv is still waiting, not with the result.
    expect(child.exitCode).toBe(null)
    expect(stderr).toContain('鍵ハブのデスクトップで「KagiHub CLI」の接続を許可してください')
    // The desktop's app_pairing_pending hands these rows over as they are; its dialog drops any row it cannot read.
    const listed = await harness.call('GET', '/v1/apps/pairings')
    const shown = (listed.body as { pairings: unknown[] }).pairings.map((item) => parsePendingAppPairing(item))
    expect(stderr).toContain(`番号 ${shown[0]?.code?.slice(0, 3)} ${shown[0]?.code?.slice(3)} が同じ時だけ`)
    expect(shown).toEqual([expect.objectContaining({ appId: 'key-vault-cli', displayName: 'Key-Vault CLI' })])
    await answerCliPairing(harness, 'locked')
    expect(await closed).toBe(0)
    expect(stdout).toBe('locked\n')
  } finally {
    child.kill()
    await harness.close()
  }
}, 30_000)

/** The desktop's own report of open/closed, sent the way app_handoff.rs does: root token, client=local, no Origin. */
async function reportHolder(harness: TestBroker, unlocked: boolean): Promise<number> {
  const result = await authenticatedBrokerCall({ port: harness.port, token: decodeBrokerToken(harness.rootToken) } as Parameters<typeof authenticatedBrokerCall>[0],
    '/v1/vault/holder-state', 'PUT', JSON.stringify({ unlocked }))
  return result.status
}

test('デスクトップが届けた開閉の印で、kv status は署名の窓口を待たずに答える (12-06 07:54 入れ替え直後に VAULT_LOCKED)', async () => {
  const harness = await startBrokerProcess()
  try {
    // No signer session is published, as on the desktop right after an update, before Code:Rei signing starts.
    const pairing = answerCliPairing(harness, 'approve')
    expect((await runCli(['status'], { brokerPort: harness.port, timeoutMs: 5_000 })).stdout).toBe('locked\n')
    await pairing
    expect(await reportHolder(harness, true)).toBe(200)
    expect((await runCli(['status'], { brokerPort: harness.port, timeoutMs: 5_000 })).stdout).toBe('unlocked\n')
    expect(await reportHolder(harness, false)).toBe(200)
    expect((await runCli(['status'], { brokerPort: harness.port, timeoutMs: 5_000 })).stdout).toBe('locked\n')
  } finally { await harness.close() }
}, 30_000)

test('開閉の印は金庫の持ち主だけが届けられ、形の違う本文は断る', async () => {
  const harness = await startBrokerProcess()
  try {
    const desktop = await unlockedDesktop(harness)
    // A paired app (here the desktop's own app token) may not report the holder state; only the root token may.
    const asApp = await authenticatedBrokerCall({ port: harness.port, token: decodeBrokerToken(desktop.token) } as Parameters<typeof authenticatedBrokerCall>[0],
      '/v1/vault/holder-state', 'PUT', JSON.stringify({ unlocked: true }), undefined, 'key-vault-desktop')
    expect(asApp.status).toBe(403)
    const extension = await harness.call('PUT', '/v1/vault/holder-state', { unlocked: true })
    expect(extension.status).toBe(403)
    const bad = await authenticatedBrokerCall({ port: harness.port, token: decodeBrokerToken(harness.rootToken) } as Parameters<typeof authenticatedBrokerCall>[0],
      '/v1/vault/holder-state', 'PUT', JSON.stringify({ unlocked: 'yes' }))
    expect(bad.status).toBe(400)
  } finally { await harness.close() }
}, 30_000)
