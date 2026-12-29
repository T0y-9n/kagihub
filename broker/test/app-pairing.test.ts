/**
 * A second local app obtaining its broker token, end to end with **real parts only**.
 *
 * There is not a single mock: a real daemon child process, real loopback TCP, real HTTP, a real file (the
 * ledger JSON) and the SHA-256 of a real executable (this Node itself).
 * The extension's approval is also real HTTP to the broker with the same challenge authentication as the
 * extension. No UI is involved, but **the broker has no path that skips the person's approval**
 * (approve always goes through this route).
 */
import { mkdtempSync, rmSync } from 'node:fs'
import { execFile, spawn } from 'node:child_process'
import { createHash, createHmac, randomBytes } from 'node:crypto'
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { promisify } from 'node:util'
import { pathToFileURL } from 'node:url'
import { afterAll, beforeAll, expect, test } from 'vitest'
import { canonicalAuth, challengeIssueHeaders, bodySha256, requestProof, serverChallengeProof, type BrokerChallenge } from '../src/challenge-auth.js'
import { authenticatedBrokerCall } from '../src/challenge-client.js'
import { decodeBrokerToken } from '../src/config.js'
import { AppPairingStore } from '../src/app-pairing.js'
import { windowsSystemTool } from '../src/windows-system-tools.js'
import { bundleDedicatedCli } from '../../scripts/desktop/cli-runtime.mjs'

// The spawned daemon must not read or write the real broker state under ~/.key-vault-broker: that is the
// user's own pairing ledger and signing queue (thousands of records, slow to load at start-up).
const isolatedBrokerState = mkdtempSync(join(tmpdir(), 'kv-app-pairing-state-'))
process.once('exit', () => rmSync(isolatedBrokerState, { recursive: true, force: true }))
const isolatedBrokerEnv = {
  KV_BROKER_PAIRING_PATH: join(isolatedBrokerState, 'paired-apps.json'),
  KV_BROKER_SIGNING_STATE_PATH: join(isolatedBrokerState, 'signing-queue'),
}

const daemonEntry = join(import.meta.dirname, '..', 'dist', 'daemon.js')
const EXTENSION_ORIGIN = `chrome-extension://${'a'.repeat(32)}`

async function freePort(): Promise<number> {
  const server = createServer()
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()))
  const port = (server.address() as { port: number }).port
  await new Promise<void>((resolve) => server.close(() => resolve()))
  return port
}

async function healthy(port: number): Promise<boolean> {
  try { return (await fetch(`http://127.0.0.1:${port}/v1/health`)).ok } catch { return false }
}

interface Daemon { port: number; tokenText: string; statePath: string; child: ReturnType<typeof spawn> }

async function startDaemon(workspace: string, name: string, releaseAppIdentities?: string, protectedBootstrap = false, packageId?: string, extraEnv: Record<string, string> = {}): Promise<Daemon> {
  const port = await freePort()
  const tokenText = randomBytes(32).toString('base64url')
  const statePath = join(workspace, `${name}.json`)
  const child = spawn(process.execPath, [daemonEntry], {
    env: {
      ...process.env, ...isolatedBrokerEnv, KV_BROKER_TOKEN: tokenText, KV_BROKER_PORT: String(port),
      KV_BROKER_EXTENSION_ORIGIN: EXTENSION_ORIGIN, KV_BROKER_PAIRING_PATH: statePath,
      KV_BROKER_RELEASE_APP_IDENTITIES: releaseAppIdentities,
      KV_BROKER_PROTECTED_BOOTSTRAP: protectedBootstrap ? '1' : undefined,
      KV_BROKER_PACKAGE_ID: packageId,
      KV_BROKER_RELEASE_PATH: packageId ? workspace : undefined,
      ...extraEnv,
    },
    stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true,
  })
  const started = Date.now()
  while (Date.now() - started < 15_000 && !(await healthy(port))) await new Promise((resolve) => setTimeout(resolve, 100))
  expect(await healthy(port), `daemon ${name} did not come up`).toBe(true)
  return { port, tokenText, statePath, child }
}

/** A call from an app without a token. No Origin (loopback local process route). */
async function plainCall(port: number, method: string, path: string, body?: unknown): Promise<{ status: number; body: Record<string, unknown> }> {
  const payload = body === undefined ? undefined : JSON.stringify(body)
  const response = await fetch(`http://127.0.0.1:${port}${path}`, {
    method, redirect: 'error', cache: 'no-store',
    ...(payload === undefined ? {} : { headers: { 'Content-Type': 'application/json' }, body: payload }),
  })
  const text = await response.text()
  return { status: response.status, body: text ? JSON.parse(text) as Record<string, unknown> : {} }
}

/**
 * Calls the broker the same way the extension does (client=extension + Origin). The approval UI sends
 * this same HTTP behind the scenes.
 */
async function extensionCall(daemon: Daemon, method: string, path: string, body?: unknown): Promise<{ status: number; body: Record<string, unknown> }> {
  const token = decodeBrokerToken(daemon.tokenText)
  const clientNonce = randomBytes(24).toString('base64url')
  const base = `http://127.0.0.1:${daemon.port}`
  const challengeResponse = await fetch(`${base}/v1/auth/challenge?client=extension&clientNonce=${encodeURIComponent(clientNonce)}`, {
    headers: { Accept: 'application/json', Origin: EXTENSION_ORIGIN, ...challengeIssueHeaders(token, 'extension', 'extension', clientNonce) },
  })
  const issued = await challengeResponse.json() as BrokerChallenge & { serverProof: string }
  const challenge: BrokerChallenge = {
    version: 1, clientKind: 'extension', bootId: issued.bootId,
    challengeNonce: issued.challengeNonce, clientNonce, expiresAt: issued.expiresAt,
  }
  expect(serverChallengeProof(token, challenge)).toBe(issued.serverProof)
  const payload = body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body), 'utf8')
  const hash = bodySha256(payload)
  const response = await fetch(`${base}${path}`, {
    method, redirect: 'error', cache: 'no-store',
    headers: {
      Accept: 'application/json', Origin: EXTENSION_ORIGIN,
      ...(payload.length ? { 'Content-Type': 'application/json' } : {}),
      'X-KV-Auth-Version': '1', 'X-KV-Boot-Id': challenge.bootId, 'X-KV-Challenge': challenge.challengeNonce,
      'X-KV-Client-Nonce': clientNonce, 'X-KV-Expires-At': String(challenge.expiresAt), 'X-KV-Body-SHA256': hash,
      'X-KV-Signature': requestProof(token, challenge, method, path, hash),
    },
    ...(payload.length ? { body: payload } : {}),
  })
  const text = await response.text()
  return { status: response.status, body: text ? JSON.parse(text) as Record<string, unknown> : {} }
}

function registerBody(appId: string) {
  return {
    appId, displayName: 'FAX-Desktop',
    deliverUrl: 'http://127.0.0.1:5998/v1/keyvault/deliver',
    deliverKeyB64: randomBytes(32).toString('base64url'),
    expiresAt: Date.now() + 60 * 60 * 1000,
  }
}

let workspace = ''
let happy: Daemon | undefined
let limits: Daemon | undefined
/** The token **the broker actually issued** in the first test. Later tests use it as is (no new one). */
let claimedToken = ''

beforeAll(async () => {
  workspace = await mkdtemp(join(tmpdir(), 'kv-app-pairing-'))
  // The per-source limit is tested with a separate daemon.
  happy = await startDaemon(workspace, 'happy')
  limits = await startDaemon(workspace, 'limits')
}, 120_000)

afterAll(async () => {
  happy?.child.kill()
  limits?.child.kill()
  if (workspace) await rm(workspace, { recursive: true, force: true }).catch(() => undefined)
})

test.skipIf(process.platform !== 'win32')('配布版の申請口は署名と実行ファイルが一致した接続だけを承認待ちにする', async () => {
  const root = process.env.SystemRoot
  if (!root) throw new Error('Windows system root is unavailable')
  const path = join(root, 'System32', 'curl.exe')
  const run = promisify(execFile)
  const powershell = windowsSystemTool('powershell.exe')
  const { stdout } = await run(powershell, ['-NoProfile', '-NonInteractive', '-Command', String.raw`
    $signature = Get-AuthenticodeSignature -LiteralPath $env:KV_TEST_SIGNED_APP
    if ($signature.Status -ne 'Valid') { exit 1 }
    $hash = [Security.Cryptography.SHA256]::Create().ComputeHash($signature.SignerCertificate.RawData)
    [Console]::Out.Write(([BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant())
  `], {
    env: { SystemRoot: root, PSModulePath: join(dirname(powershell), 'Modules'), KV_TEST_SIGNED_APP: path },
    windowsHide: true, timeout: 10_000,
  })
  const appId = 'key-vault-desktop'
  const identity = { path, sha256: createHash('sha256').update(await readFile(path)).digest('hex'), signerSha256: stdout.trim() }
  const daemon = await startDaemon(workspace, 'release-app', JSON.stringify({ [appId]: identity }))
  try {
    const route = '/v1/apps/release-pair-request'
    const app = { appId, displayName: 'Desktop release fixture' }
    const rejected = await plainCall(daemon.port, 'POST', route, app)
    expect(rejected.status).toBe(403)

    const accepted = await run(path, ['--silent', '--show-error', '--max-time', '15',
      '--header', 'Content-Type: application/json', '--data-binary', JSON.stringify(app),
      `http://127.0.0.1:${daemon.port}${route}`], { windowsHide: true, timeout: 20_000 })
    expect(JSON.parse(accepted.stdout)).toEqual({
      state: 'PENDING_LOCAL_APPROVAL', pairingId: expect.any(String), expiresAt: expect.any(Number),
    })
  } finally {
    daemon.child.kill()
  }
}, 60_000)

test('pair-request -> 人の承認 -> token 1 回受領 -> その token で register が通る', async () => {
  const daemon = happy!
  const requested = await plainCall(daemon.port, 'POST', '/v1/apps/pair-request', { appId: 'fax-desktop', displayName: 'FAX-Desktop' })
  expect(requested.status).toBe(202)
  const pairingId = String(requested.body.pairingId)
  expect(pairingId).toMatch(/^[A-Za-z0-9_-]{43}$/u)
  expect(requested.body.state).toBe('PENDING_LOCAL_APPROVAL')
  // No token is returned here.
  expect(Object.keys(requested.body).sort()).toEqual(['expiresAt', 'pairingId', 'state'])

  // Kept waiting until approved.
  expect((await plainCall(daemon.port, 'GET', `/v1/apps/pair-request/${pairingId}`)).body.state).toBe('PENDING_LOCAL_APPROVAL')

  // What the person sees on screen: display name + absolute executable path + hash.
  const listed = await extensionCall(daemon, 'GET', '/v1/apps/pairings')
  expect(listed.status).toBe(200)
  const pending = listed.body.pairings as Array<Record<string, string>>
  expect(pending).toHaveLength(1)
  expect(pending[0]?.pairingId).toBe(pairingId)
  expect(pending[0]?.displayName).toBe('FAX-Desktop')
  expect(pending[0]?.binaryPath?.toLowerCase()).toBe(process.execPath.toLowerCase())
  expect(pending[0]?.binarySha256).toBe(createHash('sha256').update(await readFile(process.execPath)).digest('hex'))

  // The unlocked desktop vault is also a vault holder. It arrives without an
  // Origin header but uses the same broker root token and response proof.
  const desktopConfig = { port: daemon.port, token: decodeBrokerToken(daemon.tokenText) } as Parameters<typeof authenticatedBrokerCall>[0]
  const desktopListed = await authenticatedBrokerCall(desktopConfig, '/v1/apps/pairings')
  expect(desktopListed.status).toBe(200)
  expect((JSON.parse(desktopListed.bodyText) as { pairings: unknown[] }).pairings).toHaveLength(1)
  const desktopPaired = await authenticatedBrokerCall(desktopConfig, '/v1/apps/paired')
  expect(desktopPaired.status).toBe(200)
  expect((JSON.parse(desktopPaired.bodyText) as { apps: unknown[] }).apps).toHaveLength(0)

  // Cannot approve while locked. The desktop vault tells the broker, so the app can ask the user to unlock.
  const locked = await authenticatedBrokerCall(desktopConfig, `/v1/apps/pairings/${pairingId}/result`, 'POST', JSON.stringify({ status: 'locked' }))
  expect((JSON.parse(locked.bodyText) as { state: string }).state).toBe('LOCKED')
  expect((await plainCall(daemon.port, 'GET', `/v1/apps/pair-request/${pairingId}`)).body.state).toBe('LOCKED')

  // The person approves once.
  const approved = await extensionCall(daemon, 'POST', `/v1/apps/pairings/${pairingId}/result`, { status: 'approve' })
  expect(approved.status).toBe(200)
  expect(approved.body).toEqual({ state: 'APPROVED', persisted: true })

  // The app receives the token exactly once.
  const claimed = await plainCall(daemon.port, 'GET', `/v1/apps/pair-request/${pairingId}`)
  expect(claimed.status).toBe(200)
  expect(claimed.body.state).toBe('APPROVED')
  expect(claimed.body.appId).toBe('fax-desktop')
  const appToken = String(claimed.body.token)
  claimedToken = appToken
  expect(appToken).toMatch(/^[A-Za-z0-9_-]{43}$/u)
  // A separate token per app, not a reuse of the broker token (the one for Mail-Thunder and the extension).
  expect(appToken).not.toBe(daemon.tokenText)

  // The second time is 409: someone who peeked cannot get it later with the same pairingId.
  const second = await plainCall(daemon.port, 'GET', `/v1/apps/pair-request/${pairingId}`)
  expect(second.status).toBe(409)
  expect(second.body.error).toBe('TOKEN_ALREADY_TAKEN')

  // register succeeds with the received token: the app is now a registered app.
  const config = { port: daemon.port, token: decodeBrokerToken(appToken) } as Parameters<typeof authenticatedBrokerCall>[0]
  const registered = await authenticatedBrokerCall(config, '/v1/apps/register', 'POST', JSON.stringify(registerBody('fax-desktop')), undefined, 'fax-desktop')
  expect(registered.status).toBe(200)
  const registeredBody = JSON.parse(registered.bodyText) as { appId: string; appIdentity: { sha256: string } | null }
  expect(registeredBody.appId).toBe('fax-desktop')
  expect(registeredBody.appIdentity).not.toBeNull()

  // A handoff can be created with the same token too (the way in really is open).
  const handoff = await authenticatedBrokerCall(config, '/v1/apps/fax-desktop/handoff', 'POST', JSON.stringify({
    requestId: crypto.randomUUID(), purpose: 'mail_account',
    match: { email: 'fax@example.com', hosts: ['sv12345.xserver.jp'] }, expiresAt: Date.now() + 60_000,
  }), undefined, 'fax-desktop')
  expect(handoff.status).toBe(202)
}, 180_000)

test('同じ Node で動く別のスクリプトの申請には本人の再承認が要る', async () => {
  const daemon = happy!
  const url = `http://127.0.0.1:${daemon.port}/v1/apps/pair-request`
  const { stdout } = await promisify(execFile)(process.execPath, ['--input-type=module', '-e', `
    const response = await fetch(process.argv[1], {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ appId: 'fax-desktop', displayName: 'FAX-Desktop' }),
    })
    console.log(JSON.stringify({ status: response.status, body: await response.json() }))
  `, url], { windowsHide: true, timeout: 20_000 })
  const requested = JSON.parse(stdout) as { status: number; body: Record<string, unknown> }
  expect(requested.status).toBe(202)
  expect(requested.body.state).toBe('PENDING_LOCAL_APPROVAL')
  const pairingId = String(requested.body.pairingId)
  const pending = await extensionCall(daemon, 'GET', '/v1/apps/pairings')
  expect(pending.body.pairings).toEqual([expect.objectContaining({ pairingId })])

  const reclaimed = await plainCall(daemon.port, 'GET', `/v1/apps/pair-request/${pairingId}`)
  expect(reclaimed.status).toBe(200)
  expect(reclaimed.body.state).toBe('PENDING_LOCAL_APPROVAL')
  expect(reclaimed.body).not.toHaveProperty('token')
  await extensionCall(daemon, 'POST', `/v1/apps/pairings/${pairingId}/result`, { status: 'denied' })
}, 120_000)

test('表示名・実行file identity変更と取消済みappは自動承認しない', () => {
  const originalIdentity = { path: 'C:\\Program Files\\Code-Rei\\adapter-host.exe', sha256: 'a'.repeat(64) }

  const changedIdentityStore = new AppPairingStore(null)
  const initial = changedIdentityStore.request({
    appId: 'code-rei-adapter-host', displayName: 'Code:Rei Adapter Host', identity: originalIdentity,
  })
  changedIdentityStore.report(initial.pairingId, 'approve')
  changedIdentityStore.claim(initial.pairingId, originalIdentity)
  const changedIdentity = changedIdentityStore.request({
    appId: 'code-rei-adapter-host', displayName: 'Code:Rei Adapter Host',
    identity: { ...originalIdentity, sha256: 'b'.repeat(64) },
  })
  expect(changedIdentity.state).toBe('PENDING_LOCAL_APPROVAL')

  const changedDisplayStore = new AppPairingStore(null)
  const displayInitial = changedDisplayStore.request({
    appId: 'code-rei-adapter-host', displayName: 'Code:Rei Adapter Host', identity: originalIdentity,
  })
  changedDisplayStore.report(displayInitial.pairingId, 'approve')
  changedDisplayStore.claim(displayInitial.pairingId, originalIdentity)
  const changedDisplay = changedDisplayStore.request({
    appId: 'code-rei-adapter-host', displayName: 'Another Adapter', identity: originalIdentity,
  })
  expect(changedDisplay.state).toBe('PENDING_LOCAL_APPROVAL')

  const revokedStore = new AppPairingStore(null)
  const revokeInitial = revokedStore.request({
    appId: 'code-rei-adapter-host', displayName: 'Code:Rei Adapter Host', identity: originalIdentity,
  })
  revokedStore.report(revokeInitial.pairingId, 'approve')
  revokedStore.claim(revokeInitial.pairingId, originalIdentity)
  revokedStore.revoke('code-rei-adapter-host')
  const afterRevoke = revokedStore.request({
    appId: 'code-rei-adapter-host', displayName: 'Code:Rei Adapter Host', identity: originalIdentity,
  })
  expect(afterRevoke.state).toBe('PENDING_LOCAL_APPROVAL')
})

test('an app that can show the number gets the one the approval screen shows, and other apps are told apart', async () => {
  const daemon = await startDaemon(workspace, 'number')
  try {
    const shown = await plainCall(daemon.port, 'POST', '/v1/apps/pair-request', { appId: 'number-app', displayName: 'Number app', showsCode: true })
    expect(shown.status).toBe(202)
    expect(shown.body.code).toMatch(/^[0-9]{6}$/u)
    const pending = (await extensionCall(daemon, 'GET', '/v1/apps/pairings')).body.pairings as Record<string, unknown>[]
    expect(pending.map(item => [item.pairingId, item.code])).toEqual([[shown.body.pairingId, shown.body.code]])
    const status = await plainCall(daemon.port, 'GET', `/v1/apps/pair-request/${String(shown.body.pairingId)}`)
    expect(status.body).not.toHaveProperty('code')

    // This process is the same executable, so its next request replaces the first one.
    const old = await plainCall(daemon.port, 'POST', '/v1/apps/pair-request', { appId: 'old-app', displayName: 'Old app' })
    expect(old.body).not.toHaveProperty('code')
    const next = (await extensionCall(daemon, 'GET', '/v1/apps/pairings')).body.pairings as Record<string, unknown>[]
    expect(next.map(item => item.pairingId)).toEqual([old.body.pairingId])
    expect(next[0]).not.toHaveProperty('code')
    expect((await plainCall(daemon.port, 'POST', '/v1/apps/pair-request', { appId: 'x', displayName: 'X', showsCode: false })).status).toBe(400)
  } finally { daemon.child.kill() }
}, 60_000)

test('requests that wait together have different numbers, and an approval without a person has none', () => {
  const store = new AppPairingStore(null)
  const waiting = ['a', 'b', 'c', 'd', 'e'].map(letter => store.request({
    appId: `app-${letter}`, displayName: letter, identity: { path: `C:\\Apps\\${letter}.exe`, sha256: letter.repeat(64) },
  }, { showsCode: true }).code)
  expect(new Set(waiting).size).toBe(5)
  const managed = new AppPairingStore(null).request({
    appId: 'managed', displayName: 'M', identity: { path: 'C:\\Apps\\m.exe', sha256: 'f'.repeat(64) },
  }, { managed: true, showsCode: true })
  expect(managed).toMatchObject({ state: 'APPROVED' })
  expect(managed).not.toHaveProperty('code')
})

test('アプリの token では拡張の経路も他アプリの名前も使えない', async () => {
  const daemon = happy!
  const config = { port: daemon.port, token: decodeBrokerToken(claimedToken) } as Parameters<typeof authenticatedBrokerCall>[0]
  // The route that could approve handoffs for other apps belongs to the extension: 403 with an app token.
  expect((await authenticatedBrokerCall(config, '/v1/apps/pending', 'GET', '', undefined, 'fax-desktop')).status).toBe(403)
  expect((await authenticatedBrokerCall(config, '/v1/apps/pairings', 'GET', '', undefined, 'fax-desktop')).status).toBe(403)
  expect((await authenticatedBrokerCall(config, '/v1/apps/paired', 'GET', '', undefined, 'fax-desktop')).status).toBe(403)
  // register with a claimed name that differs from the appId in the body is 403.
  expect((await authenticatedBrokerCall(config, '/v1/apps/register', 'POST', JSON.stringify(registerBody('mail-thunder')), undefined, 'fax-desktop')).status).toBe(403)
  // Another app's handoff route is 403 too (the appId in the path does not match the claimed name).
  expect((await authenticatedBrokerCall(config, '/v1/apps/mail-thunder/handoff', 'POST', '{}', undefined, 'fax-desktop')).status).toBe(403)
}, 120_000)

test('台帳はディスクに残るが token は 1 バイトも入らない', async () => {
  const daemon = happy!
  const text = await readFile(daemon.statePath, 'utf8')
  const parsed = JSON.parse(text) as { version: number; apps: Array<Record<string, unknown>> }
  expect(parsed.version).toBe(2)
  expect(parsed.apps).toHaveLength(1)
  expect(parsed.apps[0]?.appId).toBe('fax-desktop')
  expect(parsed.apps[0]?.epoch).toBe(1)
  // No secrets are left behind: neither the broker token nor the app token derived from it is in the ledger.
  expect(text).not.toContain(daemon.tokenText)
  expect(text).not.toContain(claimedToken)
  expect(Object.keys(parsed.apps[0] ?? {}).sort()).toEqual(['appId', 'binaryPath', 'binarySha256', 'displayName', 'epoch', 'ledgerTag', 'pairedAt', 'tokenVersion'])
  expect(parsed.apps[0]?.tokenVersion).toBe(2)
  const restarted = new AppPairingStore(daemon.statePath)
  await restarted.prepareTokenKey(false, 'fax-desktop')
  expect(restarted.tokenFor('fax-desktop')?.toString('base64url')).toBe(claimedToken)
}, 60_000)

test('旧台帳は本人の再承認で移り、個別の実行ファイルは再起動後も接続できる', async () => {
  const statePath = join(workspace, 'migration.json')
  const identity = { path: 'C:\\Apps\\fax-desktop.exe', sha256: 'a'.repeat(64) }
  const app = { appId: 'fax-native', displayName: 'FAX Desktop', identity }
  const secondApp = { ...app, appId: 'fax-spare' }
  const oldRecord = {
    appId: app.appId, displayName: app.displayName, binaryPath: identity.path,
    binarySha256: identity.sha256, epoch: 1, pairedAt: 1,
  }
  await writeFile(statePath, JSON.stringify({ version: 1, apps: [
    oldRecord, { ...oldRecord, appId: secondApp.appId },
  ] }))

  const migration = new AppPairingStore(statePath)
  const requested = migration.request(app)
  expect(requested.state).toBe('PENDING_LOCAL_APPROVAL')
  await migration.prepareTokenKey(true)
  expect(migration.report(requested.pairingId, 'approve').persisted).toBe(true)
  const issued = migration.claim(requested.pairingId, identity)

  const restarted = new AppPairingStore(statePath)
  await restarted.prepareTokenKey(false, app.appId)
  const resumed = restarted.request(app)
  expect(resumed.state).toBe('APPROVED')
  expect(restarted.claim(resumed.pairingId, identity).token).toBe(issued.token)
  expect(restarted.request(secondApp).state).toBe('PENDING_LOCAL_APPROVAL')

  const taggedLegacy = {
    ...oldRecord,
    appId: secondApp.appId,
  }
  const saved = JSON.parse(await readFile(statePath, 'utf8'))
  const protectedKey = await readFile(`${statePath}.key`)
  const { dpapi } = await import('../src/windows-dpapi.js')
  const key = process.platform === 'win32' ? await dpapi('unprotect', protectedKey) : protectedKey
  const ledgerTag = createHmac('sha256', key).update(canonicalAuth([
    'pairing-ledger:v2', taggedLegacy.appId, taggedLegacy.displayName, taggedLegacy.binaryPath,
    taggedLegacy.binarySha256, taggedLegacy.pairedAt, taggedLegacy.epoch, '', 1,
  ])).digest('base64url')
  key.fill(0)
  const preserved = saved.apps.find((record: { appId: string }) => record.appId === app.appId)
  await writeFile(statePath, JSON.stringify({ ...saved, apps: [preserved, { ...taggedLegacy, ledgerTag }] }))
  const rotated = new AppPairingStore(statePath)
  await rotated.prepareTokenKey(false, secondApp.appId)
  expect(rotated.tokenFor(secondApp.appId)).toBeNull()
  expect(rotated.request(secondApp).state).toBe('PENDING_LOCAL_APPROVAL')
  expect(rotated.tokenFor(app.appId)?.toString('base64url')).toBe(issued.token)
}, 60_000)

test('取り消すと、その token では challenge すら取れなくなる', async () => {
  const daemon = happy!
  const config = { port: daemon.port, token: decodeBrokerToken(claimedToken) } as Parameters<typeof authenticatedBrokerCall>[0]
  expect((await authenticatedBrokerCall(config, '/v1/apps/register', 'POST', JSON.stringify(registerBody('fax-desktop')), undefined, 'fax-desktop')).status).toBe(200)

  const listed = await extensionCall(daemon, 'GET', '/v1/apps/paired')
  expect((listed.body.apps as Array<Record<string, unknown>>)[0]?.revokedAt).toBeNull()

  const revoked = await extensionCall(daemon, 'POST', '/v1/apps/paired/fax-desktop/revoke', {})
  expect(revoked.status).toBe(200)
  expect(revoked.body.appId).toBe('fax-desktop')

  // From the moment of revocation the key no longer exists, so authentication fails.
  await expect(authenticatedBrokerCall(config, '/v1/apps/register', 'POST', JSON.stringify(registerBody('fax-desktop')), undefined, 'fax-desktop')).rejects.toThrow('BROKER_CHALLENGE_HTTP_401')
  const after = await extensionCall(daemon, 'GET', '/v1/apps/paired')
  expect((after.body.apps as Array<Record<string, unknown>>)[0]?.revokedAt).toBeTypeOf('number')
  // A second revocation is 404 (the tombstone remains, but there is nothing left to revoke).
  expect((await extensionCall(daemon, 'POST', '/v1/apps/paired/fax-desktop/revoke', {})).status).toBe(404)
}, 120_000)

test('本人が拒否した接続元は別のアプリ名でもすぐには申請できない', async () => {
  const daemon = limits!
  // First request: the person denies it.
  const first = await plainCall(daemon.port, 'POST', '/v1/apps/pair-request', { appId: 'probe-one', displayName: 'Probe One' })
  expect(first.status).toBe(202)
  const firstId = String(first.body.pairingId)
  expect((await extensionCall(daemon, 'POST', `/v1/apps/pairings/${firstId}/result`, { status: 'denied' })).body.state).toBe('DENIED')
  expect((await plainCall(daemon.port, 'GET', `/v1/apps/pair-request/${firstId}`)).body.state).toBe('DENIED')

  const repeat = await plainCall(daemon.port, 'POST', '/v1/apps/pair-request', { appId: 'probe-two', displayName: 'Probe Two' })
  expect(repeat.status).toBe(429)
  expect(repeat.body.error).toBe('RATE_LIMITED')

  // A body that is too large, and an unknown pairingId.
  expect((await plainCall(daemon.port, 'POST', '/v1/apps/pair-request', { appId: 'probe-five', displayName: 'x'.repeat(5000) })).status).toBe(413)
  expect((await plainCall(daemon.port, 'GET', `/v1/apps/pair-request/${'A'.repeat(43)}`)).status).toBe(404)
}, 120_000)

test('接続元が違えば同時に待て、同じ接続元の出し直しは古い申請を閉じる', () => {
  const store = new AppPairingStore(null)
  const a = { appId: 'native-a', displayName: 'Native A', identity: { path: 'C:\\Apps\\a.exe', sha256: 'a'.repeat(64) } }
  const b = { appId: 'native-b', displayName: 'Native B', identity: { path: 'C:\\Apps\\b.exe', sha256: 'b'.repeat(64) } }
  const first = store.request(a)
  const second = store.request(b)
  const latest = store.request(a)
  expect(store.peekState(first.pairingId)).toBe('EXPIRED')
  expect(store.pending().map(request => request.pairingId)).toEqual([second.pairingId, latest.pairingId])
  store.request(a)
  expect(() => store.request(a)).toThrowError(/RATE_LIMITED/)
})

test.skipIf(process.platform !== 'win32')('a desktop update is claimed once and the new image persists across broker restart', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'kv-desktop-update-'))
  try {
    const statePath = join(workspace, 'pairings.json')
    const appId = 'key-vault-desktop'
    const displayName = 'Key-Vault'
    const path = join(workspace, 'key-vault-desktop.exe')
    const oldBytes = await readFile(windowsSystemTool('cmd.exe'))
    const nextBytes = await readFile(windowsSystemTool('powershell.exe'))
    const observed = async () => ({ path, sha256: createHash('sha256').update(await readFile(path)).digest('hex') })
    const store = new AppPairingStore(statePath)
    await store.prepareTokenKey(true)
    await writeFile(path, oldBytes)
    const oldImage = await observed()
    const initial = store.request({ appId, displayName, identity: oldImage })
    store.report(initial.pairingId, 'approve')
    const oldToken = store.claim(initial.pairingId, oldImage).token
    const nextHash = createHash('sha256').update(nextBytes).digest('hex')
    store.reserveDesktopUpdate(oldImage, nextHash)

    const restarted = new AppPairingStore(statePath)
    await restarted.prepareTokenKey(false)
    await writeFile(path, nextBytes)
    const nextImage = await observed()
    const update = restarted.request({ appId, displayName, identity: nextImage })
    const duplicate = restarted.request({ appId, displayName, identity: nextImage })
    expect(update.state).toBe('APPROVED')
    expect(() => restarted.claim(update.pairingId, oldImage)).toThrow('APP_IDENTITY_MISMATCH')
    expect(restarted.claim(update.pairingId, nextImage).token).not.toBe(oldToken)
    expect(() => restarted.claim(duplicate.pairingId, nextImage)).toThrow('APP_IDENTITY_MISMATCH')
    expect(restarted.request({ appId, displayName, identity: oldImage }).state).toBe('PENDING_LOCAL_APPROVAL')
  } finally {
    await rm(workspace, { recursive: true, force: true })
  }
})
test.skipIf(process.platform !== 'win32')('Windows checks the executable on authenticated desktop connections', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'kv-desktop-peer-'))
  const daemon = await startDaemon(workspace, 'desktop-update')
  try {
    const desktop = join(workspace, 'key-vault-desktop.exe')
    await copyFile(process.execPath, desktop)
    const run = promisify(execFile)
    const appId = 'key-vault-desktop'
    const clientUrl = pathToFileURL(join(dirname(daemonEntry), 'challenge-client.js')).href
    const evaluate = async (executable: string, script: string, token = '') => {
      const result = await run(executable, ['--input-type=module', '--eval', script], {
        env: { ...process.env, KV_TEST_TOKEN: token }, windowsHide: true, timeout: 18_000,
      })
      return JSON.parse(result.stdout)
    }
    const plain = (path: string, options?: Record<string, unknown>) => evaluate(desktop, `
      const response = await fetch(${JSON.stringify(`http://127.0.0.1:${daemon.port}${path}`)}, ${JSON.stringify(options)});
      console.log(JSON.stringify(await response.json()));
    `)
    const pending = await plain('/v1/apps/pair-request', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ appId, displayName: 'Key-Vault' }),
    })
    expect(pending.state).toBe('PENDING_LOCAL_APPROVAL')
    expect((await extensionCall(daemon, 'POST', `/v1/apps/pairings/${pending.pairingId}/result`,
      { status: 'approve' })).status).toBe(200)
    const approved = await plain(`/v1/apps/pair-request/${pending.pairingId}`)
    expect(approved.token).toEqual(expect.any(String))
    const signedCall = (executable: string, path: string, method: string, body = '') => evaluate(executable, `
      import { authenticatedBrokerCall } from ${JSON.stringify(clientUrl)};
      const config = { port: ${daemon.port}, token: Buffer.from(process.env.KV_TEST_TOKEN, 'base64url') };
      const result = await authenticatedBrokerCall(config, ${JSON.stringify(path)}, ${JSON.stringify(method)},
        ${JSON.stringify(body)}, undefined, ${JSON.stringify(appId)});
      console.log(JSON.stringify(result.status));
    `, approved.token)
    const route = '/v1/apps/desktop-update'
    const digest = createHash('sha256').update(await readFile(windowsSystemTool('powershell.exe'))).digest('hex')
    const before = Date.now()
    const body = JSON.stringify({ path: desktop, sha256: digest, cancel: false })
    expect(await signedCall(desktop, route, 'POST',
      JSON.stringify({ path: process.execPath, sha256: digest, cancel: false }))).toBe(403)
    expect(await signedCall(desktop, route, 'POST', body)).toBe(200)
    const readReservation = async () => {
      const ledger = JSON.parse(await readFile(daemon.statePath, 'utf8'))
      return ledger.apps.find((app: { appId: string }) => app.appId === appId)?.desktopUpdate
    }
    const reservation = await readReservation()
    expect(reservation.sha256).toBe(digest)
    expect(reservation.expiresAt).toBeGreaterThanOrEqual(before + 24 * 60 * 60 * 1000)
    expect(reservation.expiresAt).toBeLessThanOrEqual(Date.now() + 24 * 60 * 60 * 1000)
    expect(await signedCall(process.execPath, route, 'POST', body)).toBe(403)
    expect(await signedCall(desktop, '/v1/signing/requests/pending', 'GET')).toBe(200)
    expect(await signedCall(process.execPath, '/v1/signing/requests/pending', 'GET')).toBe(403)
    expect(await signedCall(desktop, route, 'POST', JSON.stringify({ path: desktop, sha256: digest, cancel: true }))).toBe(200)
    expect(await readReservation()).toBeUndefined()
  } finally {
    if (daemon.child.exitCode === null && daemon.child.signalCode === null) {
      const stopped = new Promise<void>(resolve => daemon.child.once('exit', () => resolve()))
      daemon.child.kill()
      await stopped
    }
    await rm(workspace, { recursive: true, force: true })
  }
}, 60_000)

test.skipIf(process.platform !== 'win32')('desktop update also reserves the packaged CLI and advances its identity once', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'kv-cli-update-'))
  try {
    const statePath = join(workspace, 'pairings.json')
    const store = new AppPairingStore(statePath)
    await store.prepareTokenKey(true)
    const hash = async (name: string) => createHash('sha256').update(await readFile(windowsSystemTool(name))).digest('hex')
    const desktop = { path: join(workspace, 'key-vault-desktop.exe'), sha256: await hash('cmd.exe') }
    const launcher = { path: join(workspace, 'cli', 'key-vault-cli.exe'), sha256: desktop.sha256 }
    const engine = { path: join(workspace, 'cli', 'key-vault-cli-engine.exe'), sha256: await hash('powershell.exe') }
    const desktopRequest = { appId: 'key-vault-desktop', displayName: 'Key-Vault', identity: desktop }
    const cliRequest = { appId: 'key-vault-cli', displayName: 'Key-Vault CLI', identity: launcher }
    for (const request of [desktopRequest, cliRequest]) {
      const initial = store.request(request)
      store.report(initial.pairingId, 'approve')
      store.claim(initial.pairingId, request.identity)
    }

    const oldCli = store.tokenFor(cliRequest.appId)?.toString('base64url')
    store.reserveDesktopUpdate(desktop, engine.sha256, engine.sha256)
    const restarted = new AppPairingStore(statePath)
    await restarted.prepareTokenKey(false)
    const candidate = restarted.request({ ...cliRequest, identity: engine })
    expect(candidate.state).toBe('APPROVED')
    expect(() => restarted.claim(candidate.pairingId, launcher)).toThrow('APP_IDENTITY_MISMATCH')
    expect(restarted.claim(candidate.pairingId, engine).token).not.toBe(oldCli)
    expect(restarted.identityMatches(cliRequest.appId, engine)).toBe(true)
    expect(restarted.identityMatches(cliRequest.appId, launcher)).toBe(false)
  } finally {
    await rm(workspace, { recursive: true, force: true })
  }
})

test.skipIf(process.platform !== 'win32')('desktop update transfers the installed adapter and rejects its old identity', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'kv-adapter-update-'))
  try {
    const statePath = join(workspace, 'pairings.json')
    const store = new AppPairingStore(statePath)
    await store.prepareTokenKey(true)
    const hash = async (name: string) => createHash('sha256').update(await readFile(windowsSystemTool(name))).digest('hex')
    const desktop = { path: join(workspace, 'key-vault-desktop.exe'), sha256: await hash('cmd.exe') }
    const adapter = { path: join(workspace, 'connectors', 'code-rei-adapter-host.exe'), sha256: desktop.sha256 }
    const nextAdapter = { ...adapter, sha256: await hash('powershell.exe') }
    const request = { appId: 'code-rei-adapter-host', displayName: 'Code:Rei', identity: adapter }
    for (const connection of [{ appId: 'key-vault-desktop', displayName: 'Key-Vault', identity: desktop }, request]) {
      const pending = store.request(connection)
      store.report(pending.pairingId, 'approve')
      store.claim(pending.pairingId, connection.identity)
    }
    const oldToken = store.tokenFor(request.appId)?.toString('base64url')
    store.reserveDesktopUpdate(desktop, desktop.sha256, undefined, nextAdapter.sha256)
    const restarted = new AppPairingStore(statePath)
    await restarted.prepareTokenKey(false)
    const candidate = restarted.request({ ...request, identity: nextAdapter })
    expect(candidate.state).toBe('APPROVED')
    expect(restarted.claim(candidate.pairingId, nextAdapter).token).not.toBe(oldToken)
    expect(restarted.identityMatches(request.appId, nextAdapter)).toBe(true)
    expect(restarted.identityMatches(request.appId, adapter)).toBe(false)
  } finally {
    await rm(workspace, { recursive: true, force: true })
  }
}, 30_000)

test('the packaged broker reserves the three dedicated IDs and still accepts general apps', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'kv-reserved-pairing-'))
  let daemon: Daemon | undefined
  try {
    daemon = await startDaemon(workspace, 'reserved', undefined, true)
    for (const appId of ['key-vault-desktop', 'key-vault-cli', 'code-rei-adapter-host']) {
      const request = await plainCall(daemon.port, 'POST', '/v1/apps/pair-request', { appId, displayName: appId })
      expect(request.status).toBe(403)
    }
    const open = await plainCall(daemon.port, 'POST', '/v1/apps/pair-request', {
      appId: 'fax-desktop', displayName: 'FAX Desktop',
    })
    expect(open.status).toBe(202)
  } finally {
    daemon?.child.kill()
    await rm(workspace, { recursive: true, force: true })
  }
}, 30_000)

test.skipIf(process.platform !== 'win32')('the desktop moves from a legacy pairing with exactly one new approval', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'kv-desktop-pairing-'))
  const appId = 'key-vault-desktop'
  const desktop = join(workspace, 'key-vault-desktop.exe')
  const clientUrl = pathToFileURL(join(dirname(daemonEntry), 'challenge-client.js')).href
  const run = promisify(execFile)
  let daemon: Daemon | undefined
  async function stop(): Promise<void> {
    if (!daemon || daemon.child.exitCode !== null || daemon.child.signalCode !== null) return
    const child = daemon.child
    const stopped = new Promise<void>(resolve => child.once('exit', () => resolve()))
    child.kill()
    await stopped
  }
  try {
    daemon = await startDaemon(workspace, 'desktop')
    const legacy = await plainCall(daemon.port, 'POST', '/v1/apps/pair-request', { appId, displayName: 'Key Vault Desktop' })
    expect(legacy.status).toBe(202)
    const legacyPath = `/v1/apps/pair-request/${legacy.body.pairingId}`
    expect((await extensionCall(daemon, 'POST', `/v1/apps/pairings/${legacy.body.pairingId}/result`, { status: 'approve' })).status).toBe(200)
    const previous = await plainCall(daemon.port, 'GET', legacyPath)
    expect(previous.status).toBe(200)
    expect(previous.body.token).toEqual(expect.any(String))
    await stop()

    await copyFile(process.execPath, desktop)
    const sha256 = createHash('sha256').update(await readFile(desktop)).digest('hex')
    const packaged = await startDaemon(workspace, 'desktop', undefined, true, sha256)
    daemon = packaged
    const route = '/v1/local-mcp/desktop-pairing'
    const root = { port: packaged.port, token: decodeBrokerToken(packaged.tokenText) }
    expect((await authenticatedBrokerCall(root, route, 'POST', '{}')).status).toBe(403)
    const callDesktop = async (path: string, payload: object) => {
      const script = `
        import { authenticatedBrokerCall } from ${JSON.stringify(clientUrl)};
        const config = { port: ${packaged.port}, token: Buffer.from(process.env.KV_TEST_TOKEN, 'base64url') };
        const reply = await authenticatedBrokerCall(config, ${JSON.stringify(path)}, 'POST', ${JSON.stringify(JSON.stringify(payload))});
        console.log(JSON.stringify({ status: reply.status, body: JSON.parse(reply.bodyText) }));
      `
      const result = await run(desktop, ['--input-type=module', '-e', script], {
        env: { ...process.env, KV_TEST_TOKEN: packaged.tokenText }, windowsHide: true,
      })
      return JSON.parse(result.stdout)
    }
    const pending = await callDesktop(route, {})
    expect(pending.status).toBe(202)
    expect(pending.body.state).toBe('PENDING_LOCAL_APPROVAL')
    const { pairingId } = pending.body
    expect((await plainCall(packaged.port, 'GET', `/v1/apps/pair-request/${pairingId}`)).status).toBe(403)
    expect((await extensionCall(packaged, 'POST', `/v1/apps/pairings/${pairingId}/result`, { status: 'approve' })).status).toBe(200)
    const approved = await callDesktop(route + '/claim', { pairingId })
    expect(approved.status).toBe(200)
    expect(approved.body).toMatchObject({ appId, state: 'APPROVED', token: expect.any(String) })
    expect(approved.body.token).not.toBe(previous.body.token)
    const reconnect = await callDesktop(route, {})
    expect(reconnect.status).toBe(202)
    expect(reconnect.body.state).toBe('APPROVED')
    const reclaimed = await callDesktop(route + '/claim', { pairingId: reconnect.body.pairingId })
    expect(reclaimed.body).toEqual(approved.body)
    expect((await extensionCall(packaged, 'GET', '/v1/apps/pairings')).body.pairings).toEqual([])
  } finally {
    await stop()
    await rm(workspace, { recursive: true, force: true })
  }
}, 60_000)

test.skipIf(process.platform !== 'win32')('protected adapter pairing requires broker authentication and scopes claims to the adapter', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'kv-adapter-protected-'))
  let daemon: Daemon | undefined
  try {
    daemon = await startDaemon(workspace, 'adapter-protected', undefined, true)
    const config = { port: daemon.port, token: decodeBrokerToken(daemon.tokenText) }
    const executable = windowsSystemTool('cmd.exe')
    const identity = { path: executable, sha256: createHash('sha256').update(await readFile(executable)).digest('hex') }
    const path = '/v1/local-mcp/adapter-pairing'
    const unauthenticated = await fetch(`http://127.0.0.1:${daemon.port}${path}`, {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(identity),
    })
    expect(unauthenticated.status).toBe(401)
    const started = await authenticatedBrokerCall(config, path, 'POST', JSON.stringify(identity))
    expect(started.status).toBe(202)
    const pending = JSON.parse(started.bodyText)
    expect(pending.state).toBe('PENDING_LOCAL_APPROVAL')
    const claim = JSON.stringify({ ...identity, pairingId: pending.pairingId })
    const wrongPort = await authenticatedBrokerCall(config, '/v1/local-mcp/cli-pairing/claim', 'POST', claim)
    expect(wrongPort.status).toBe(404)
    const correct = await authenticatedBrokerCall(config, path + '/claim', 'POST', claim)
    expect(correct.status).toBe(200)
    expect(JSON.parse(correct.bodyText)).toEqual({ state: 'PENDING_LOCAL_APPROVAL', expiresAt: pending.expiresAt })
  } finally {
    daemon?.child.kill()
    await rm(workspace, { recursive: true, force: true })
  }
}, 30_000)

test.skipIf(process.platform !== 'win32')('the bundled CLI claims an update and uses its own executable on the broker', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'kv-dedicated-cli-http-'))
  let daemon: Daemon | undefined
  try {
    const executable = await bundleDedicatedCli(join(dirname(daemonEntry), '..', '..'), join(workspace, 'cli'), process.execPath)
    const sha256 = createHash('sha256').update(await readFile(executable)).digest('hex')
    const store = new AppPairingStore(join(workspace, 'dedicated.json'))
    await store.prepareTokenKey(true)
    const desktop = {
      path: join(workspace, 'key-vault-desktop.exe'),
      sha256: createHash('sha256').update(await readFile(windowsSystemTool('cmd.exe'))).digest('hex'),
    }
    const launcher = { path: join(workspace, 'cli', 'key-vault-cli.exe'), sha256: desktop.sha256 }
    const appId = 'key-vault-cli'
    for (const request of [
      { appId: 'key-vault-desktop', displayName: 'Key-Vault', identity: desktop },
      { appId, displayName: 'Key-Vault CLI', identity: launcher },
    ]) {
      const initial = store.request(request)
      store.report(initial.pairingId, 'approve')
      store.claim(initial.pairingId, request.identity)
    }
    store.reserveDesktopUpdate(desktop, desktop.sha256, sha256)
    daemon = await startDaemon(workspace, 'dedicated', undefined, true)
    const config = { port: daemon.port, token: decodeBrokerToken(daemon.tokenText) } as Parameters<typeof authenticatedBrokerCall>[0]
    const path = '/v1/local-mcp/cli-pairing'
    const engine = { path: executable, sha256 }
    const pending = await authenticatedBrokerCall(config, path, 'POST', JSON.stringify(engine))
    expect(pending.status).toBe(202)
    const { state, pairingId } = JSON.parse(pending.bodyText)
    expect(state).toBe('APPROVED')
    const claim = await authenticatedBrokerCall(config, path + '/claim', 'POST', JSON.stringify({ ...engine, pairingId }))
    expect(claim.status).toBe(200)
    const { token } = JSON.parse(claim.bodyText)
    const reconnect = await authenticatedBrokerCall(config, path, 'POST', JSON.stringify(engine))
    expect(reconnect.status).toBe(202)
    expect(JSON.parse(reconnect.bodyText).state).toBe('APPROVED')
    const rejected = await authenticatedBrokerCall(
      { ...config, token: decodeBrokerToken(token) }, '/v1/cli/status', 'GET', '', undefined, appId,
    )
    expect(rejected.status).toBe(403)

    const payload = Buffer.from(JSON.stringify({ port: daemon.port, token }), 'utf8')
    const frame = Buffer.alloc(4 + payload.length)
    frame.writeUInt32LE(payload.length)
    payload.copy(frame, 4)
    const child = spawn(executable, ['status', '--json'], {
      env: { ...process.env, KEY_VAULT_CLI_FROM_LAUNCHER: '1' },
      stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true, timeout: 15_000,
    })
    child.stdin.end(frame)
    const stdout: Buffer[] = []
    const stderr: Buffer[] = []
    child.stdout.on('data', (chunk: Buffer) => stdout.push(chunk))
    child.stderr.on('data', (chunk: Buffer) => stderr.push(chunk))
    const exit = await new Promise<number | null>((resolve, reject) => {
      child.once('error', reject)
      child.once('close', resolve)
    })
    expect(exit, Buffer.concat(stderr).toString()).toBe(0)
    expect(JSON.parse(Buffer.concat(stdout).toString())).toEqual({ status: 'locked' })
  } finally {
    if (daemon && daemon.child.exitCode === null && daemon.child.signalCode === null) {
      const child = daemon.child
      const stopped = new Promise<void>(resolve => child.once('exit', () => resolve()))
      child.kill()
      await stopped
    }
    await rm(workspace, { recursive: true, force: true })
  }
}, 60_000)

// Spec 82-84: an app the installer registered under HKLM ManagedApps pairs without a person, and a
// version update (a new executable digest at the same path) keeps pairing without a person.
// The "Program Files" here is a temporary folder handed to the broker the way the desktop does.
test.skipIf(process.platform !== 'win32')('a managed app pairs without a person and stays paired across a version update', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'kv-managed-app-'))
  const programFiles = join(workspace, 'Program Files')
  const installed = join(programFiles, 'Mail-Thunder', 'mail-thunder.exe')
  const run = promisify(execFile)
  const curl = windowsSystemTool('curl.exe')
  let daemon: Daemon | undefined
  try {
    await mkdir(dirname(installed), { recursive: true })
    await copyFile(curl, installed)
    daemon = await startDaemon(workspace, 'managed', undefined, false, undefined, {
      KV_BROKER_MANAGED_APPS: JSON.stringify({ 'mail-thunder': installed }),
      KV_BROKER_PROGRAM_FILES: JSON.stringify([programFiles]),
    })
    const base = `http://127.0.0.1:${daemon.port}`
    const app = JSON.stringify({ appId: 'mail-thunder', displayName: 'Mail-Thunder' })
    const call = async (executable: string, args: string[]) => JSON.parse((await run(executable, [
      '--silent', '--show-error', '--max-time', '15', ...args], { windowsHide: true, timeout: 20_000 })).stdout) as Record<string, unknown>
    const pair = async (executable: string) => {
      const requested = await call(executable, ['--header', 'Content-Type: application/json', '--data-binary', app, base + '/v1/apps/release-pair-request'])
      expect(requested.state).toBe('APPROVED')
      const claimed = await call(executable, [`${base}/v1/apps/pair-request/${String(requested.pairingId)}`])
      expect(claimed.state).toBe('APPROVED')
      expect(claimed.token).toEqual(expect.any(String))
      return String(claimed.token)
    }
    const first = await pair(installed)

    // A version update: same installed path, different bytes and digest.
    await writeFile(installed, Buffer.concat([await readFile(curl), randomBytes(64)]))
    const second = await pair(installed)
    expect(second).not.toBe(first)

    // The same app id from an executable the installer did not register is refused.
    const refused = await run(curl, ['--silent', '--output', 'NUL', '--write-out', '%{http_code}',
      '--header', 'Content-Type: application/json', '--data-binary', app, base + '/v1/apps/release-pair-request'],
    { windowsHide: true, timeout: 20_000 })
    expect(refused.stdout).toBe('403')
  } finally {
    daemon?.child.kill()
    await rm(workspace, { recursive: true, force: true })
  }
}, 60_000)

test('the desktop-measured connector pairs without a person when it is the registered executable', async () => {
  const workspace = await mkdtemp(join(tmpdir(), 'kv-managed-connector-'))
  const programFiles = join(workspace, 'Program Files')
  const connector = join(programFiles, 'Key-Vault', 'connectors', 'code-rei-adapter-host.exe')
  let daemon: Daemon | undefined
  try {
    daemon = await startDaemon(workspace, 'managed-connector', undefined, true, undefined, {
      KV_BROKER_MANAGED_APPS: JSON.stringify({ 'code-rei-adapter-host': connector }),
      KV_BROKER_PROGRAM_FILES: JSON.stringify([programFiles]),
    })
    const config = { port: daemon.port, token: decodeBrokerToken(daemon.tokenText) }
    const path = '/v1/local-mcp/adapter-pairing'
    const sha256 = createHash('sha256').update(await readFile(windowsSystemTool('cmd.exe'))).digest('hex')
    const registered = await authenticatedBrokerCall(config, path, 'POST', JSON.stringify({ path: connector, sha256 }))
    expect(registered.status).toBe(202)
    expect(JSON.parse(registered.bodyText).state).toBe('APPROVED')
    const elsewhere = { path: windowsSystemTool('cmd.exe'), sha256 }
    const unregistered = await authenticatedBrokerCall(config, path, 'POST', JSON.stringify(elsewhere))
    expect(JSON.parse(unregistered.bodyText).state).toBe('PENDING_LOCAL_APPROVAL')
  } finally {
    daemon?.child.kill()
    await rm(workspace, { recursive: true, force: true })
  }
}, 30_000)
