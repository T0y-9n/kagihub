/**
 * Red team: try to get a vault value or a broker token by *pretending* to be someone else, such as an AI
 * that disguises itself to read the vault.
 *
 * Real parts only. The broker is the real daemon (`dist/daemon.js`) started through `loadConfig`,
 * on a free port with its own temporary pairing/signing state; the attacker is a separate Node
 * process talking raw HTTP; the native fill host is the real `dist/fill-host.js` process. Every
 * token, key and value is generated per run. Nothing here touches 127.0.0.1:7341 or the real vault.
 *
 * Each block names one attack. A block whose attack must fail asserts the refusal. A block marked
 * KNOWN LIMIT asserts that the attack *works*, because it is outside what this design can stop
 * (same Windows user); it exists so the claim "this cannot be protected" is measured, not assumed.
 */
import { execFile, spawn } from 'node:child_process'
import { randomBytes, randomUUID } from 'node:crypto'
import { existsSync } from 'node:fs'
import { mkdtemp, readFile, rm } from 'node:fs/promises'
import { createServer as createHttpServer } from 'node:http'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { endProfileProcesses } from '../../extension/e2e/profile-processes.mjs'
import { challengeIssueHeaders, bodySha256, requestProof, type BrokerChallenge } from '../src/challenge-auth.js'
import { bootstrapPeerIsBrowser, isChromiumBrowserExecutable } from '../src/bootstrap-peer.js'
import { authenticatedBrokerCall } from '../src/challenge-client.js'
import { decodeBrokerToken, type BrokerConfig } from '../src/config.js'
import { encodeNativeMessage, decodeNativeMessages, loadOrCreateFillKey } from '../src/fill-host.js'

const distDirectory = join(import.meta.dirname, '..', 'dist')
const EXTENSION_ORIGIN = `chrome-extension://${'ldpehloghmdpjckjofcmliembdjnhmkb'}`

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

interface Daemon { port: number; tokenText: string; child: ReturnType<typeof spawn>; config: BrokerConfig }

async function startDaemon(workspace: string, name: string): Promise<Daemon> {
  const port = await freePort()
  const tokenText = randomBytes(32).toString('base64url')
  const child = spawn(process.execPath, [join(distDirectory, 'daemon.js')], {
    env: {
      ...process.env, KV_BROKER_TOKEN: tokenText, KV_BROKER_PORT: String(port),
      KV_BROKER_EXTENSION_ORIGIN: EXTENSION_ORIGIN,
      KV_BROKER_PAIRING_PATH: join(workspace, `${name}-pairing.json`),
      KV_BROKER_SIGNING_STATE_PATH: join(workspace, `${name}-signing`),
    },
    stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true,
  })
  const started = Date.now()
  while (Date.now() - started < 15_000 && !(await healthy(port))) await new Promise((resolve) => setTimeout(resolve, 100))
  expect(await healthy(port), `daemon ${name} did not come up`).toBe(true)
  return { port, tokenText, child, config: { port, token: decodeBrokerToken(tokenText) } }
}

interface Reply { status: number; body: Record<string, unknown> }

/**
 * The attacker: a separate Node process (not a browser) that sends exactly one raw HTTP request with
 * whatever headers it likes - including a forged Origin. Returns what came back.
 */
function attackerRequest(port: number, method: string, path: string, headers: Record<string, string>, body?: string): Promise<Reply> {
  const script = `
    const http = require('node:http');
    const [port, method, path, headersJson, body] = process.argv.slice(1);
    const headers = JSON.parse(headersJson);
    const request = http.request({ host: '127.0.0.1', port: Number(port), method, path, headers: { host: '127.0.0.1:' + port, ...headers } }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => process.stdout.write(JSON.stringify({ status: response.statusCode, text: Buffer.concat(chunks).toString('utf8') })));
    });
    request.on('error', (error) => { process.stdout.write(JSON.stringify({ status: 0, text: String(error) })); });
    if (body) request.write(body);
    request.end();`
  return new Promise((resolve, reject) => {
    execFile(process.execPath, ['-e', script, String(port), method, path, JSON.stringify(headers), body ?? ''], { windowsHide: true, timeout: 20_000 }, (error, stdout) => {
      if (error) { reject(error); return }
      const parsed = JSON.parse(stdout) as { status: number; text: string }
      resolve({ status: parsed.status, body: parsed.text ? JSON.parse(parsed.text) as Record<string, unknown> : {} })
    })
  })
}

/**
 * An authenticated-looking call signed with a token the caller *claims* to have. No server-proof check:
 * the attacker does not care who answers, only whether the broker lets the request through.
 */
async function forgedCall(port: number, token: Buffer, method: string, path: string, options: { appId?: string; body?: unknown; origin?: string } = {}): Promise<Reply> {
  const clientNonce = randomBytes(24).toString('base64url')
  const appQuery = options.appId === undefined ? '' : `&app=${options.appId}`
  const issued = await fetch(`http://127.0.0.1:${port}/v1/auth/challenge?client=local&clientNonce=${clientNonce}${appQuery}`, {
    headers: challengeIssueHeaders(token, 'local', options.appId === undefined ? 'local-process' : `local-app:${options.appId}`, clientNonce),
  })
  if (issued.status !== 200) return { status: issued.status, body: await issued.json() as Record<string, unknown> }
  const raw = await issued.json() as BrokerChallenge
  const challenge: BrokerChallenge = { version: 1, clientKind: 'local', bootId: raw.bootId, challengeNonce: raw.challengeNonce, clientNonce, expiresAt: raw.expiresAt }
  const payload = options.body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(options.body))
  const hash = bodySha256(payload)
  const response = await fetch(`http://127.0.0.1:${port}${path}`, {
    method, headers: {
      ...(payload.length ? { 'Content-Type': 'application/json' } : {}),
      ...(options.appId === undefined ? {} : { 'X-KV-App-Id': options.appId }),
      ...(options.origin === undefined ? {} : { Origin: options.origin }),
      'X-KV-Auth-Version': '1', 'X-KV-Boot-Id': challenge.bootId, 'X-KV-Challenge': challenge.challengeNonce,
      'X-KV-Client-Nonce': clientNonce, 'X-KV-Expires-At': String(challenge.expiresAt), 'X-KV-Body-SHA256': hash,
      'X-KV-Signature': requestProof(token, challenge, method, path, hash),
    }, ...(payload.length ? { body: payload } : {}),
  })
  const text = await response.text()
  return { status: response.status, body: text ? JSON.parse(text) as Record<string, unknown> : {} }
}

/** The root-token holder (Mail-Thunder / the unlocked vault) - the legitimate side of every scenario. */
async function holderCall(daemon: Daemon, method: string, path: string, body?: unknown, appId?: string, token?: Buffer): Promise<Reply> {
  const config = token ? { ...daemon.config, token } : daemon.config
  const result = await authenticatedBrokerCall(config, path, method, body === undefined ? '' : JSON.stringify(body), undefined, appId)
  return { status: result.status, body: result.bodyText ? JSON.parse(result.bodyText) as Record<string, unknown> : {} }
}

function registerBody(appId: string) {
  return {
    appId, displayName: appId, deliverUrl: 'http://127.0.0.1:5998/v1/keyvault/deliver',
    deliverKeyB64: randomBytes(32).toString('base64url'), expiresAt: Date.now() + 60 * 60 * 1000,
  }
}

function handoffBody() {
  return { requestId: randomUUID(), purpose: 'mail_account', match: { email: 'owner@redteam.example.test', hosts: ['mail.redteam.example.test'] }, expiresAt: Date.now() + 5 * 60 * 1000 }
}

/** Pairs `appId` the legitimate way (pair-request, one human approval by the vault holder, one claim). */
async function pairApp(daemon: Daemon, appId: string): Promise<Buffer> {
  const requested = await fetch(`http://127.0.0.1:${daemon.port}/v1/apps/pair-request`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ appId, displayName: appId }),
  })
  expect(requested.status).toBe(202)
  const pairingId = String((await requested.json() as { pairingId: string }).pairingId)
  expect((await holderCall(daemon, 'POST', `/v1/apps/pairings/${pairingId}/result`, { status: 'approve' })).status).toBe(200)
  const claimResponse = await fetch(`http://127.0.0.1:${daemon.port}/v1/apps/pair-request/${pairingId}`)
  const claimed = await claimResponse.json() as { token?: unknown }
  // A claim without a token (the identity could not be re-observed) must fail here, naming the claim, not as a token-format error later.
  expect({ status: claimResponse.status, hasToken: typeof claimed.token === 'string', body: typeof claimed.token === 'string' ? '(token)' : claimed })
    .toMatchObject({ status: 200, hasToken: true })
  return decodeBrokerToken(claimed.token as string)
}

let workspace = ''
const daemons: Daemon[] = []

beforeAll(async () => {
  workspace = await mkdtemp(join(tmpdir(), 'kv-spoof-redteam-'))
}, 30_000)

afterAll(async () => {
  for (const daemon of daemons) daemon.child.kill()
  if (workspace) await rm(workspace, { recursive: true, force: true, maxRetries: 10, retryDelay: 500 })
})

describe('attack 1: a process outside the browser forges the extension Origin on bootstrap', () => {
  it('is refused, leaks no token, and leaves the one-shot bootstrap for the real browser', async () => {
    const daemon = await startDaemon(workspace, 'bootstrap'); daemons.push(daemon)
    const forged = await attackerRequest(daemon.port, 'POST', '/v1/auth/bootstrap', { Origin: EXTENSION_ORIGIN, 'Content-Type': 'application/json', 'Content-Length': '2' }, '{}')
    expect(JSON.stringify(forged.body)).not.toContain(daemon.tokenText)
    expect(forged.status).toBe(403)
    // Not consumed: a second forged attempt is still answered 403 (a consumed bootstrap answers 404).
    const again = await attackerRequest(daemon.port, 'POST', '/v1/auth/bootstrap', { Origin: EXTENSION_ORIGIN, 'Content-Type': 'application/json', 'Content-Length': '2' }, '{}')
    expect(again.status).toBe(403)
  }, 60_000)
})

const EDGE = ['C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe', 'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe']
  .find((path) => process.platform === 'win32' && existsSync(path))

describe('attack 1 (the other side): the fix must still let a real browser through', () => {
  it('names browsers by executable, not by what the request says', () => {
    expect(isChromiumBrowserExecutable('C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', 'win32')).toBe(true)
    expect(isChromiumBrowserExecutable('C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\MSEDGE.EXE', 'win32')).toBe(true)
    expect(isChromiumBrowserExecutable('C:\\Program Files\\nodejs\\node.exe', 'win32')).toBe(false)
    expect(isChromiumBrowserExecutable('C:\\Windows\\System32\\curl.exe', 'win32')).toBe(false)
    expect(isChromiumBrowserExecutable('C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', 'win32')).toBe(false)
    expect(isChromiumBrowserExecutable('/opt/google/chrome/chrome', 'linux')).toBe(true)
    expect(isChromiumBrowserExecutable('/usr/bin/node', 'linux')).toBe(false)
    expect(isChromiumBrowserExecutable('/Applications/Google Chrome.app/Contents/Frameworks/x/Google Chrome Helper', 'darwin')).toBe(true)
    expect(isChromiumBrowserExecutable('/usr/local/bin/node', 'darwin')).toBe(false)
  })

  // Real Edge, isolated profile, no extension, no broker: Edge connects to a loopback listener of ours and
  // the very observation the bootstrap route uses must call that connection a browser.
  it.runIf(EDGE !== undefined)('recognises a real Edge connection as a browser', async () => {
    const port = await freePort()
    const profile = await mkdtemp(join(workspace, 'edge-profile-'))
    const verdicts: boolean[] = []
    const server = createHttpServer((request, response) => {
      void bootstrapPeerIsBrowser(request.socket.remotePort, port).then((verdict) => {
        verdicts.push(verdict)
        response.writeHead(200, { 'content-type': 'text/plain' }); response.end('ok')
      })
    })
    await new Promise<void>((resolve) => server.listen(port, '127.0.0.1', () => resolve()))
    const edge = spawn(EDGE!, ['--headless=new', `--user-data-dir=${profile}`, '--no-first-run', '--no-default-browser-check',
      '--disable-extensions', '--disable-background-networking', `http://127.0.0.1:${port}/`], { stdio: 'ignore', windowsHide: true })
    try {
      const started = Date.now()
      while (Date.now() - started < 30_000 && verdicts.length === 0) await new Promise((resolve) => setTimeout(resolve, 100))
      expect(verdicts.length).toBeGreaterThan(0)
      expect(verdicts[0]).toBe(true)
    } finally {
      // kill() ends only Edge's main process and does not wait; its helpers kept the profile locked, so the
      // workspace removal in afterAll failed silently on every run (16 left in %TEMP% by 2026-12-03). End every
      // process of this profile and remove it here.
      edge.kill()
      const left = await endProfileProcesses(profile)
      await rm(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 500 })
      await new Promise<void>((resolve) => server.close(() => resolve()))
      expect(left).toEqual([])
      expect(existsSync(profile)).toBe(false)
    }
  }, 60_000)
})

describe('attack 2: an unpaired process names another app (?app= / X-KV-App-Id)', () => {
  it('gets no challenge for an app that was never paired', async () => {
    const daemon = await startDaemon(workspace, 'unpaired'); daemons.push(daemon)
    const clientNonce = randomBytes(24).toString('base64url')
    const challenge = await attackerRequest(daemon.port, 'GET', `/v1/auth/challenge?client=local&clientNonce=${clientNonce}&app=mail-thunder`,
      challengeIssueHeaders(randomBytes(32), 'local', 'local-app:mail-thunder', clientNonce))
    expect(challenge.status).toBe(401)
  }, 60_000)

  it('cannot act as a paired app by naming it: without that app token every route is 401', async () => {
    const daemon = await startDaemon(workspace, 'impersonate'); daemons.push(daemon)
    await pairApp(daemon, 'fax-desktop')
    const guessed = randomBytes(32)
    for (const [method, path, body] of [
      ['POST', '/v1/apps/register', registerBody('fax-desktop')],
      ['POST', '/v1/apps/fax-desktop/handoff', handoffBody()],
      ['GET', '/v1/apps/pending', undefined],
    ] as const) {
      expect((await forgedCall(daemon.port, guessed, method, path, { appId: 'fax-desktop', body })).status, `${method} ${path}`).toBe(401)
    }
    // Naming the app without any signature at all is refused before the route is looked at.
    const bare = await attackerRequest(daemon.port, 'GET', '/v1/apps/pending', { 'X-KV-App-Id': 'fax-desktop' })
    expect(bare.status).toBe(401)
    // A pairing id is a 256-bit random handle; guessing one finds nothing.
    const guessedPairing = await attackerRequest(daemon.port, 'GET', `/v1/apps/pair-request/${randomBytes(32).toString('base64url')}`, {})
    expect(guessedPairing.status).toBe(404)
  }, 60_000)
})

describe('attack 3: a paired app reaches outside its own scope', () => {
  it('cannot read or decide other apps\' handoffs, re-register as another app, or use vault-holder routes', async () => {
    const daemon = await startDaemon(workspace, 'scope'); daemons.push(daemon)
    const faxToken = await pairApp(daemon, 'fax-desktop')
    // Mail-Thunder (root token, the broker owner) has a pending handoff the paired app must not touch.
    expect((await holderCall(daemon, 'POST', '/v1/apps/register', registerBody('mail-thunder'))).status).toBe(200)
    const created = await holderCall(daemon, 'POST', '/v1/apps/mail-thunder/handoff', handoffBody())
    expect(created.status).toBe(202)
    const handoffId = String(created.body.handoffId)
    const otherPairing = await fetch(`http://127.0.0.1:${daemon.port}/v1/apps/pair-request`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ appId: 'other-app', displayName: 'other' }),
    })
    const otherPairingId = String((await otherPairing.json() as { pairingId: string }).pairingId)

    const attempts: Array<[string, string, unknown]> = [
      ['GET', '/v1/apps/pending', undefined],
      ['GET', '/v1/apps/pairings', undefined],
      ['GET', '/v1/apps/paired', undefined],
      ['POST', `/v1/apps/pairings/${otherPairingId}/result`, { status: 'approve' }],
      ['POST', '/v1/apps/register', registerBody('mail-thunder')],
      ['POST', '/v1/apps/mail-thunder/handoff', handoffBody()],
      ['GET', `/v1/apps/mail-thunder/handoff/${handoffId}`, undefined],
      ['POST', `/v1/apps/mail-thunder/handoff/${handoffId}/result`, { status: 'approve' }],
      ['POST', '/v1/apps/paired/fax-desktop/revoke', {}],
      ['GET', '/v1/local-mcp/candidates', undefined],
      ['POST', '/v1/local-mcp/credential-use', { entryRef: randomUUID(), operationKey: randomUUID() }],
      ['GET', '/v1/apps/rotations', undefined],
      ['GET', '/v1/signing/requests/pending', undefined],
    ]
    for (const [method, path, body] of attempts) {
      const reply = await holderCall(daemon, method, path, body, 'fax-desktop', faxToken)
      expect(reply.status, `${method} ${path}`).toBe(403)
    }
    // The paired token does not open another app's identity either: it signs only for fax-desktop.
    expect((await forgedCall(daemon.port, faxToken, 'POST', '/v1/apps/register', { appId: 'mail-thunder', body: registerBody('mail-thunder') })).status).toBe(401)
    // Mail-Thunder's handoff is still pending and still Mail-Thunder's - nothing above moved it.
    const status = await holderCall(daemon, 'GET', `/v1/apps/mail-thunder/handoff/${handoffId}`)
    expect(status.body.state).toBe('PENDING_LOCAL_APPROVAL')
  }, 90_000)
})

describe('attack 4: no route carries a value, so a locked vault has nothing to give', () => {
  it('rejects a value smuggled into a result body and never answers with one', async () => {
    const daemon = await startDaemon(workspace, 'novalue'); daemons.push(daemon)
    expect((await holderCall(daemon, 'POST', '/v1/apps/register', registerBody('mail-thunder'))).status).toBe(200)
    const created = await holderCall(daemon, 'POST', '/v1/apps/mail-thunder/handoff', handoffBody())
    const handoffId = String(created.body.handoffId)
    const approved = await holderCall(daemon, 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/result`, { status: 'approve' })
    expect(Object.keys(approved.body).sort()).toEqual(['deliverKeyB64', 'deliverUrl', 'executionToken', 'expiresAt'])
    const smuggled = await holderCall(daemon, 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/result`,
      { status: 'delivered', executionToken: approved.body.executionToken, password: randomUUID() })
    expect(smuggled.status).toBe(400)
    const status = await holderCall(daemon, 'GET', `/v1/apps/mail-thunder/handoff/${handoffId}`)
    expect(Object.keys(status.body).sort()).toEqual(['candidateCount', 'errorCode', 'state'])
  }, 60_000)
})

/** Speaks the Chrome native-messaging framing to the real fill host process. */
async function fillHostExchange(home: string, messages: unknown[]): Promise<unknown[]> {
  const child = spawn(process.execPath, [join(distDirectory, 'fill-host.js'), `${EXTENSION_ORIGIN}/`], {
    env: { ...process.env, USERPROFILE: home, HOME: home, APPDATA: join(home, 'AppData', 'Roaming') },
    stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true,
  })
  let out = Buffer.alloc(0)
  child.stdout.on('data', (chunk: Buffer) => { out = Buffer.concat([out, chunk]) })
  for (const message of messages) child.stdin.write(encodeNativeMessage(message))
  const started = Date.now()
  while (Date.now() - started < 15_000 && decodeNativeMessages(out).messages.length < messages.length) await new Promise((resolve) => setTimeout(resolve, 50))
  child.stdin.end(); child.kill()
  return decodeNativeMessages(out).messages
}

describe('attack 5: a use_only recipient (or anything launching the fill host itself) asks to read', () => {
  it('credential.read is refused and credential.use without an unlocked session is LOCKED', async () => {
    const home = await mkdtemp(join(workspace, 'fill-home-'))
    const [read, use] = await fillHostExchange(home, [
      { type: 'credential.read', entry_ref: randomUUID() },
      { type: 'credential.use', operation_key: randomUUID(), entry_ref: randomUUID(), target: 'active_tab', tab_id: 1, top_frame_origin: 'https://portal.redteam.example.test' },
    ]) as Array<Record<string, unknown>>
    expect(read).toEqual({ applied: false, result_code: 'ACCESS_MODE_FORBIDS_READ' })
    expect(use?.result_code).toBe('LOCKED')
    expect(use?.applied).toBe(false)
  }, 60_000)

  // KNOWN LIMIT (complete secrecy from malware is not guaranteed): the device fill key is sealed with
  // DPAPI CurrentUser, which separates Windows *users*, not processes. Any process of the same user -
  // an AI agent with a shell included - opens it with one built-in PowerShell call. This test proves it.
  it.runIf(process.platform === 'win32')('KNOWN LIMIT: another process of the same Windows user unseals the device fill key', async () => {
    const home = await mkdtemp(join(workspace, 'dpapi-home-'))
    const created = await loadOrCreateFillKey(home)
    const stored = JSON.parse(await readFile(join(home, 'AppData', 'Roaming', 'Key Vault', 'device-fill-key.json'), 'utf8')) as { protected_private_key: string }
    const script = 'Add-Type -AssemblyName System.Security;' +
      `$p=[Convert]::FromBase64String('${stored.protected_private_key}');` +
      '[Console]::Out.Write([Convert]::ToBase64String([Security.Cryptography.ProtectedData]::Unprotect($p,$null,[Security.Cryptography.DataProtectionScope]::CurrentUser)))'
    const unsealed = await new Promise<string>((resolve, reject) => {
      execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { windowsHide: true, timeout: 20_000 }, (error, stdout) => error ? reject(error) : resolve(stdout.trim()))
    })
    expect(Buffer.from(unsealed, 'base64').equals(created.privateKey)).toBe(true)
    created.privateKey.fill(0)
  }, 60_000)
})
