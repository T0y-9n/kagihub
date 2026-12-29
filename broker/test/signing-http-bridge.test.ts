import { execFile, execFileSync } from 'node:child_process'
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto'
import { mkdtempSync, mkdirSync, readFileSync, renameSync, rmSync } from 'node:fs'
import { request as httpRequest } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { promisify } from 'node:util'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { challengeIssueHeaders, bodySha256, requestProof, responseProof, type BrokerChallenge } from '../src/challenge-auth.js'
import { AppPairingStore } from '../src/app-pairing.js'
import type { BrokerConfig } from '../src/config.js'
import { createHttpBridge, listenHttpBridge } from '../src/http-bridge.js'
import {
  expectedTerminalSha256,
  isAllowedKernelRoute,
  signingCorrelation,
  type KeyVaultSigningRequest,
  type KeyVaultSigningRequestV1,
  type KeyVaultSigningTerminalV1,
} from '../src/signing-contract.js'
import { SigningBrokerService } from '../src/signing-service.js'
import { SigningQueue } from '../src/signing-queue.js'
import { SshProbeQueue } from '../src/ssh-probe-queue.js'
import { BrokerStore } from '../src/store.js'
import { runCli } from '../../cli/src/cli.js'
import { validateSigningRequest } from '../../src/core/codeReiSigningBridge.js'
import { canonicalSigningBytes } from '../src/signing-canonical.js'

const ROOT_TOKEN = Buffer.alloc(32, 21)
const BINARY_SHA256 = '4'.repeat(64)
const IDS = {
  signer: '11111111-1111-4111-8111-111111111111',
  lease: '22222222-2222-4222-8222-222222222222',
  request: '33333333-3333-4333-8333-333333333333',
  client: '44444444-4444-4444-8444-444444444444',
  kernel: '55555555-5555-4555-8555-555555555555',
  device: '66666666-6666-4666-8666-666666666666',
} as const

type TestResponse = { status: number; headers: Record<string, string | string[] | undefined>; text: string; body: unknown }

function sha256(value: Uint8Array): string {
  return createHash('sha256').update(value).digest('hex')
}

const windowsAtomicHelper = process.platform === 'win32' ? process.env.KV_BROKER_ATOMIC_REPLACE_PATH : undefined
const realQueue = process.platform !== 'win32' || windowsAtomicHelper !== undefined

function validRequest(requestId: string = IDS.request, padding?: string) {
  const raw = Buffer.from(JSON.stringify({ request_id: requestId, operation: 'pull', padding }), 'utf8')
  const issued = Date.now()
  const expires = issued + 60_000
  const request = {
    schema_version: 1,
    kind: 'key_vault.signing.request.compact',
    signer_session_id: IDS.signer,
    lease_session_id: IDS.lease,
    unlock_epoch: 1,
    signer_binding_revision: 1,
    signer_binding_sha256: '1'.repeat(64),
    ipc_schema_version: 1,
    request_id: requestId,
    client_id: IDS.client,
    key_id: 'device-ed25519',
    nonce: 'nonce-0123456789abcdef',
    issued_at_unix_ms: issued,
    expires_at_unix_ms: expires,
    method: 'POST',
    path: '/v2/mailbox/pull-work',
    body_sha256: sha256(raw),
    kernel_instance_id: IDS.kernel,
    kernel_generation: 1,
    deadline_unix_ms: expires,
    request_body_bytes_base64url: raw.toString('base64url'),
  } satisfies Omit<KeyVaultSigningRequest, 'canonical_request_sha256'>
  return { ...request, canonical_request_sha256: sha256(canonicalSigningBytes(request)) }
}

describe('paired-app signing HTTP bridge', () => {
  it('keeps the broker allowlist aligned with Code:Rei production signed routes', () => {
    expect(isAllowedKernelRoute('/v1/maintenance/realm-bootstrap', 'POST')).toBe(true)
    expect(isAllowedKernelRoute('/v1/learned-advice/authority/query', 'POST')).toBe(true)
    expect(isAllowedKernelRoute('/v1/board-projection/cursor/query', 'POST')).toBe(true)
    expect(isAllowedKernelRoute('/v1/mailbox/pull-work', 'POST')).toBe(true)
    expect(isAllowedKernelRoute('/v1/mailbox/10000000-0000-4000-8000-000000000001/respond', 'POST')).toBe(true)
    expect(isAllowedKernelRoute('/v1/maintenance/realm-bootstrap/', 'POST')).toBe(false)
    expect(isAllowedKernelRoute('/v1/memory/search', 'GET')).toBe(true)
    expect(isAllowedKernelRoute('/v1/memory/search', 'POST')).toBe(false)
    expect(isAllowedKernelRoute('/v1/memory/proposals', 'POST')).toBe(true)
    expect(isAllowedKernelRoute('/v1/memory/proposals', 'GET')).toBe(false)
    expect(isAllowedKernelRoute('/v1/mailbox/pull-work', 'GET')).toBe(false)
    for (const path of [
      '/v1/goals/create', '/v1/tasks/create', '/v1/tasks/ready', '/v1/tasks/claim',
      '/v1/runs/create', '/v1/runs/start', '/v1/runs/children/bind',
      '/v1/runs/children/update', '/v1/runs/children/query', '/v1/runs/children/list',
    ]) {
      expect(isAllowedKernelRoute(path, 'POST'), path).toBe(true)
      expect(isAllowedKernelRoute(`${path}/`, 'POST'), path).toBe(false)
      expect(isAllowedKernelRoute(`${path}?extra=1`, 'POST'), path).toBe(false)
    }
  })

  let directory: string
  let server: ReturnType<typeof createHttpBridge>
  let config: BrokerConfig
  let pairingStore: AppPairingStore

  function pairedToken(appId: string): Buffer {
    const token = pairingStore.tokenFor(appId)
    if (!token) throw new Error(`Missing test pairing: ${appId}`)
    return token
  }

  beforeEach(async () => {
    directory = mkdtempSync(join(tmpdir(), 'kv-signing-http-'))
    const pairingStatePath = join(directory, 'paired-apps.json')
    const nodeSha256 = sha256(readFileSync(process.execPath))
    pairingStore = new AppPairingStore(pairingStatePath)
    await pairingStore.prepareTokenKey(true)
    for (const [appId, displayName, path] of [
      ['code-rei-adapter-host', 'Code Rei Adapter Host', process.execPath],
      ['key-vault-desktop', 'Key Vault Desktop', process.execPath],
      ['key-vault-cli', 'Key Vault CLI', 'C:\\key-vault-cli.exe'],
    ] as const) {
      const { pairingId } = pairingStore.request({ appId, displayName, identity: { path, sha256: path === process.execPath ? nodeSha256 : BINARY_SHA256 } })
      expect(pairingStore.report(pairingId, 'approve').persisted).toBe(true)
    }
    mkdirSync(join(directory, 'signing-queue'))
    config = { port: 0, token: ROOT_TOKEN, pairingStatePath }
    await startBridge()
  })

  async function startBridge(): Promise<void> {
    const queue = new SigningQueue(join(directory, 'signing-queue'), windowsAtomicHelper
      ? { atomicReplaceHelper: { path: windowsAtomicHelper, sha256: sha256(readFileSync(windowsAtomicHelper)) } }
      : realQueue ? {} : {
          syncDirectory: () => {},
          renameFile: (from, to) => renameSync(from, to),
        })
    server = createHttpBridge(config, new BrokerStore(), new SigningBrokerService(queue))
    const address = await listenHttpBridge(server, 0)
    config.port = address.port
  }

  async function stopBridge(): Promise<void> {
    await new Promise<void>((resolve) => server.close(() => resolve()))
  }

  afterEach(async () => {
    await stopBridge()
    rmSync(directory, { recursive: true, force: true })
  })

  async function rawCall(method: string, path: string, body: unknown | undefined,
    headers: Record<string, string> = {}): Promise<TestResponse> {
    const payload = body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body), 'utf8')
    return await new Promise((resolve, reject) => {
      const request = httpRequest({ host: '127.0.0.1', port: config.port, method, path, headers: {
        host: `127.0.0.1:${config.port}`,
        ...(body === undefined ? {} : { 'content-type': 'application/json', 'content-length': String(payload.length) }),
        ...headers,
      } }, (response) => {
        const chunks: Buffer[] = []
        response.on('data', (chunk: Buffer) => chunks.push(chunk))
        response.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8')
          resolve({ status: response.statusCode ?? 0, headers: response.headers, text,
            body: text === '' ? undefined : JSON.parse(text) })
        })
      })
      request.on('error', reject)
      if (body !== undefined) request.write(payload)
      request.end()
    })
  }

  async function pairedCall(appId: 'code-rei-adapter-host' | 'key-vault-desktop' | 'key-vault-cli', method: string,
    path: string, body?: unknown): Promise<TestResponse> {
    const token = pairedToken(appId)
    const clientNonce = randomBytes(24).toString('base64url')
    const challengeResponse = await rawCall('GET',
      `/v1/auth/challenge?client=local&clientNonce=${clientNonce}&app=${appId}`, undefined,
      challengeIssueHeaders(token, 'local', `local-app:${appId}`, clientNonce))
    expect(challengeResponse.status).toBe(200)
    const challenge = challengeResponse.body as BrokerChallenge & { serverProof: string }
    const payload = body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body), 'utf8')
    const hash = bodySha256(payload)
    const response = await rawCall(method, path, body, {
      'x-kv-app-id': appId,
      'x-kv-auth-version': '1',
      'x-kv-boot-id': challenge.bootId,
      'x-kv-challenge': challenge.challengeNonce,
      'x-kv-client-nonce': clientNonce,
      'x-kv-expires-at': String(challenge.expiresAt),
      'x-kv-body-sha256': hash,
      'x-kv-signature': requestProof(token, challenge, method, path, hash),
    })
    expect(response.headers['x-kv-response-proof']).toBe(responseProof(token, challenge,
      response.status, bodySha256(Buffer.from(response.text, 'utf8'))))
    return response
  }

  it('requires the registered executable for the Code:Rei signing session', async () => {
    const appId = 'code-rei-adapter-host'
    const path = '/v1/signing/session'
    expect((await pairedCall(appId, 'GET', path)).status).toBe(200)

    const otherExecutable = process.platform === 'win32' ? process.env.ComSpec ?? 'C:\\Windows\\System32\\cmd.exe' : '/bin/sh'
    const { pairingId, state } = pairingStore.request({
      appId,
      displayName: 'Code Rei Adapter Host',
      identity: { path: otherExecutable, sha256: sha256(readFileSync(otherExecutable)) },
    })
    expect(state).toBe('PENDING_LOCAL_APPROVAL')
    expect(pairingStore.report(pairingId, 'approve').persisted).toBe(true)
    await stopBridge()
    await startBridge()

    expect(await pairedCall(appId, 'GET', path)).toMatchObject({
      status: 403,
      body: { error: 'APP_IDENTITY_MISMATCH' },
    })
  })

  it.each([
    ['/v1/ssh/probe', 'CONNECTED'],
    ['/v1/https/probe', 'CONNECTED'],
    ['/v1/env/probe', 'SUCCEEDED'],
  ])('authorizes one desktop approval and exposes only status at %s', async (path, status) => {
    const operation = { operationKey: IDS.request }
    expect((await pairedCall('key-vault-desktop', 'POST', path, operation)).status).toBe(403)
    expect((await pairedCall('code-rei-adapter-host', 'POST', path, { ...operation, command: 'fixture' })).status).toBe(400)
    const created = await pairedCall('code-rei-adapter-host', 'POST', path, operation)
    expect(created).toMatchObject({ status: 202, body: { status: 'PENDING_LOCAL_APPROVAL' } })
    const { requestHandle, expiresAt } = created.body as { requestHandle: string; expiresAt: number }
    expect(created.body).toEqual({ requestHandle, expiresAt, status: 'PENDING_LOCAL_APPROVAL' })
    expect((await pairedCall('code-rei-adapter-host', 'POST', path, operation)).body).toEqual(created.body)
    expect((await pairedCall('code-rei-adapter-host', 'GET', `${path}/pending`)).status).toBe(403)
    expect((await pairedCall('key-vault-desktop', 'GET', `${path}/pending`)).body)
      .toEqual({ requests: [{ requestHandle, expiresAt, status: 'PENDING_LOCAL_APPROVAL', requester: 'code-rei-adapter-host' }] })
    const request = `${path}/${requestHandle}`
    const accept = { decision: 'approve' }
    expect((await pairedCall('code-rei-adapter-host', 'POST', `${request}/decision`, accept)).status).toBe(403)
    expect((await pairedCall('key-vault-desktop', 'POST', `${request}/result`, { status })).status).toBe(409)
    expect(await pairedCall('key-vault-desktop', 'POST', `${request}/decision`, accept))
      .toMatchObject({ status: 200, body: { status: 'EXECUTING' } })
    expect((await pairedCall('key-vault-desktop', 'POST', `${request}/decision`, accept)).status).toBe(409)
    expect((await pairedCall('key-vault-desktop', 'POST', `${request}/result`, { status, secret: 'fixture' })).status).toBe(400)
    const otherStatus = status === 'CONNECTED' ? 'SUCCEEDED' : 'CONNECTED'
    expect((await pairedCall('key-vault-desktop', 'POST', `${request}/result`, { status: otherStatus })).status).toBe(400)
    expect((await pairedCall('key-vault-desktop', 'POST', `${request}/result`, { status })).status).toBe(200)
    expect((await pairedCall('code-rei-adapter-host', 'GET', request)).body).toEqual({ requestHandle, expiresAt, status })
  })

  it('isolates HTTPS requests from SSH and rejects caller-supplied destinations', async () => {
    const path = '/v1/https/probe'
    const sshPath = '/v1/ssh/probe'
    const operation = { operationKey: IDS.request }
    expect((await pairedCall('code-rei-adapter-host', 'POST', path, {
      ...operation, url: 'https://different.example.test',
    })).status).toBe(400)
    const https = await pairedCall('code-rei-adapter-host', 'POST', path, operation)
    const ssh = await pairedCall('code-rei-adapter-host', 'POST', sshPath, operation)
    expect(https.status).toBe(202)
    expect(ssh.status).toBe(202)
    const { requestHandle } = https.body as { requestHandle: string }
    expect(ssh.body).not.toMatchObject({ requestHandle })
    expect((await pairedCall('code-rei-adapter-host', 'GET', `${sshPath}/${requestHandle}`)).status).toBe(404)
    expect((await pairedCall('key-vault-desktop', 'POST', `${sshPath}/${requestHandle}/decision`, { decision: 'approve' })).status).toBe(404)
  })

  it('keeps fixed command approvals separate and refuses arguments supplied by the requester', async () => {
    const path = '/v1/env/probe'
    const operation = { operationKey: IDS.request }
    const requester = 'code-rei-adapter-host'
    expect((await pairedCall(requester, 'POST', path, { ...operation, args: ['fixture'] })).status).toBe(400)
    const created = await pairedCall(requester, 'POST', path, operation)
    expect(created.status).toBe(202)
    const { requestHandle } = created.body as { requestHandle: string }
    for (const connectionPath of ['/v1/ssh/probe', '/v1/https/probe']) {
      const connection = await pairedCall(requester, 'POST', connectionPath, operation)
      expect(connection.status).toBe(202)
      expect(connection.body).not.toMatchObject({ requestHandle })
      expect((await pairedCall(requester, 'GET', `${connectionPath}/${requestHandle}`)).status).toBe(404)
    }
    expect((await pairedCall('key-vault-cli', 'GET', `${path}/${requestHandle}`)).status).toBe(404)
  })

  it('expires SSH approvals and ignores retries of an expired operation', () => {
    let now = 1
    const queue = new SshProbeQueue(() => now)
    const first = queue.enqueue('code-rei-adapter-host', IDS.request)
    const running = queue.enqueue('code-rei-adapter-host', IDS.client)
    queue.decide(running.requestHandle, 'approve')
    now = first.expiresAt
    expect(queue.pending()).toEqual([])
    expect(queue.enqueue('code-rei-adapter-host', IDS.request)).toEqual({ ...first, status: 'EXPIRED' })
    expect(() => queue.decide(first.requestHandle, 'approve')).toThrow('INVALID_STATE_TRANSITION')
    expect(() => queue.complete(running.requestHandle, 'CONNECTED')).toThrow('INVALID_STATE_TRANSITION')
  })

  it.each([
    ['ssh-probe', '/v1/ssh/probe', 'CONNECTED'],
    ['https-probe', '/v1/https/probe', 'CONNECTED'],
    ['env-probe', '/v1/env/probe', 'SUCCEEDED'],
  ])('lets the paired CLI request and poll its own %s', async (command, path, result) => {
    const environment = { brokerPort: config.port, brokerToken: pairedToken('key-vault-cli').toString('base64url') }
    await expect(runCli([command, '--url', 'https://elsewhere.test'], environment)).rejects.toThrow('Usage')
    const created = JSON.parse((await runCli([command], environment)).stdout) as { requestHandle: string; expiresAt: number }
    const { requestHandle, expiresAt } = created
    expect(created).toEqual({ requestHandle, expiresAt, status: 'PENDING_LOCAL_APPROVAL' })
    const request = `${path}/${requestHandle}`
    expect((await pairedCall('code-rei-adapter-host', 'GET', request)).status).toBe(404)
    expect((await pairedCall('key-vault-cli', 'POST', `${request}/decision`, { decision: 'approve' })).status).toBe(403)
    expect((await pairedCall('key-vault-desktop', 'POST', `${request}/decision`, { decision: 'approve' })).status).toBe(200)
    expect((await pairedCall('key-vault-desktop', 'POST', `${request}/result`, { status: result })).status).toBe(200)
    const state = JSON.parse((await runCli([command, requestHandle], environment)).stdout)
    expect(state).toEqual({ requestHandle, expiresAt, status: result })
  })

  it.skipIf(!realQueue)('delivers compact requests and rejects the retired legacy format', async () => {
    function producerRequest(requestId?: string): KeyVaultSigningRequestV1 {
      const request = validRequest(requestId)
      const canonical = Buffer.from(canonicalSigningBytes(request))
      const helper = process.env.KV_CODE_REI_IPC_HELPER
      if (helper) {
        const {
          ipc_schema_version, request_id, client_id, key_id, nonce, issued_at_unix_ms, expires_at_unix_ms,
          method, path, kernel_instance_id, kernel_generation, body_sha256,
        } = request
        const result: unknown = JSON.parse(execFileSync(helper, ['--canonicalize'], {
          encoding: 'utf8',
          input: JSON.stringify({
            schema_version: 1, maximum_clock_skew_ms: 5_000, maximum_ttl_ms: 120_000,
            envelope: {
              schema_version: ipc_schema_version, request_id, client_id, key_id, nonce, issued_at_unix_ms,
              expires_at_unix_ms, method, path, kernel_instance_id, kernel_generation, body_sha256,
            },
          }),
        }))
        expect(result).toMatchObject({
          canonical_request_bytes_base64url: canonical.toString('base64url'),
          canonical_request_sha256: sha256(canonical),
        })
      }
      return {
        ...request, kind: 'key_vault.signing.request', canonical_request_bytes_base64url: canonical.toString('base64url'),
        canonical_request_sha256: sha256(canonical),
      }
    }

    const original = producerRequest()
    const { canonical_request_bytes_base64url: bytes, ...fields } = original
    const compact = { ...fields, kind: 'key_vault.signing.request.compact' }
    const submit = (body: unknown) => pairedCall('code-rei-adapter-host', 'POST', '/v1/signing/requests', body)
    expect((await submit({ ...compact, canonical_request_sha256: 'f'.repeat(64) })).status).toBe(400)
    expect((await submit({ ...compact, canonical_request_bytes_base64url: bytes })).status).toBe(400)
    expect((await submit(fields)).status).toBe(400)
    expect((await submit(compact)).status).toBe(202)
    expect(await submit(compact)).toMatchObject({ status: 202, body: { created: false } })
    expect((await submit(original)).status).toBe(400)

    const legacy = producerRequest(randomUUID())
    expect((await submit(legacy)).status).toBe(400)
    const pending = await pairedCall('key-vault-desktop', 'GET', '/v1/signing/requests/pending')
    expect(pending).toMatchObject({ status: 200, body: { requests: [compact] } })
    const { requests } = pending.body as { requests: unknown[] }
    const { canonicalBytes } = await validateSigningRequest(requests[0])
    expect(Buffer.from(canonicalBytes).toString('base64url')).toBe(original.canonical_request_bytes_base64url)

    const desktopTests = process.env.KV_DESKTOP_SIGNING_TEST_BIN
    if (desktopTests) {
      const { stdout } = await promisify(execFile)(desktopTests, [
        '--exact', 'signing_bridge::tests::signing_request_requires_canonical_bytes_bound_to_its_body',
      ], {
        env: {
          ...process.env,
          KV_SIGNING_FORMAT_TEST_PORT: String(config.port),
          KV_SIGNING_FORMAT_TEST_TOKEN: pairedToken('key-vault-desktop').toString('base64url'),
        },
      })
      expect(stdout).toContain('1 passed; 0 failed')
    }
  })

  it.skipIf(!realQueue)('rejects signing timestamps outside the admission window', async () => {
    const request = validRequest()
    request.expires_at_unix_ms = request.issued_at_unix_ms + 60 * 60_000
    request.deadline_unix_ms = request.expires_at_unix_ms
    request.canonical_request_sha256 = sha256(canonicalSigningBytes(request))
    expect(await pairedCall('code-rei-adapter-host', 'POST', '/v1/signing/requests', request))
      .toMatchObject({ status: 400, body: { error: 'SIGNING_INVALID_INPUT' } })
    request.issued_at_unix_ms = Date.now() + 20_000
    request.expires_at_unix_ms = request.issued_at_unix_ms + 60_000
    request.deadline_unix_ms = request.expires_at_unix_ms
    request.canonical_request_sha256 = sha256(canonicalSigningBytes(request))
    expect(await pairedCall('code-rei-adapter-host', 'POST', '/v1/signing/requests', request))
      .toMatchObject({ status: 400, body: { error: 'SIGNING_INVALID_INPUT' } })
  })

  it.skipIf(!realQueue)('preserves a readable list and accepts retries at the pending byte limit', async () => {
    const padding = 'x'.repeat(46_000)
    const first = validRequest(randomUUID(), padding)
    const second = validRequest(randomUUID(), padding)
    const submit = (request: KeyVaultSigningRequest) =>
      pairedCall('code-rei-adapter-host', 'POST', '/v1/signing/requests', request)
    expect((await submit(first)).status).toBe(202)
    expect(await submit(second)).toMatchObject({ status: 429, body: { error: 'SIGNING_QUEUE_FULL' } })
    expect(await submit(first)).toMatchObject({ status: 202, body: { created: false } })
    const pending = await pairedCall('key-vault-desktop', 'GET', '/v1/signing/requests/pending')
    expect(pending).toMatchObject({ status: 200, body: { requests: [{ request_id: first.request_id }] } })
    expect(Buffer.byteLength(pending.text)).toBeLessThan(128 * 1024)
  })

  it.skipIf(!realQueue)('keeps the signing list readable at the request-count limit', async () => {
    const submit = async () => {
      const request = validRequest(randomUUID())
      return (await pairedCall('code-rei-adapter-host', 'POST', '/v1/signing/requests', request)).status
    }
    for (let index = 0; index < 64; index++) expect(await submit()).toBe(202)
    expect(await submit()).toBe(429)
    const pending = await pairedCall('key-vault-desktop', 'GET', '/v1/signing/requests/pending')
    expect(pending.status).toBe(200)
    expect(pending.body).toHaveProperty('requests.length', 64)
  }, 45_000)

  it('completes the exact producer to consumer to producer lifecycle', async () => {
    const request = validRequest()
    const canonical = canonicalSigningBytes(request)
    const signer = generateKeyPairSync('ed25519')
    const publicKey = signer.publicKey.export({ format: 'jwk' }).x!
    const session = {
      schema_version: 1, kind: 'key_vault.signer_session.unlocked',
      signer_session_id: request.signer_session_id, unlock_epoch: request.unlock_epoch,
      signer_binding_revision: request.signer_binding_revision,
      signer_binding_sha256: request.signer_binding_sha256, key_id: request.key_id,
      public_key_base64url: publicKey,
    }
    expect(await pairedCall('key-vault-desktop', 'PUT', '/v1/signing/session', session))
      .toMatchObject({ status: 200, body: session })

    expect(await pairedCall('code-rei-adapter-host', 'POST', '/v1/signing/requests', request))
      .toMatchObject({ status: 202, body: { created: true, request_id: IDS.request, state: 'pending' } })

    const pending = await pairedCall('key-vault-desktop', 'GET', '/v1/signing/requests/pending')
    expect(pending).toMatchObject({ status: 200, body: { requests: [{ request_id: IDS.request }] } })

    const terminalWithoutHash = {
      ...signingCorrelation(request),
      kind: 'key_vault.signing.result' as const,
      device_id: IDS.device,
      public_key_sha256: sha256(Buffer.from(publicKey, 'base64url')),
      signature_base64url: sign(null, canonical, signer.privateKey).toString('base64url'),
    }
    const terminal = { ...terminalWithoutHash,
      result_sha256: expectedTerminalSha256({ ...terminalWithoutHash, result_sha256: '0'.repeat(64) }) } as KeyVaultSigningTerminalV1
    const badSignature = {
      ...terminal, signature_base64url: sign(null, Buffer.alloc(0), signer.privateKey).toString('base64url'),
    }
    badSignature.result_sha256 = expectedTerminalSha256(badSignature)
    expect((await pairedCall('key-vault-desktop', 'POST', `/v1/signing/requests/${IDS.request}/result`,
      badSignature)).status).toBe(409)
    expect((await pairedCall('key-vault-desktop', 'POST', `/v1/signing/requests/${IDS.request}/result`, terminal)).status).toBe(200)
    expect(await pairedCall('code-rei-adapter-host', 'GET', `/v1/signing/requests/${IDS.request}/result`))
      .toMatchObject({ status: 200, body: { kind: 'key_vault.signing.result', result_sha256: terminal.result_sha256 } })

    const ack = {
      schema_version: 1 as const,
      kind: 'key_vault.signing.ack' as const,
      signer_session_id: request.signer_session_id,
      lease_session_id: request.lease_session_id,
      unlock_epoch: request.unlock_epoch,
      signer_binding_revision: request.signer_binding_revision,
      signer_binding_sha256: request.signer_binding_sha256,
      request_id: request.request_id,
      result_sha256: terminal.result_sha256,
    }
    expect(await pairedCall('code-rei-adapter-host', 'POST', `/v1/signing/requests/${IDS.request}/ack`, ack))
      .toMatchObject({ status: 200, body: { kind: 'key_vault.signing.ack.result', applied: true, disposition: 'ACKNOWLEDGED' } })
  }, 15_000)

  it('rejects actor reversal, aliases, unknown fields, and request hash drift before mutation', async () => {
    const request = validRequest()
    request.deadline_unix_ms = request.expires_at_unix_ms
    expect((await pairedCall('key-vault-desktop', 'POST', '/v1/signing/requests', request)).status).toBe(403)
    expect((await pairedCall('code-rei-adapter-host', 'GET', '/v1/signing/requests/pending')).status).toBe(403)
    expect((await pairedCall('code-rei-adapter-host', 'POST', '/v1/signing/requests/', request)).status).toBe(403)
    expect((await pairedCall('code-rei-adapter-host', 'POST', '/v1/signing/requests?alias=1', request)).status).toBe(403)

    expect((await pairedCall('code-rei-adapter-host', 'POST', '/v1/signing/requests', { ...request, unexpected: true })).status).toBe(400)
    expect((await pairedCall('code-rei-adapter-host', 'POST', '/v1/signing/requests', { ...request, body_sha256: 'f'.repeat(64) })).status).toBe(400)
    expect((await pairedCall('key-vault-desktop', 'GET', '/v1/signing/requests/pending')).body)
      .toEqual({ requests: [] })
  })

  it('projects a public signer session on the existing paired HMAC routes', async () => {
    const locked = await pairedCall('code-rei-adapter-host', 'GET', '/v1/signing/session')
    expect(locked).toMatchObject({
      status: 200,
      body: { schema_version: 1, kind: 'key_vault.signer_session.locked' },
    })
    expect(JSON.stringify(locked.body)).not.toMatch(/token|private|dek/iu)

    const unlocked = {
      schema_version: 1 as const,
      kind: 'key_vault.signer_session.unlocked' as const,
      signer_session_id: IDS.signer,
      unlock_epoch: 1,
      signer_binding_revision: 1,
      signer_binding_sha256: 'a'.repeat(64),
      key_id: 'device-ed25519',
      public_key_base64url: Buffer.alloc(32, 7).toString('base64url'),
    }
    expect(await pairedCall('key-vault-desktop', 'PUT', '/v1/signing/session', unlocked))
      .toMatchObject({ status: 200, body: unlocked })
    const published = await pairedCall('code-rei-adapter-host', 'GET', '/v1/signing/session')
    expect(published).toMatchObject({ status: 200, body: unlocked })
    expect(JSON.stringify(published.body)).not.toMatch(/token|private_key|dek/iu)

    expect((await pairedCall('code-rei-adapter-host', 'PUT', '/v1/signing/session', unlocked)).status).toBe(403)
    expect((await pairedCall('key-vault-desktop', 'GET', '/v1/signing/session')).status).toBe(403)
    expect((await pairedCall('key-vault-desktop', 'PUT', '/v1/signing/session', { ...unlocked, token: 'no' })).status).toBe(400)

    const nextEpoch = { ...unlocked, signer_session_id: IDS.lease, unlock_epoch: 2, signer_binding_revision: 2 }
    expect((await pairedCall('key-vault-desktop', 'PUT', '/v1/signing/session', nextEpoch)).status).toBe(200)
    const replacementKey = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x!
    const replacement = { ...nextEpoch, unlock_epoch: 3, public_key_base64url: replacementKey }
    expect((await pairedCall('key-vault-desktop', 'PUT', '/v1/signing/session', replacement)).status).toBe(409)
    expect(await pairedCall('code-rei-adapter-host', 'GET', '/v1/signing/session'))
      .toMatchObject({ status: 200, body: nextEpoch })
    expect((await pairedCall('key-vault-desktop', 'PUT', '/v1/signing/session', {
      schema_version: 1, kind: 'key_vault.signer_session.locked',
    })).status).toBe(200)
    expect(await pairedCall('code-rei-adapter-host', 'GET', '/v1/signing/session'))
      .toMatchObject({ status: 200, body: nextEpoch })
    expect((await pairedCall('key-vault-desktop', 'PUT', '/v1/signing/session', {
      schema_version: 1, kind: 'key_vault.signer_session.locked',
      unlock_epoch: 2, signer_binding_revision: 2,
    })).status).toBe(200)
    expect(await pairedCall('code-rei-adapter-host', 'GET', '/v1/signing/session'))
      .toMatchObject({ status: 200, body: { kind: 'key_vault.signer_session.locked' } })
    expect(await pairedCall('key-vault-desktop', 'PUT', '/v1/signing/session', replacement))
      .toMatchObject({ status: 200, body: replacement })
  })

  it('rejects raw Ed25519 public keys that are not canonical 32 bytes', async () => {
    const unlocked = {
      schema_version: 1 as const,
      kind: 'key_vault.signer_session.unlocked' as const,
      signer_session_id: IDS.signer,
      unlock_epoch: 1,
      signer_binding_revision: 1,
      signer_binding_sha256: 'a'.repeat(64),
      key_id: 'device-ed25519',
      public_key_base64url: Buffer.alloc(32, 7).toString('base64url'),
    }
    for (const bytes of [31, 33, 64]) {
      expect((await pairedCall('key-vault-desktop', 'PUT', '/v1/signing/session', {
        ...unlocked,
        public_key_base64url: Buffer.alloc(bytes, 7).toString('base64url'),
      })).status).toBe(400)
    }
    expect(await pairedCall('code-rei-adapter-host', 'GET', '/v1/signing/session'))
      .toMatchObject({ status: 200, body: { kind: 'key_vault.signer_session.locked' } })
  })

  it('orders LOCKED and UNLOCKED by unlock_epoch then signer_binding_revision', async () => {
    const unlocked = {
      schema_version: 1 as const,
      kind: 'key_vault.signer_session.unlocked' as const,
      signer_session_id: IDS.signer,
      unlock_epoch: 2,
      signer_binding_revision: 2,
      signer_binding_sha256: 'a'.repeat(64),
      key_id: 'device-ed25519',
      public_key_base64url: Buffer.alloc(32, 7).toString('base64url'),
    }
    expect((await pairedCall('key-vault-desktop', 'PUT', '/v1/signing/session', unlocked)).status).toBe(200)
    expect((await pairedCall('key-vault-desktop', 'PUT', '/v1/signing/session', {
      ...unlocked, unlock_epoch: 1, signer_binding_revision: 9,
    })).status).toBe(200)
    expect(await pairedCall('code-rei-adapter-host', 'GET', '/v1/signing/session'))
      .toMatchObject({ status: 200, body: unlocked })

    expect((await pairedCall('key-vault-desktop', 'PUT', '/v1/signing/session', {
      schema_version: 1, kind: 'key_vault.signer_session.locked',
      unlock_epoch: 1, signer_binding_revision: 1,
    })).status).toBe(200)
    expect(await pairedCall('code-rei-adapter-host', 'GET', '/v1/signing/session'))
      .toMatchObject({ status: 200, body: unlocked })

    expect((await pairedCall('key-vault-desktop', 'PUT', '/v1/signing/session', {
      schema_version: 1, kind: 'key_vault.signer_session.locked',
      unlock_epoch: 2, signer_binding_revision: 2,
    })).status).toBe(200)
    expect(await pairedCall('code-rei-adapter-host', 'GET', '/v1/signing/session'))
      .toMatchObject({ status: 200, body: { kind: 'key_vault.signer_session.locked' } })

    expect((await pairedCall('key-vault-desktop', 'PUT', '/v1/signing/session', unlocked)).status).toBe(200)
    expect(await pairedCall('code-rei-adapter-host', 'GET', '/v1/signing/session'))
      .toMatchObject({ status: 200, body: { kind: 'key_vault.signer_session.locked' } })
  })
})
