import { createHash, randomBytes } from 'node:crypto'
import { mkdtempSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync, existsSync } from 'node:fs'
import { request as httpRequest } from 'node:http'
import type { Server } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import {
  bodySha256, challengeIssueHeaders, requestProof, responseProof, serverChallengeProof, type BrokerChallenge,
} from '../broker/src/challenge-auth'
import { AppPairingStore } from '../broker/src/app-pairing'
import type { BrokerConfig } from '../broker/src/config'
import { createHttpBridge, listenHttpBridge } from '../broker/src/http-bridge'
import { SigningBrokerService } from '../broker/src/signing-service'
import { SigningQueue } from '../broker/src/signing-queue'
import { BrokerStore } from '../broker/src/store'
import { VaultSignerHolder } from '../src/core/deviceIdentity'
import { prepareDeviceSigner, projectVerifiedEd25519Raw32 } from '../src/core/deviceSigningKey'
import { lockedSignerSession, validateSigningRequest, type NativeSigningBridge, type PublicSignerSession } from '../src/core/codeReiSigningBridge'
import type { DeviceLocalSigningKeyRow, DeviceLocalStore, DeviceLocalUnlockStateRow } from '../src/storage/deviceLocalStore'
import type { SigningStateSnapshot } from '../src/sync/signingState'
import { codeReiSigningFailure, startUnlockedCodeReiSigning } from '../src/features/security/codeReiSigning'
import { createLockedSigningAuthority } from '../src/sync/signingState'
import { applyVaultLock, applyVaultWindowLock, stopVaultSigning } from '../src/features/security/autoLock'
import { respondToOsLock } from '../src/features/security/osLock'
import { renewSigningUnlock, signingDeadlineExpired } from '../src/features/security/signingLifetime'
import type { VaultSession } from '../src/storage/vaultPersistence'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'

// CR-BUG-0170: the desktop app unlocked the vault but never started the Code:Rei signing pump, so the
// broker kept answering key_vault.signer_session.locked and the Code:Rei resident never started.
// This drives a real broker over loopback HTTP as key-vault-desktop and reads it back as code-rei-adapter-host.

const ROOT_TOKEN = Buffer.alloc(32, 33)
const DEVICE = '77777777-7777-4777-8777-777777777777'
type Reply = { status: number; headers: Record<string, string | string[] | undefined>; text: string; body: unknown }
type AppId = 'code-rei-adapter-host' | 'key-vault-desktop'

/** DeviceLocalStore on a real JSON file in a temporary directory. */
function fileDeviceLocalStore(path: string): DeviceLocalStore {
  const read = (): { signingKeys: unknown[]; unlockState?: unknown } =>
    existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')) : { signingKeys: [] }
  const write = (value: { signingKeys: unknown[]; unlockState?: unknown }) => writeFileSync(path, JSON.stringify(value))
  const same = (left: unknown, right: unknown) => JSON.stringify(left) === JSON.stringify(right)
  return {
    async listSigningKeys() { return read().signingKeys },
    async initialize(record: DeviceLocalSigningKeyRow, unlockState: DeviceLocalUnlockStateRow) {
      const current = read()
      if (current.signingKeys.length !== 0 || current.unlockState !== undefined) return false
      write({ signingKeys: [record], unlockState })
      return true
    },
    async getUnlockState() { return read().unlockState },
    async compareAndSwapUnlockState(_deviceId: string, expected: DeviceLocalUnlockStateRow | null, next: DeviceLocalUnlockStateRow) {
      const current = read()
      if (expected === null ? current.unlockState !== undefined : !same(current.unlockState, expected)) return false
      write({ ...current, unlockState: next })
      return true
    },
    async rotateSigningKey(expectedKey: DeviceLocalSigningKeyRow, expectedState: DeviceLocalUnlockStateRow,
      nextKey: DeviceLocalSigningKeyRow, nextState: DeviceLocalUnlockStateRow) {
      const current = read()
      if (current.signingKeys.length !== 1 || !same(current.signingKeys[0], expectedKey) || !same(current.unlockState, expectedState)) return false
      write({ signingKeys: [nextKey], unlockState: nextState })
      return true
    },
  }
}

describe('Code:Rei signing follows the vault lock (CR-BUG-0170)', () => {
  let directory = ''
  let server: Server
  let config: BrokerConfig
  const appTokens = new Map<AppId, Buffer>()

  beforeEach(async () => {
    directory = mkdtempSync(join(tmpdir(), 'kv-cr0170-'))
    const pairingStatePath = join(directory, 'paired-apps.json')
    const pairings = new AppPairingStore(pairingStatePath)
    await pairings.prepareTokenKey(true)
    // Both HTTP clients run in this test process. Register the executable the broker will observe.
    const identity = { path: process.execPath, sha256: createHash('sha256').update(readFileSync(process.execPath)).digest('hex') }
    for (const appId of ['code-rei-adapter-host', 'key-vault-desktop'] as const) {
      const { pairingId } = pairings.request({ appId, displayName: appId, identity })
      expect(pairings.report(pairingId, 'approve').persisted).toBe(true)
      const { token } = pairings.claim(pairingId, identity)
      if (!token) throw new Error(`No token issued for ${appId}`)
      appTokens.set(appId, Buffer.from(token, 'base64url'))
    }
    const queuePath = join(directory, 'signing-queue')
    mkdirSync(queuePath)
    const queue = new SigningQueue(queuePath, { syncDirectory: () => {}, renameFile: (from, to) => renameSync(from, to) })
    config = { port: 0, token: ROOT_TOKEN, pairingStatePath }
    server = createHttpBridge(config, new BrokerStore(), new SigningBrokerService(queue))
    config.port = (await listenHttpBridge(server, 0)).port
  })

  afterEach(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()))
    rmSync(directory, { recursive: true, force: true })
  })

  function raw(method: string, path: string, body: unknown, headers: Record<string, string>): Promise<Reply> {
    const payload = body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body), 'utf8')
    return new Promise((resolve, reject) => {
      const request = httpRequest({ host: '127.0.0.1', port: config.port, method, path, headers: {
        host: `127.0.0.1:${config.port}`,
        ...(body === undefined ? {} : { 'content-type': 'application/json', 'content-length': String(payload.length) }),
        ...headers,
      } }, (response) => {
        const chunks: Buffer[] = []
        response.on('data', (chunk: Buffer) => chunks.push(chunk))
        response.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8')
          resolve({ status: response.statusCode ?? 0, headers: response.headers, text, body: text === '' ? undefined : JSON.parse(text) })
        })
      })
      request.on('error', reject)
      if (body !== undefined) request.write(payload)
      request.end()
    })
  }

  async function paired(appId: AppId, method: string, path: string, body?: unknown): Promise<Reply> {
    const token = appTokens.get(appId)
    if (!token) throw new Error(`No pairing token for ${appId}`)
    const clientNonce = randomBytes(24).toString('base64url')
    // The desktop signs issuance as broker_client.rs does. The Code:Rei adapter
    // is still an explicitly supported legacy client and requests its challenge without that proof.
    const issueHeaders = appId === 'key-vault-desktop'
      ? challengeIssueHeaders(token, 'local', `local-app:${appId}`, clientNonce)
      : {}
    const issued = await raw('GET', `/v1/auth/challenge?client=local&clientNonce=${clientNonce}&app=${appId}`, undefined, issueHeaders)
    expect(issued.status, `auth challenge for ${appId}`).toBe(200)
    const challenge = issued.body as BrokerChallenge & { serverProof: string }
    expect(challenge.serverProof).toBe(serverChallengeProof(token, challenge))
    const hash = bodySha256(body === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(body), 'utf8'))
    const response = await raw(method, path, body, {
      'x-kv-app-id': appId, 'x-kv-auth-version': '1', 'x-kv-boot-id': challenge.bootId,
      'x-kv-challenge': challenge.challengeNonce, 'x-kv-client-nonce': clientNonce,
      'x-kv-expires-at': String(challenge.expiresAt), 'x-kv-body-sha256': hash,
      'x-kv-signature': requestProof(token, challenge, method, path, hash),
    })
    expect(response.headers['x-kv-response-proof'])
      .toBe(responseProof(token, challenge, response.status, bodySha256(Buffer.from(response.text, 'utf8'))))
    return response
  }

  /** The desktop side over loopback HTTP, signed as key-vault-desktop (what src-tauri/src/signing_bridge.rs does natively). */
  function desktopBridge(): NativeSigningBridge {
    let last: PublicSignerSession | undefined
    const ok = async (reply: Promise<Reply>) => {
      const value = await reply
      if (value.status !== 200) throw new Error(`BROKER_HTTP_${value.status}`)
      return value.body
    }
    return {
      pairingStep: async () => {
        await ok(paired('key-vault-desktop', 'GET', '/v1/signing/requests/pending'))
        return { state: 'PAIRED' }
      },
      pending: async () => ((await ok(paired('key-vault-desktop', 'GET', '/v1/signing/requests/pending'))) as { requests: unknown[] }).requests,
      submit: (terminal) => ok(paired('key-vault-desktop', 'POST', `/v1/signing/requests/${terminal.request_id}/result`, terminal)),
      publishSession: (session) => { last = session; return ok(paired('key-vault-desktop', 'PUT', '/v1/signing/session', session)) },
      clearSession: () => ok(paired('key-vault-desktop', 'PUT', '/v1/signing/session', lockedSignerSession(last))),
    }
  }

  async function preparedSigner() {
    const holder = new VaultSignerHolder()
    const prepared = await prepareDeviceSigner(holder, fileDeviceLocalStore(join(directory, 'device-local.json')),
      crypto.getRandomValues(new Uint8Array(32)), DEVICE)
    const snapshot: SigningStateSnapshot = {
      revision: 3,
      currentDevice: { organizationId: 'org', userId: 'user', deviceId: DEVICE },
      activeSigningKey: { organizationId: 'org', userId: 'user', deviceId: DEVICE, signingKeyId: prepared.signingKeyId,
        // The sync server keeps the raw 32-byte key (what ensureSigningState and buildTerminal compare with).
        keyGeneration: prepared.keyGeneration, publicKeyBase64Url: projectVerifiedEd25519Raw32(prepared.publicKeyBase64Url),
        minimumUnlockEpoch: 1, registryRevision: 3, rowSha256: 'b'.repeat(64) },
      minimumUnlockEpoch: 1, revokedDeviceIds: [], revokedSigningKeyIds: [], snapshotSha256: 'c'.repeat(64),
    }
    return { holder, prepared, snapshot }
  }

  async function sessionSeenByCodeRei(kind: string) {
    for (let attempt = 0; attempt < 100; attempt += 1) {
      const reply = await paired('code-rei-adapter-host', 'GET', '/v1/signing/session')
      if ((reply.body as { kind?: string }).kind === kind) return reply.body as Record<string, unknown>
      await new Promise((resolve) => setTimeout(resolve, 20))
    }
    throw new Error(`Code:Rei never saw ${kind}`)
  }

  it('publishes the unlocked signer session once the vault is unlocked, and locked again on lock', async () => {
    expect(await sessionSeenByCodeRei('key_vault.signer_session.locked')).toMatchObject({ schema_version: 1 })
    const { holder, prepared, snapshot } = await preparedSigner()

    const pump = await startUnlockedCodeReiSigning({ holder, prepared, initialAuthority: snapshot,
      readAuthority: async () => snapshot, bridge: desktopBridge(), pollIntervalMs: 20 })

    const unlocked = await sessionSeenByCodeRei('key_vault.signer_session.unlocked')
    expect(unlocked).toMatchObject({ unlock_epoch: prepared.unlockEpoch, key_id: prepared.signingKeyId })
    expect(JSON.stringify(unlocked)).not.toMatch(/private|dek|token/iu)

    // The broker only goes back to locked for a lock of the same epoch, and shows Code:Rei the bare locked form.
    await pump.stop()
    expect(await sessionSeenByCodeRei('key_vault.signer_session.locked')).toEqual({ schema_version: 1, kind: 'key_vault.signer_session.locked' })
  })

  /** Enqueues one real signing request as Code:Rei, bound to the session the desktop published. */
  async function enqueueAsCodeRei(session: Record<string, unknown>, ttlMs: number, response?: {
    path: string
    command: Record<string, unknown>
    expectedStatus: number
    version?: 1 | 2
    validateMalformed?: boolean
  }): Promise<string> {
    const requestId = crypto.randomUUID()
    const body = response
      ? { schema_version: 1, request_id: requestId, realm_id: crypto.randomUUID(),
          expected_kernel_generation: 1, command: response.command }
      : { request_id: requestId }
    const raw = Buffer.from(JSON.stringify(body), 'utf8')
    const sha = (bytes: Buffer) => createHash('sha256').update(bytes).digest('hex')
    const issued = Date.now()
    const fields = {
      schema_version: response?.version ?? 1, kind: 'key_vault.signing.request.compact',
      signer_session_id: session.signer_session_id, lease_session_id: crypto.randomUUID(),
      unlock_epoch: session.unlock_epoch, signer_binding_revision: session.signer_binding_revision,
      signer_binding_sha256: session.signer_binding_sha256, ipc_schema_version: response?.version ?? 1, request_id: requestId,
      client_id: crypto.randomUUID(), key_id: session.key_id, nonce: randomBytes(24).toString('base64url'),
      issued_at_unix_ms: issued, expires_at_unix_ms: issued + ttlMs, method: 'POST',
      path: response?.path ?? '/v1/board-projection/cursor/query', body_sha256: sha(raw),
      kernel_instance_id: crypto.randomUUID(), kernel_generation: 1, deadline_unix_ms: issued + ttlMs,
      request_body_bytes_base64url: raw.toString('base64url'),
    }
    const uint32 = (value: number) => {
      const bytes = Buffer.alloc(4)
      bytes.writeUInt32BE(value)
      return bytes
    }
    const uint64 = (value: number) => {
      const bytes = Buffer.alloc(8)
      bytes.writeBigUInt64BE(BigInt(value))
      return bytes
    }
    const text = (value: unknown) => {
      const bytes = Buffer.from(String(value))
      return Buffer.concat([uint32(bytes.length), bytes])
    }
    const domain = Buffer.from('code-rei-ipc-request-v1\0')
    const canonical = Buffer.concat(response?.validateMalformed ? [domain, randomBytes(32)] : [
      domain, uint32(fields.ipc_schema_version),
      text(fields.request_id), text(fields.client_id), text(fields.key_id), text(fields.nonce),
      uint64(fields.issued_at_unix_ms), uint64(fields.expires_at_unix_ms),
      text(fields.method), text(fields.path), text(fields.kernel_instance_id), uint64(fields.kernel_generation),
      text(fields.body_sha256),
    ])
    const request = {
      ...fields,
      canonical_request_sha256: sha(canonical),
    }
    if (response?.validateMalformed) {
      await expect(validateSigningRequest(request)).rejects.toThrow('SIGNING_REQUEST_HASH_MISMATCH')
      return requestId
    }
    const reply = await paired('code-rei-adapter-host', 'POST', '/v1/signing/requests', request)
    expect(reply.status).toBe(response?.expectedStatus ?? 202)
    return requestId
  }

  async function stateSeenByCodeRei(requestId: string, until: (body: Record<string, unknown>) => boolean) {
    for (let attempt = 0; attempt < 200; attempt += 1) {
      const reply = await paired('code-rei-adapter-host', 'GET', `/v1/signing/requests/${requestId}/result`)
      if (reply.status === 200 && until(reply.body as Record<string, unknown>)) return reply.body as Record<string, unknown>
      await new Promise((resolve) => setTimeout(resolve, 20))
    }
    throw new Error(`Code:Rei never saw the awaited state of ${requestId}`)
  }

  async function realSigningAuthority(prepared: Awaited<ReturnType<typeof prepareDeviceSigner>>, cleanup: (fn: () => Promise<void>) => void) {
    expect(await xserverPhpAvailable(), 'PHP と MariaDB が必要です').toBe(true)
    // These lifecycle cases use the release queue path. Unlike the older protocol cases,
    // no filesystem operation is replaced when the broker runs on Windows.
    const queuePath = join(directory, 'signing-queue')
    const helperPath = join(process.env.CARGO_TARGET_DIR ?? join(import.meta.dirname, '..', 'src-tauri', 'target'),
      'debug', 'key-vault-atomic-replace.exe')
    const atomicReplaceHelper = process.platform === 'win32'
      ? { path: helperPath, sha256: createHash('sha256').update(readFileSync(helperPath)).digest('hex') }
      : undefined
    await new Promise<void>(resolve => server.close(() => resolve()))
    server = createHttpBridge(config, new BrokerStore(), new SigningBrokerService(new SigningQueue(queuePath, { atomicReplaceHelper })))
    config.port = (await listenHttpBridge(server, 0)).port
    const php = await startXServerPhp({ after: cleanup }, { allowedOrigins: ['https://key-vault.test'] })
    const organizationId = crypto.randomUUID()
    const userId = crypto.randomUUID()
    const deviceToken = randomBytes(32).toString('base64url')
    const publicKey = projectVerifiedEd25519Raw32(prepared.publicKeyBase64Url)
    await php.install({ format: 'key-vault-xserver-bootstrap', version: 1, bootstrap: {
      organizationId, organizationName: 'Test', ownerUserId: userId, ownerEmail: 'owner@example.test',
      ownerDisplayName: 'Owner', ownerDeviceId: prepared.deviceId, ownerDeviceName: 'Device',
      ownerDeviceToken: deviceToken, encryptedManagementKey: {},
      ownerSigningKey: { signingKeyId: prepared.signingKeyId, publicKey, generation: prepared.keyGeneration },
    } })
    const register = async (epoch: number, revision: number) => {
      const reply = await fetch(`${php.baseUrl}/v1/devices/${prepared.deviceId}/signing-key`, {
        method: 'PUT', headers: { Authorization: `Bearer ${deviceToken}`, 'Content-Type': 'application/json', 'If-Match': String(revision) },
        body: JSON.stringify({
          operation_id: crypto.randomUUID(), signing_key_id: prepared.signingKeyId, key_generation: prepared.keyGeneration,
          algorithm: 'Ed25519', public_key_base64url: publicKey, minimum_unlock_epoch: epoch,
        }),
      })
      expect(reply.status, await reply.text()).toBe(200)
    }
    await register(prepared.unlockEpoch, 0)
    const lifetime = new AbortController()
    cleanup(async () => { lifetime.abort() })
    const readAuthority = createLockedSigningAuthority({ baseUrl: php.baseUrl, deviceToken },
      { organizationId, userId, ownerUserId: userId, role: 'owner' }, () => !lifetime.signal.aborted, lifetime.signal)
    return { readAuthority, register }
  }

  it('keeps signing after window lock and publishes locked after deadline, OS lock, suspend and manual lock', async ({ onTestFinished }) => {
    const holder = new VaultSignerHolder()
    const localStore = fileDeviceLocalStore(join(directory, 'lifecycle-device.json'))
    const dek = crypto.getRandomValues(new Uint8Array(32))
    let prepared = await prepareDeviceSigner(holder, localStore, dek, DEVICE)
    const { readAuthority, register } = await realSigningAuthority(prepared, onTestFinished)
    const start = async (duration: number) => {
      const initialAuthority = await readAuthority()
      let { unlock } = renewSigningUnlock(null, DEVICE, duration)
      const pump = await startUnlockedCodeReiSigning({
        // The Windows queue test uses the broker's real challenge budget for the whole lifecycle.
        holder, prepared, initialAuthority, readAuthority, bridge: desktopBridge(), pollIntervalMs: 250,
        canSign: () => {
          if (!signingDeadlineExpired(unlock.deadline)) return true
          void stopVaultSigning(holder, () => pump.stop())
          return false
        },
      })
      onTestFinished(() => pump.stop())
      return {
        pump, binding: await sessionSeenByCodeRei('key_vault.signer_session.unlocked'),
        reopen: () => {
          const renewed = renewSigningUnlock(unlock, DEVICE, duration)
          unlock = renewed.unlock
          return renewed.reuse
        },
      }
    }
    const { pump, binding, reopen } = await start(3_000)
    const vault = { shared: { dek: crypto.getRandomValues(new Uint8Array(32)) }, personal: { dek: dek.slice() } } as VaultSession
    const iv = randomBytes(12)
    const encryptionKey = await crypto.subtle.importKey('raw', vault.personal.dek, 'AES-GCM', false, ['encrypt'])
    const encryptedEntry = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, encryptionKey, Buffer.from('test entry'))
    applyVaultWindowLock(vault, () => undefined)
    expect(vault.shared.dek.every(byte => byte === 0) && vault.personal.dek.every(byte => byte === 0)).toBe(true)
    const discardedKey = await crypto.subtle.importKey('raw', vault.personal.dek, 'AES-GCM', false, ['decrypt'])
    await expect(crypto.subtle.decrypt({ name: 'AES-GCM', iv }, discardedKey, encryptedEntry)).rejects.toThrow()
    const first = await enqueueAsCodeRei(binding, 5_000)
    await stateSeenByCodeRei(first, body => body.kind === 'key_vault.signing.result')
    expect(reopen()).toBe(true)
    expect(await sessionSeenByCodeRei('key_vault.signer_session.unlocked')).toEqual(binding)
    await expect.poll(async () => (await paired('code-rei-adapter-host', 'GET', '/v1/signing/session')).body,
      { interval: 100, timeout: 8_000 }).toMatchObject({ kind: 'key_vault.signer_session.locked' })
    expect(holder.unlocked).toBe(false)
    await pump.stop()

    for (const reason of ['locked', 'suspending', 'manual'] as const) {
      const previousEpoch = prepared.unlockEpoch
      prepared = await prepareDeviceSigner(holder, localStore, dek, DEVICE)
      const prior = await readAuthority()
      await register(prepared.unlockEpoch, prior.revision)
      const { pump, binding: next } = await start(10_000)
      expect(next.unlock_epoch).toBeGreaterThan(previousEpoch)
      expect(next.signer_session_id).not.toBe(binding.signer_session_id)
      const stop = () => { void stopVaultSigning(holder, () => pump.stop()) }
      const fullLock = () => { void applyVaultLock(vault, holder, () => pump.stop(), () => undefined) }
      if (reason === 'manual') fullLock()
      else respondToOsLock(reason, false, fullLock, stop)
      await sessionSeenByCodeRei('key_vault.signer_session.locked')
      expect(holder.unlocked).toBe(false)
    }
  }, 120_000)

  it('rejects a malformed canonical signing frame before signing', async () => {
    const { holder, prepared, snapshot } = await preparedSigner()
    const pump = await startUnlockedCodeReiSigning({ holder, prepared, initialAuthority: snapshot,
      readAuthority: async () => snapshot, bridge: desktopBridge(), pollIntervalMs: 20 })
    try {
      const session = await sessionSeenByCodeRei('key_vault.signer_session.unlocked')
      const replyTo = crypto.randomUUID()
      await enqueueAsCodeRei(session, 5_000, {
        path: '/v2/mailbox/' + replyTo + '/respond',
        command: { kind: 'commander_response.write.v2', response: { message: { in_reply_to: replyTo } } },
        expectedStatus: 0, validateMalformed: true,
      })
    } finally {
      await pump.stop()
    }
  })

  it('checks the response route against the command inside the signed body', async () => {
    const { holder, prepared, snapshot } = await preparedSigner()
    const pump = await startUnlockedCodeReiSigning({ holder, prepared, initialAuthority: snapshot,
      readAuthority: async () => snapshot, bridge: desktopBridge(), pollIntervalMs: 20 })
    try {
      const session = await sessionSeenByCodeRei('key_vault.signer_session.unlocked')
      const replyTo = crypto.randomUUID()
      const path = `/v2/mailbox/${replyTo}/respond`
      const command = { kind: 'commander_response.write.v2', response: { message: { in_reply_to: replyTo } } }
      const requestId = await enqueueAsCodeRei(session, 5_000, { path, command, expectedStatus: 202 })
      await stateSeenByCodeRei(requestId, (body) => body.kind === 'key_vault.signing.result')
      await enqueueAsCodeRei(session, 5_000, {
        path, command: { ...command, response: { message: { in_reply_to: crypto.randomUUID() } } },
        expectedStatus: 400,
      })
    } finally {
      await pump.stop()
    }
  })

  it('keeps a locked-window approval pending while automatic signing continues', async ({ onTestFinished }) => {
    const { holder, prepared } = await preparedSigner()
    const { readAuthority } = await realSigningAuthority(prepared, onTestFinished)
    let windowOpen = false
    let waiting = 0
    let waitingPolls = 0
    const notifications: string[] = []
    const approvalDeclined = new Set<string>()
    const pump = await startUnlockedCodeReiSigning({ holder, prepared, initialAuthority: await readAuthority(),
      readAuthority, bridge: desktopBridge(), pollIntervalMs: 250,
      canConfirmApproval: () => windowOpen,
      onApprovalWaiting: count => {
        waiting = count
        if (count > 0) waitingPolls += 1
      },
      onApprovalDeferred: id => notifications.push(id),
      onRequestFailure: ({ requestId, code }) => {
        if (code === 'SIGNING_APPROVAL_DECLINED') approvalDeclined.add(requestId)
      },
    })
    try {
      const session = await sessionSeenByCodeRei('key_vault.signer_session.unlocked')
      const replyTo = crypto.randomUUID()
      const requestId = await enqueueAsCodeRei(session, 10_000, {
        path: '/v2/mailbox/' + replyTo + '/respond', version: 2, expectedStatus: 202,
        command: { kind: 'commander_response.write.v2', response: { message: { in_reply_to: replyTo } }, approval_kind: 'deletion' },
      })
      const automatic = await enqueueAsCodeRei(session, 10_000)
      await stateSeenByCodeRei(automatic, body => body.kind === 'key_vault.signing.result')
      await expect.poll(() => waitingPolls, { timeout: 5_000 }).toBeGreaterThanOrEqual(2)
      expect(waiting).toBe(1)
      expect((await desktopBridge().pending()).some(value => (value as { request_id?: string }).request_id === requestId)).toBe(true)
      expect(notifications).toEqual([requestId])
      expect(approvalDeclined.size).toBe(0)
      windowOpen = true
      // This process has no Windows Hello prompt. Reaching the fail-closed approval
      // path only after reopening proves the request was deferred, not already declined.
      await expect.poll(() => approvalDeclined.has(requestId), { timeout: 5_000 }).toBe(true)
    } finally {
      await pump.stop()
    }
  }, 120_000)

  it('requires one fresh confirmation for an irreversible approval', async () => {
    const { holder, prepared, snapshot } = await preparedSigner()
    const confirmApproval = async (kind: string) => {
      calls.push(kind)
      return kind === 'deletion'
    }
    const calls: string[] = []
    const declinedRequest = Promise.withResolvers<string>()
    const pump = await startUnlockedCodeReiSigning({ holder, prepared, initialAuthority: snapshot,
      readAuthority: async () => snapshot, bridge: desktopBridge(), pollIntervalMs: 20, confirmApproval,
      onRequestFailure: ({ requestId, code }) => {
        if (code === 'SIGNING_APPROVAL_DECLINED') declinedRequest.resolve(requestId)
      } })
    try {
      const session = await sessionSeenByCodeRei('key_vault.signer_session.unlocked')
      const replyTo = crypto.randomUUID()
      const path = `/v2/mailbox/${replyTo}/respond`
      const command = { kind: 'commander_response.write.v2', response: { message: { in_reply_to: replyTo } },
        approval_kind: 'deletion' }
      await enqueueAsCodeRei(session, 5_000, { path, command, expectedStatus: 400 })
      const approved = await enqueueAsCodeRei(session, 5_000, { path, command, version: 2, expectedStatus: 202 })
      await stateSeenByCodeRei(approved, (body) => body.kind === 'key_vault.signing.result')
      const declined = await enqueueAsCodeRei(session, 60_000, {
        path, command: { ...command, approval_kind: 'force_merge' }, version: 2, expectedStatus: 202,
      })
      expect(await declinedRequest.promise).toBe(declined)
      expect(await stateSeenByCodeRei(declined, () => true)).toMatchObject({ kind: 'key_vault.signing.pending' })
      expect(calls).toEqual(['deletion', 'force_merge'])
    } finally {
      await pump.stop()
    }
  })

  it.each(['lock', 'expiry'] as const)('discards confirmation after %s', async (stopReason) => {
    const { holder, prepared, snapshot } = await preparedSigner()
    const opened = Promise.withResolvers<void>()
    const confirmed = Promise.withResolvers<boolean>()
    const pump = await startUnlockedCodeReiSigning({ holder, prepared, initialAuthority: snapshot,
      readAuthority: async () => snapshot, bridge: desktopBridge(), pollIntervalMs: 20,
      confirmApproval: () => { opened.resolve(); return confirmed.promise } })
    try {
      const session = await sessionSeenByCodeRei('key_vault.signer_session.unlocked')
      const replyTo = crypto.randomUUID()
      const requestId = await enqueueAsCodeRei(session, stopReason === 'lock' ? 60_000 : 3_000, {
        path: `/v2/mailbox/${replyTo}/respond`,
        command: { kind: 'commander_response.write.v2', response: { message: { in_reply_to: replyTo } },
          approval_kind: 'deletion' },
        version: 2,
        expectedStatus: 202,
      })
      await opened.promise
      if (stopReason === 'lock') {
        await pump.stop()
        confirmed.resolve(true)
        expect(await stateSeenByCodeRei(requestId, () => true)).toMatchObject({ kind: 'key_vault.signing.pending' })
      } else {
        await stateSeenByCodeRei(requestId, (body) => body.kind === 'key_vault.signing.broker_refusal')
        confirmed.resolve(true)
        expect(await stateSeenByCodeRei(requestId, () => true)).toMatchObject({ reason: 'EXPIRED' })
      }
    } finally {
      confirmed.resolve(false)
      await pump.stop()
    }
  }, 15_000)

  // Every Code:Rei request once ended in refusal=EXPIRED while the desktop was unlocked and polling.
  // The pump swallowed each failure, so nothing said which step refused.
  it('reports the reason a request could not be answered, once per request and reason', async () => {
    const { holder, prepared, snapshot } = await preparedSigner()
    const failures: { requestId: string; code: string }[] = []
    const pump = await startUnlockedCodeReiSigning({ holder, prepared, initialAuthority: snapshot,
      readAuthority: async () => { throw new Error('SIGNING_SYNC_NOT_CONFIGURED') },
      bridge: desktopBridge(), pollIntervalMs: 20, onRequestFailure: (failure) => failures.push(failure) })
    const session = await sessionSeenByCodeRei('key_vault.signer_session.unlocked')
    const requestId = await enqueueAsCodeRei(session, 60_000)
    for (let attempt = 0; attempt < 100 && failures.length === 0; attempt += 1) await new Promise((resolve) => setTimeout(resolve, 20))
    // Several more polls of the same pending request must not repeat the same report.
    await new Promise((resolve) => setTimeout(resolve, 200))
    await pump.stop()
    expect(failures).toEqual([{ requestId, code: 'SIGNING_SYNC_NOT_CONFIGURED' }])
  })

  // 2026-12-05: about 20 requests were reported as SIGNING_AUTHORITY_MISMATCH and then answered on a later
  // poll, but one code for six different checks could not say which value had moved.
  it('names which value of the signing authority did not match', async () => {
    const { holder, prepared, snapshot } = await preparedSigner()
    const failures: { requestId: string; code: string }[] = []
    const moved = { ...snapshot, activeSigningKey: { ...snapshot.activeSigningKey, keyGeneration: snapshot.activeSigningKey.keyGeneration + 1 } }
    const pump = await startUnlockedCodeReiSigning({ holder, prepared, initialAuthority: snapshot,
      readAuthority: async () => moved,
      bridge: desktopBridge(), pollIntervalMs: 20, onRequestFailure: (failure) => failures.push(failure) })
    const session = await sessionSeenByCodeRei('key_vault.signer_session.unlocked')
    const requestId = await enqueueAsCodeRei(session, 60_000)
    for (let attempt = 0; attempt < 100 && failures.length === 0; attempt += 1) await new Promise((resolve) => setTimeout(resolve, 20))
    await pump.stop()
    expect(failures).toEqual([{ requestId, code: 'SIGNING_AUTHORITY_MISMATCH_KEY_GENERATION' }])
  })

  // 2026-12-05 13:58-14:37: Code:Rei kept asking with unlock epoch 159 after this desktop had unlocked again.
  // Throwing left every request to expire in silence; the STALE_EPOCH refusal tells Code:Rei to open a new session.
  it('answers a request from an earlier unlock with the STALE_EPOCH refusal', async () => {
    const { holder, prepared, snapshot } = await preparedSigner()
    const failures: { requestId: string; code: string }[] = []
    const pump = await startUnlockedCodeReiSigning({ holder, prepared, initialAuthority: snapshot,
      readAuthority: async () => snapshot,
      bridge: desktopBridge(), pollIntervalMs: 20, onRequestFailure: (failure) => failures.push(failure) })
    const session = await sessionSeenByCodeRei('key_vault.signer_session.unlocked')
    const requestId = await enqueueAsCodeRei({ ...session, unlock_epoch: Number(session.unlock_epoch) + 1 }, 60_000)
    const answered = await stateSeenByCodeRei(requestId, (body) => body.kind === 'key_vault.signing.refusal')
    await pump.stop()
    expect(answered).toMatchObject({ request_id: requestId, applied: false, reason: 'STALE_EPOCH' })
    expect(failures).toEqual([])
  })

  // 13:23-13:37 the same day five failures were only UNKNOWN_ERROR; the error's class name says which kind.
  it('reports the class of an error that carries no code, never its message', async () => {
    const { holder, prepared, snapshot } = await preparedSigner()
    const failures: { requestId: string; code: string }[] = []
    const pump = await startUnlockedCodeReiSigning({ holder, prepared, initialAuthority: snapshot,
      readAuthority: async () => { throw new TypeError('Failed to fetch https://vault.example/secret-path') },
      bridge: desktopBridge(), pollIntervalMs: 20, onRequestFailure: (failure) => failures.push(failure) })
    const session = await sessionSeenByCodeRei('key_vault.signer_session.unlocked')
    const requestId = await enqueueAsCodeRei(session, 60_000)
    for (let attempt = 0; attempt < 100 && failures.length === 0; attempt += 1) await new Promise((resolve) => setTimeout(resolve, 20))
    await pump.stop()
    expect(failures).toEqual([{ requestId, code: 'UNKNOWN_ERROR_TYPEERROR' }])
  })

  // 2026-12-12 01:09 and 01:13 the desktop logged a bare UNKNOWN_ERROR: a Tauri command rejects with a plain
  // string, not an Error, so its code was dropped. A code-shaped string is kept; any other text is not.
  it.each([['SIGNING_NOT_PAIRED', 'SIGNING_NOT_PAIRED'],
    ['pair-request が 409 で返りました https://vault.example/secret-path', 'UNKNOWN_ERROR_STRING']])(
    'keeps the code a desktop command rejected with, and never the text of a plain string (%s)', async (rejection, code) => {
      const { holder, prepared, snapshot } = await preparedSigner()
      const failures: { requestId: string; code: string }[] = []
      const pump = await startUnlockedCodeReiSigning({ holder, prepared, initialAuthority: snapshot,
        readAuthority: async () => { throw rejection },
        bridge: desktopBridge(), pollIntervalMs: 20, onRequestFailure: (failure) => failures.push(failure) })
      const session = await sessionSeenByCodeRei('key_vault.signer_session.unlocked')
      const requestId = await enqueueAsCodeRei(session, 60_000)
      for (let attempt = 0; attempt < 100 && failures.length === 0; attempt += 1) await new Promise((resolve) => setTimeout(resolve, 20))
      await pump.stop()
      expect(failures).toEqual([{ requestId, code }])
    })

  it('a step that never finishes ends at the request deadline, and the pump answers the next request', async () => {
    const { holder, prepared, snapshot } = await preparedSigner()
    const failures: { requestId: string; code: string }[] = []
    let calls = 0
    const signed: string[] = []
    const pump = await startUnlockedCodeReiSigning({ holder, prepared, initialAuthority: snapshot,
      readAuthority: () => { calls += 1; return calls === 1 ? new Promise<SigningStateSnapshot>(() => {}) : Promise.resolve(snapshot) },
      bridge: desktopBridge(), pollIntervalMs: 20, onRequestFailure: (failure) => failures.push(failure),
      onRequestSigned: ({ path }) => signed.push(path) })
    const session = await sessionSeenByCodeRei('key_vault.signer_session.unlocked')
    const stuck = await enqueueAsCodeRei(session, 1_500)
    for (let attempt = 0; attempt < 150 && failures.length === 0; attempt += 1) await new Promise((resolve) => setTimeout(resolve, 20))
    expect(failures).toEqual([{ requestId: stuck, code: 'SIGNING_STEP_TIMEOUT' }])

    const next = await enqueueAsCodeRei(session, 60_000)
    const answered = await stateSeenByCodeRei(next, (body) => body.kind === 'key_vault.signing.result')
    expect(answered).toMatchObject({ request_id: next, key_id: prepared.signingKeyId })
    for (let attempt = 0; attempt < 30 && signed.length === 0; attempt += 1) {
      await new Promise(resolve => setTimeout(resolve, 20))
    }
    await pump.stop()
    expect(signed).toEqual(['/v1/board-projection/cursor/query'])
  })

  it('shows a binding mismatch with the repair offer, and any other failure with its code', () => {
    expect(codeReiSigningFailure(new Error('SIGNING_REGISTRY_BINDING_MISMATCH'), false)).toEqual({
      message: 'アプリの署名に使うこの端末の鍵が同期サーバーの登録と一致しません。', repairAvailable: true })
    expect(codeReiSigningFailure(new Error('CURRENT_DEVICE_UNAVAILABLE'), false)).toEqual({
      message: 'アプリの署名連携を開始できません。この端末が同期サーバーの端末の一覧に見つかりません。この端末の登録が残っているかを管理者に確かめてください。', repairAvailable: false })
    expect(codeReiSigningFailure('x', true)).toEqual({
      message: 'アプリの署名連携を開始できません: UNKNOWN_ERROR', repairAvailable: true })
  })
})
