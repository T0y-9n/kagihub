import { spawn } from 'node:child_process'
import { randomBytes, randomUUID, timingSafeEqual } from 'node:crypto'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import { once } from 'node:events'
import { createConnection, type Socket } from 'node:net'
import type { BrokerConfig } from './config.js'
import { authenticatedBrokerCall, EXTENDED_BROKER_CALL_TIMEOUT_MS } from './challenge-client.js'
import { openDelivery, protectedDeliveryBinding, signReceipt, type DeliveryReceipt, type ProtectedDelivery } from './protected-delivery.js'
import { parseServerInstallDestination } from './server-install-destination.js'
import { classifySshFailure, parseSshHostKey, readKnownSshKeys, scanSshHostKeys, sshInstallOptions, systemOpenSsh, withPinnedKnownHosts, type SshHostKey } from './server-install-host-key.js'
import { BrokerError } from './store.js'
import type { AppIdentity, PendingHandoff } from './types.js'

type InstallCode = 'INSTALLED' | 'CONFLICT' | 'EXPIRED' | 'SSH_IDENTITY_NOT_CONFIGURED' | 'HOST_KEY_REQUIRED' | 'SSH_TIMEOUT_RESULT_UNKNOWN' | 'REMOTE_DIR_MISSING' | 'REMOTE_DEST_IS_DIRECTORY' | 'REMOTE_WRITE_FAILED' | ReturnType<typeof classifySshFailure>
export interface InstallStatus { requestHandle: string; status: 'PENDING_LOCAL_APPROVAL' | 'EXECUTING' | 'FILLED' | 'FAILED' | 'EXPIRED'; resultCode: InstallCode | null }
export interface ServerInstallRequester { appId: string | null; identity: AppIdentity | null }
interface Pending { requestId: string; handoffId: string | null; dest: string; requester: ServerInstallRequester; expiresAt: number; retainUntil: number; status: InstallStatus['status']; resultCode: InstallCode | null; receipt?: DeliveryReceipt }
interface Operation { fingerprint: string; item: Pending; promise: Promise<InstallStatus> | null; attempted: boolean; failure: 'HANDOFF_LOST' | null; timer: NodeJS.Timeout | null }

const APP_ID = 'code-rei-server-install'
const DELIVERY_PATH = '/v1/keyvault/deliver'
const REGISTER_INSTALL_KEY = [
  'umask 077',
  'IFS= read -r entry || exit 4',
  'mkdir -p -- "$HOME/.ssh" || exit 4',
  'file="$HOME/.ssh/authorized_keys"',
  'exec 9>>"$file" || exit 4',
  'flock -x 9 || exit 4',
  'chmod 600 -- "$file" || exit 4',
  "if ! grep -Fxq -- \"$entry\" \"$file\"; then printf '\\n%s\\n' \"$entry\" >&9 || exit 4; fi",
].join('; ')

interface DedicatedKey { nonce: string; publicKey: string }

function readDedicatedKey(value: unknown): DedicatedKey | null {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== 2) return null
  const { nonce, publicKey } = value as Record<string, unknown>
  const key = parseSshHostKey(publicKey)
  return typeof nonce === 'string' && /^[0-9a-f]{32}$/u.test(nonce) && key?.publicKey.startsWith('ssh-ed25519 ')
    ? { nonce, publicKey: key.publicKey } : null
}

function dedicatedPipe(nonce: string, role: 'agent' | 'lease'): string {
  return `\\\\.\\pipe\\Ryuko.KeyVault.ServerInstall.v1.${nonce}.${role}`
}

function reply(response: ServerResponse, code: number, receipt?: DeliveryReceipt): void {
  response.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store' })
  response.end(JSON.stringify(receipt ?? { accepted: false }))
}

/** The path must come from parseServerInstallDestination. */
export function serverInstallCommand(path: string, bytes: number): string {
  const parent = path.slice(0, path.lastIndexOf('/') + 1)
  return [
    'umask 077',
    `test -d '${parent}' || exit 3`,
    `test ! -d '${path}' || exit 5`,
    `temporary=$(mktemp '${parent}.kv.XXXXXXXX') || exit 4`,
    `trap 'rm -f -- "$temporary"' 0`,
    `trap 'exit 4' HUP INT TERM`,
    'cat > "$temporary" || exit 4',
    `test "$(wc -c < "$temporary")" -eq ${bytes} || exit 4`,
    'chmod 600 "$temporary" || exit 4',
    `mv -fT -- "$temporary" '${path}' || exit 4`,
  ].join('; ')
}

export class ServerInstallCoordinator {
  private readonly key = randomBytes(32)
  private readonly requests = new Map<string, Pending>()
  private readonly handles = new Map<string, Pending>()
  private readonly operations = new Map<string, Operation>()
  private receiver: Server | null = null
  private receiverPromise: Promise<void> | null = null
  private port = 0
  private registrationGeneration = 0
  private registrationPromise: Promise<void> | null = null

  constructor(private readonly config: BrokerConfig) {}

  requestInstall(destination: string, entryHint: string | null, operationKey: string,
    requester: ServerInstallRequester = { appId: null, identity: null }): Promise<InstallStatus> {
    const { dest } = parseServerInstallDestination(destination)
    const fingerprint = JSON.stringify([dest, entryHint, requester.appId, requester.identity?.path, requester.identity?.sha256])
    let operation = this.operations.get(operationKey)
    if (operation && !operation.promise && operation.item.retainUntil <= Date.now() && operation.item.status !== 'EXECUTING') {
      if (operation.timer) clearTimeout(operation.timer)
      this.operations.delete(operationKey)
      this.requests.delete(operation.item.requestId)
      if (operation.item.handoffId) this.handles.delete(operation.item.handoffId)
      operation = undefined
    }
    if (operation && operation.fingerprint !== fingerprint) throw new BrokerError('CONFLICT')
    if (!operation) {
      const expiresAt = Date.now() + (this.config.serverInstall?.requestTtlMs ?? 30_000)
      const item: Pending = { requestId: randomUUID(), handoffId: null, dest, requester: structuredClone(requester),
        expiresAt, retainUntil: expiresAt + (this.config.serverInstall?.requestTtlMs ?? 30_000), status: 'PENDING_LOCAL_APPROVAL', resultCode: null }
      operation = { fingerprint, item, promise: null, attempted: false, failure: null, timer: null }
      this.operations.set(operationKey, operation)
    }
    if (operation.failure) return Promise.reject(new BrokerError(operation.failure))
    if (operation.item.handoffId) return Promise.resolve(this.requestStatus(operation.item.handoffId)!)
    if (operation.promise) return operation.promise
    const current = operation
    current.promise = this.start(current, entryHint).finally(() => {
      current.promise = null
      this.scheduleExpiry(operationKey, current)
    })
    return current.promise
  }

  private scheduleExpiry(operationKey: string, operation: Operation): void {
    if (operation.timer) clearTimeout(operation.timer)
    operation.timer = setTimeout(() => {
      if (this.operations.get(operationKey) !== operation) return
      if (operation.promise || operation.item.status === 'EXECUTING' || operation.item.retainUntil > Date.now()) { this.scheduleExpiry(operationKey, operation); return }
      this.operations.delete(operationKey)
      this.requests.delete(operation.item.requestId)
      if (operation.item.handoffId) this.handles.delete(operation.item.handoffId)
    }, Math.max(50, operation.item.retainUntil - Date.now()))
    operation.timer.unref()
  }

  private async start(operation: Operation, entryHint: string | null): Promise<InstallStatus> {
    await this.ensureReceiver()
    const item = operation.item
    this.requests.set(item.requestId, item)
    if (operation.attempted) {
      const found = await this.findPending(item.requestId)
      if (found) return this.acceptHandoff(item, found)
    }
    item.expiresAt = Date.now() + (this.config.serverInstall?.requestTtlMs ?? 30_000)
    item.retainUntil = item.expiresAt + (this.config.serverInstall?.requestTtlMs ?? 30_000)
    const payload = JSON.stringify({
      requestId: item.requestId, purpose: 'server_secret_install', match: { profileHint: entryHint ?? '' }, target: { dest: item.dest }, expiresAt: item.expiresAt,
    })
    const generation = this.registrationGeneration
    operation.attempted = true
    const requestHandoff = async () => {
      try {
        return await authenticatedBrokerCall(this.config, `/v1/apps/${APP_ID}/handoff`, 'POST', payload)
      } catch (error) {
        if (error instanceof Error && error.name === 'AbortError') {
          throw new BrokerError('BROKER_UNAVAILABLE')
        }
        throw error
      }
    }
    let result = await requestHandoff()
    let body = JSON.parse(result.bodyText) as { handoffId?: unknown; error?: unknown }
    if (!result.ok && body.error === 'APP_NOT_REGISTERED') {
      await this.renewRegistration(generation)
      result = await requestHandoff()
      body = JSON.parse(result.bodyText) as { handoffId?: unknown; error?: unknown }
    }
    if (!result.ok && body.error === 'DUPLICATE_REQUEST_ID') {
      const found = await this.findPending(item.requestId)
      if (found) return this.acceptHandoff(item, found)
      operation.failure = 'HANDOFF_LOST'
      item.retainUntil = Math.max(item.retainUntil, Date.now() + (this.config.serverInstall?.requestTtlMs ?? 30_000))
      throw new BrokerError('HANDOFF_LOST')
    }
    if (!result.ok || typeof body.handoffId !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(body.handoffId)) {
      throw new BrokerError('BROKER_UNAVAILABLE')
    }
    return this.acceptHandoff(item, body.handoffId)
  }

  private async findPending(requestId: string): Promise<string | null> {
    const pending = await authenticatedBrokerCall(this.config, '/v1/apps/pending')
    if (!pending.ok) throw new BrokerError('BROKER_UNAVAILABLE')
    const data = JSON.parse(pending.bodyText) as { handoffs?: Array<{ appId: string; requestId: string; handoffId: string }> }
    const found = data.handoffs?.find((handoff) => handoff.appId === APP_ID && handoff.requestId === requestId)
    return found && /^[A-Za-z0-9_-]{43}$/u.test(found.handoffId) ? found.handoffId : null
  }

  private acceptHandoff(item: Pending, handoffId: string): InstallStatus {
    item.handoffId = handoffId
    this.handles.set(handoffId, item)
    return this.publicStatus(item)
  }

  requesterForHandoff(handoff: PendingHandoff): ServerInstallRequester | null {
    if (handoff.appId !== APP_ID || handoff.purpose !== 'server_secret_install') return null
    const item = this.handles.get(handoff.handoffId)
    if (!item || item.requestId !== handoff.requestId || item.dest !== handoff.target?.dest ||
      item.status !== 'PENDING_LOCAL_APPROVAL' || item.expiresAt <= Date.now()) return null
    return structuredClone(item.requester)
  }

  async hostKeysForHandoff(handle: string, includeKnown: boolean) {
    const item = this.handles.get(handle)
    if (!item || item.status !== 'PENDING_LOCAL_APPROVAL' || item.expiresAt <= Date.now()) {
      throw new BrokerError('REQUEST_NOT_FOUND')
    }
    const { host } = parseServerInstallDestination(item.dest)
    const dedicatedKeyRequired = this.config.serverInstall?.dedicatedDestinations?.has(item.dest) ?? false
    if (!dedicatedKeyRequired && !this.config.serverInstall?.identities[host]) return { code: 'SSH_IDENTITY_NOT_CONFIGURED' }
    const observed = await scanSshHostKeys(host).catch(() => [])
    if (item.status !== 'PENDING_LOCAL_APPROVAL' || item.expiresAt <= Date.now()) {
      throw new BrokerError('REQUEST_NOT_FOUND')
    }
    if (!observed.length) return { code: 'SSH_UNREACHABLE' }
    const known = includeKnown ? await readKnownSshKeys(host) : []
    if (known === null) return { code: 'HOST_KEY_REVOKED' }
    if (item.status !== 'PENDING_LOCAL_APPROVAL' || item.expiresAt <= Date.now()) {
      throw new BrokerError('REQUEST_NOT_FOUND')
    }
    return { observed, known, ...(dedicatedKeyRequired ? { dedicatedKeyRequired } : {}) }
  }

  matchesReceiver(handle: string, grant: { deliverUrl?: string; deliverKeyB64?: string }): boolean {
    if (!this.handles.has(handle)) return true
    if (grant.deliverUrl !== `http://127.0.0.1:${this.port}${DELIVERY_PATH}` || !grant.deliverKeyB64) return false
    const key = Buffer.from(grant.deliverKeyB64, 'base64url')
    try {
      return key.length === this.key.length && timingSafeEqual(key, this.key)
    } finally {
      key.fill(0)
    }
  }

  requestStatus(handle: string, pairedAppId: string | null = null): InstallStatus | null {
    const item = this.handles.get(handle)
    if (!item || (pairedAppId !== null && item.requester.appId !== pairedAppId)) return null
    if (item.status === 'PENDING_LOCAL_APPROVAL' && item.expiresAt <= Date.now()) { item.status = 'EXPIRED'; item.resultCode = 'EXPIRED' }
    return this.publicStatus(item)
  }

  private publicStatus(item: Pending): InstallStatus {
    if (!item.handoffId) throw new BrokerError('REQUEST_NOT_FOUND')
    return { requestHandle: item.handoffId, status: item.status, resultCode: item.resultCode }
  }

  private async ensureReceiver(): Promise<void> {
    if (!this.receiverPromise) this.receiverPromise = this.openReceiver().catch((error: unknown) => { this.receiverPromise = null; throw error })
    await this.receiverPromise
  }

  private async openReceiver(): Promise<void> {
    if (!this.receiver) {
      const server = createServer((request, response) => { void this.receive(request, response) })
      await new Promise<void>((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', () => { server.off('error', reject); resolve() }) })
      const address = server.address()
      if (!address || typeof address === 'string') throw new BrokerError('HOST_UNAVAILABLE')
      this.receiver = server
      this.port = address.port
    }
    await this.renewRegistration(0)
  }

  private async renewRegistration(generation: number): Promise<void> {
    if (this.registrationGeneration !== generation) return
    if (!this.registrationPromise) {
      this.registrationPromise = this.register().finally(() => { this.registrationPromise = null })
    }
    await this.registrationPromise
  }

  private async register(): Promise<void> {
    const registration = await authenticatedBrokerCall(this.config, '/v1/apps/register', 'POST', JSON.stringify({ appId: APP_ID, displayName: 'Code:Rei Server Install', deliverUrl: `http://127.0.0.1:${this.port}${DELIVERY_PATH}`, deliverKeyB64: this.key.toString('base64url'), deliveryProtocol: 2, expiresAt: Date.now() + 24 * 60 * 60_000 }), undefined, undefined, EXTENDED_BROKER_CALL_TIMEOUT_MS)
    if (!registration.ok) throw new BrokerError('BROKER_UNAVAILABLE')
    this.registrationGeneration += 1
  }

  private async receive(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const chunks: Buffer[] = []
    let body: Buffer | null = null
    let cleartext: Buffer | null = null
    let secret: Buffer | null = null
    try {
      if (request.method !== 'POST' || request.url !== DELIVERY_PATH) { reply(response, 404); return }
      const binding = protectedDeliveryBinding(request.headers, APP_ID)
      if (!binding) { reply(response, 403); return }
      let size = 0
      for await (const chunk of request) {
        const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
        chunks.push(bytes); size += bytes.length
        if (size > 64 * 1024) { reply(response, 413); return }
      }
      body = Buffer.concat(chunks)
      const item = this.requests.get(binding.requestId)
      if (!item || item.handoffId !== binding.handoffId) { reply(response, 409); return }
      const now = Date.now()
      if (item.expiresAt <= now) {
        if (item.status === 'PENDING_LOCAL_APPROVAL') { item.status = 'EXPIRED'; item.resultCode = 'EXPIRED' }
        reply(response, 409); return
      }
      const envelope = JSON.parse(body.toString('utf8')) as ProtectedDelivery
      cleartext = openDelivery(this.key, binding, envelope, now, item.expiresAt)
      if (!cleartext) { reply(response, 403); return }
      const receipt = signReceipt(this.key, binding, envelope)
      if (item.receipt?.proof === receipt.proof) { reply(response, 200, item.receipt); return }
      if (item.status !== 'PENDING_LOCAL_APPROVAL') { reply(response, 409); return }
      const data = JSON.parse(cleartext.toString('utf8')) as {
        requestId?: unknown; handoffId?: unknown; purpose?: unknown;
        target?: { dest?: unknown; hostKeyVersion?: unknown; hostPublicKey?: unknown; dedicatedKey?: unknown }; secret?: { value?: unknown }
      }
      if (data.requestId !== binding.requestId || data.handoffId !== binding.handoffId) { reply(response, 409); return }
      if (data.purpose !== 'server_secret_install' || data.target?.dest !== item.dest || typeof data.secret?.value !== 'string' || !data.secret.value) {
        item.status = 'FAILED'; item.resultCode = 'CONFLICT'; reply(response, 409); return
      }
      const dedicated = this.config.serverInstall?.dedicatedDestinations?.has(item.dest) ?? false
      const dedicatedKey = dedicated ? readDedicatedKey(data.target.dedicatedKey) : null
      if (dedicated && (!dedicatedKey || process.platform !== 'win32')) {
        item.status = 'FAILED'; item.resultCode = 'SSH_IDENTITY_NOT_CONFIGURED'; reply(response, 409); return
      }
      const hostKey = data.target.hostKeyVersion === 1 && Object.keys(data.target).length === (dedicated ? 4 : 3)
        ? parseSshHostKey(data.target.hostPublicKey) : null
      if (!hostKey) {
        item.status = 'FAILED'; item.resultCode = 'HOST_KEY_REQUIRED'; reply(response, 409); return
      }
      secret = Buffer.from(data.secret.value, 'utf8')
      data.secret.value = ''
      item.status = 'EXECUTING'
      item.resultCode = await this.install(item.dest, secret, hostKey, dedicatedKey).catch(() => 'SSH_FAILED' as const)
      item.status = item.resultCode === 'INSTALLED' ? 'FILLED' : 'FAILED'
      item.retainUntil = Math.max(item.retainUntil, Date.now() + (this.config.serverInstall?.requestTtlMs ?? 30_000))
      if (item.resultCode === 'INSTALLED') {
        item.receipt = receipt
        reply(response, 200, receipt)
      } else {
        reply(response, 409)
      }
    } catch { if (!response.headersSent) reply(response, 500) }
    finally { for (const chunk of chunks) chunk.fill(0); body?.fill(0); cleartext?.fill(0); secret?.fill(0) }
  }

  private async install(dest: string, secret: Buffer, hostKey: SshHostKey, dedicatedKey: DedicatedKey | null): Promise<InstallCode> {
    const target = parseServerInstallDestination(dest)
    const identity = this.config.serverInstall?.identities[target.host]
    if (!identity && !dedicatedKey) return 'SSH_IDENTITY_NOT_CONFIGURED'
    return withPinnedKnownHosts(target.host, hostKey, async (knownHosts) => {
      const lease = dedicatedKey ? createConnection(dedicatedPipe(dedicatedKey.nonce, 'lease')) : null
      try {
        if (lease) {
          lease.on('error', () => lease.destroy())
          await once(lease, 'connect')
        }
        if (lease && dedicatedKey && identity) {
          const registered = await this.sendToSsh(
            sshInstallOptions(identity, knownHosts), target,
            Buffer.from(`restrict ${dedicatedKey.publicKey}\n`), lease, false, REGISTER_INSTALL_KEY,
          )
          if (registered !== 'INSTALLED') return registered
        }
        if (lease?.destroyed) return 'SSH_FAILED'
        // OpenSSH unescapes backslashes in the -o argument before opening the pipe.
        const agent = dedicatedKey ? dedicatedPipe(dedicatedKey.nonce, 'agent').replaceAll('\\', '\\\\') : undefined
        return await this.sendToSsh(
          sshInstallOptions(identity ?? '', knownHosts, agent), target, secret, lease, Boolean(dedicatedKey),
          serverInstallCommand(target.path, secret.length),
        )
      } finally {
        lease?.destroy()
      }
    })
  }

  private sendToSsh(options: string[], target: ReturnType<typeof parseServerInstallDestination>, content: Buffer, lease: Socket | null, usesAgent: boolean, command: string): Promise<InstallCode> {
    return new Promise<InstallCode>((resolve) => {
      const child = spawn(systemOpenSsh('ssh'), [...options,
        `${target.user}@${target.host}`, '--', command], { stdio: ['pipe', 'ignore', 'pipe'], shell: false, windowsHide: true })
      const cancel = () => { child.kill() }
      lease?.once('close', cancel)
      if (usesAgent && lease && child.pid !== undefined) {
        const pid = Buffer.alloc(4)
        pid.writeUInt32BE(child.pid)
        lease.write(pid)
      }
      let finished = false
      const finish = (code: InstallCode) => {
        if (finished) return
        finished = true
        clearTimeout(timer)
        lease?.off('close', cancel)
        resolve(code)
      }
      let timedOut = false
      const timer = setTimeout(() => { timedOut = true; child.kill() }, this.config.serverInstall?.sshTimeoutMs ?? 20_000)
      const diagnostics = Buffer.alloc(8192)
      let diagnosticSize = 0
      child.stderr.on('data', (chunk: Buffer) => {
        diagnosticSize += chunk.copy(diagnostics, diagnosticSize, 0, diagnostics.length - diagnosticSize)
      })
      child.once('error', () => finish('SSH_FAILED'))
      child.once('close', (code) => {
        if (timedOut) { finish('SSH_TIMEOUT_RESULT_UNKNOWN'); return }
        switch (code) {
          case 0: finish('INSTALLED'); break
          case 3: finish('REMOTE_DIR_MISSING'); break
          case 5: finish('REMOTE_DEST_IS_DIRECTORY'); break
          case 255: finish(classifySshFailure(diagnostics.toString('utf8', 0, diagnosticSize))); break
          case null: finish('SSH_FAILED'); break
          default: finish('REMOTE_WRITE_FAILED')
        }
      })
      child.stdin.on('error', () => undefined)
      child.stdin.end(content)
    })
  }

  async close(): Promise<void> {
    this.key.fill(0)
    for (const operation of this.operations.values()) if (operation.timer) clearTimeout(operation.timer)
    this.requests.clear(); this.handles.clear(); this.operations.clear()
    if (this.receiver) await new Promise<void>((resolve) => this.receiver!.close(() => resolve()))
  }
}
