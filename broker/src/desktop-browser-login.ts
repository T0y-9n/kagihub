import { randomBytes, randomUUID } from 'node:crypto'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { BrokerConfig } from './config.js'
import { authenticatedBrokerCall, EXTENDED_BROKER_CALL_TIMEOUT_MS } from './challenge-client.js'
import { refuseUnverifiedTyping } from './fill-inject.js'
import { openDelivery, protectedDeliveryBinding, signReceipt, type DeliveryReceipt, type ProtectedDelivery } from './protected-delivery.js'
import { BrokerError } from './store.js'
import type { PublicRequestStatus, RequestState } from './types.js'

const APP_ID = 'code-rei-desktop-browser'
const DISPLAY_NAME = 'Code:Rei Desktop Browser'
const DELIVERY_PATH = '/v1/keyvault/deliver'
const REQUEST_TTL_MS = 30_000
const MAX_BODY_BYTES = 64 * 1024

interface PendingDesktopLogin {
  requestId: string
  handoffId: string | null
  foregroundWindow: string
  targetOrigin: string
  createdAt: number
  expiresAt: number
  state: RequestState
  receipt?: DeliveryReceipt
}

export interface DesktopBrowserLoginDeps {
  now(): number
  foregroundWindow(): Promise<string>
  inject(username: string, password: string): Promise<void>
  brokerCall(path: string, method: string, bodyText: string, timeoutMs?: number): ReturnType<typeof authenticatedBrokerCall>
}

function status(item: PendingDesktopLogin): PublicRequestStatus {
  if (!item.handoffId) throw new BrokerError('REQUEST_NOT_FOUND')
  return { requestHandle: item.handoffId, status: item.state, expiresAt: item.expiresAt }
}

function json(response: ServerResponse, code: number, body: Record<string, unknown>): void {
  const bytes = Buffer.from(JSON.stringify(body), 'utf8')
  response.writeHead(code, { 'Content-Type': 'application/json', 'Content-Length': String(bytes.length), 'Cache-Control': 'no-store' })
  response.end(bytes)
}

async function readBody(request: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = []
  let length = 0
  for await (const chunk of request) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    length += bytes.length
    if (length > MAX_BODY_BYTES) throw new Error('DELIVERY_TOO_LARGE')
    chunks.push(bytes)
  }
  return Buffer.concat(chunks, length).toString('utf8')
}

function parseLoginTarget(targetUrl: string): { origin: string; hostname: string } {
  let parsed: URL
  try { parsed = new URL(targetUrl) } catch { throw new BrokerError('INVALID_LOGIN_TARGET') }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) throw new BrokerError('INVALID_LOGIN_TARGET')
  return { origin: parsed.origin, hostname: parsed.hostname.toLowerCase() }
}

export class DesktopBrowserLoginCoordinator {
  private readonly key = randomBytes(32)
  private readonly byRequestId = new Map<string, PendingDesktopLogin>()
  private readonly byHandoffId = new Map<string, PendingDesktopLogin>()
  private server: Server | null = null
  private port: number | null = null

  constructor(
    config: BrokerConfig,
    private readonly deps: DesktopBrowserLoginDeps = {
      now: () => Date.now(),
      // Refused before anyone is asked to approve; injectDesktopLogin stays unwired until the target can be checked.
      foregroundWindow: async () => { throw new BrokerError('DESKTOP_LOGIN_UNAVAILABLE') },
      inject: () => refuseUnverifiedTyping(),
      brokerCall: (path, method, bodyText, timeoutMs) => authenticatedBrokerCall(config, path, method, bodyText, undefined, undefined, timeoutMs),
    },
  ) {}

  async requestLogin(targetUrl: string, entryPath: string | null): Promise<PublicRequestStatus> {
    const target = parseLoginTarget(targetUrl)
    const foregroundWindow = await this.deps.foregroundWindow()
    await this.ensureReceiver()
    const now = this.deps.now()
    for (const [id, item] of this.byRequestId) {
      if (item.expiresAt <= now) {
        this.byRequestId.delete(id)
        if (item.handoffId) this.byHandoffId.delete(item.handoffId)
      }
    }
    const requestId = randomUUID()
    const pending: PendingDesktopLogin = {
      requestId,
      handoffId: null,
      foregroundWindow,
      targetOrigin: target.origin,
      createdAt: now,
      expiresAt: now + REQUEST_TTL_MS,
      state: 'PENDING_LOCAL_APPROVAL',
    }
    this.byRequestId.set(requestId, pending)
    try {
      await this.register(now)
      const body = JSON.stringify({
        requestId,
        purpose: 'site_login',
        match: {
          email: '',
          hosts: [target.hostname],
          ...(entryPath ? { profileHint: entryPath } : {}),
        },
        expiresAt: pending.expiresAt,
      })
      const response = await this.deps.brokerCall(`/v1/apps/${APP_ID}/handoff`, 'POST', body)
      const parsed = response.bodyText ? JSON.parse(response.bodyText) as Record<string, unknown> : null
      if (!response.ok || !parsed || typeof parsed.handoffId !== 'string' || !/^[A-Za-z0-9_-]{43}$/u.test(parsed.handoffId)) {
        throw new BrokerError('BROKER_UNAVAILABLE')
      }
      pending.handoffId = parsed.handoffId
      this.byHandoffId.set(parsed.handoffId, pending)
      return status(pending)
    } catch (error) {
      this.byRequestId.delete(requestId)
      throw error
    }
  }

  requestStatus(requestHandle: string): PublicRequestStatus | null {
    const item = this.byHandoffId.get(requestHandle)
    if (!item) return null
    if (item.expiresAt <= this.deps.now() && item.state !== 'FILLED' && item.state !== 'FAILED') item.state = 'EXPIRED'
    const result = status(item)
    if (item.state === 'FILLED' || item.state === 'FAILED' || item.state === 'EXPIRED') {
      this.byHandoffId.delete(requestHandle)
      if (!item.receipt) this.byRequestId.delete(item.requestId)
    }
    return result
  }

  async close(): Promise<void> {
    this.key.fill(0)
    this.byRequestId.clear()
    this.byHandoffId.clear()
    if (!this.server) return
    const server = this.server
    this.server = null
    await new Promise<void>((resolve) => server.close(() => resolve()))
  }

  private async ensureReceiver(): Promise<void> {
    if (this.server && this.port) return
    const server = createServer((request, response) => { void this.receive(request, response) })
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject)
      server.listen(0, '127.0.0.1', () => { server.off('error', reject); resolve() })
    })
    const address = server.address()
    if (!address || typeof address === 'string') {
      server.close()
      throw new BrokerError('HOST_UNAVAILABLE')
    }
    this.server = server
    this.port = address.port
  }

  private async register(now: number): Promise<void> {
    if (!this.port) throw new BrokerError('HOST_UNAVAILABLE')
    const body = JSON.stringify({
      appId: APP_ID,
      displayName: DISPLAY_NAME,
      deliverUrl: `http://127.0.0.1:${this.port}${DELIVERY_PATH}`,
      deliverKeyB64: this.key.toString('base64url'),
      deliveryProtocol: 2,
      expiresAt: now + 60_000,
    })
    const response = await this.deps.brokerCall('/v1/apps/register', 'POST', body, EXTENDED_BROKER_CALL_TIMEOUT_MS)
    if (!response.ok) throw new BrokerError('BROKER_UNAVAILABLE')
  }

  private async receive(request: IncomingMessage, response: ServerResponse): Promise<void> {
    let credential: { username: string; password: string } | null = null
    let cleartext: Buffer | null = null
    let pending: PendingDesktopLogin | null = null
    try {
      if (request.method !== 'POST' || request.url !== DELIVERY_PATH) { json(response, 404, { accepted: false }); return }
      const binding = protectedDeliveryBinding(request.headers, APP_ID)
      if (!binding) { json(response, 403, { accepted: false }); return }
      const { requestId, handoffId } = binding
      const item = this.byRequestId.get(requestId)
      if (!item || (item.handoffId !== null && item.handoffId !== handoffId)) { json(response, 409, { accepted: false }); return }
      const envelope = JSON.parse(await readBody(request)) as ProtectedDelivery
      cleartext = openDelivery(this.key, binding, envelope, this.deps.now(), item.expiresAt)
      if (!cleartext) { json(response, 403, { accepted: false }); return }
      const receipt = signReceipt(this.key, binding, envelope)
      if (item.receipt?.proof === receipt.proof) { json(response, 200, { ...item.receipt }); return }
      if (item.state !== 'PENDING_LOCAL_APPROVAL') { json(response, 409, { accepted: false }); return }
      const body = JSON.parse(cleartext.toString('utf8')) as Record<string, unknown>
      const bodyHandoffId = body.handoffId
      const rawCredential = body.credential
      if (body.requestId !== requestId || bodyHandoffId !== handoffId || !rawCredential || typeof rawCredential !== 'object' || Array.isArray(rawCredential)) {
        json(response, 400, { accepted: false }); return
      }
      const raw = rawCredential as Record<string, unknown>
      if (typeof raw.username !== 'string' || typeof raw.password !== 'string' || raw.password.length === 0) {
        json(response, 400, { accepted: false }); return
      }
      credential = { username: raw.username, password: raw.password }
      pending = item
      pending.state = 'EXECUTING'
      pending.handoffId = handoffId
      this.byHandoffId.set(handoffId, pending)
      if (await this.deps.foregroundWindow() !== pending.foregroundWindow || pending.expiresAt <= this.deps.now()) {
        pending.state = 'FAILED'
        json(response, 409, { accepted: false }); return
      }
      await this.deps.inject(credential.username, credential.password)
      pending.receipt = receipt
      pending.state = 'FILLED'
      json(response, 200, { ...receipt })
    } catch {
      if (pending) pending.state = 'FAILED'
      json(response, 500, { accepted: false })
    } finally {
      cleartext?.fill(0)
      if (credential) { credential.username = ''; credential.password = '' }
    }
  }
}
