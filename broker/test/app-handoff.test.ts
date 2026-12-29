import { randomBytes, randomUUID } from 'node:crypto'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { isLoopbackDeliverUrl } from '../src/schemas.js'
import { BrokerError, BrokerStore } from '../src/store.js'
import { deliverToReceiver, startBroker, startReceiver, type BrokerHarness, type ClientKind, type TestResponse } from './handoff-harness.js'

const TOKEN_TEXT = Buffer.alloc(32, 7).toString('base64url')
const EXTENSION_ORIGIN = `chrome-extension://${'c'.repeat(32)}`

describe('local app handoff (register -> handoff -> approval -> delivery)', () => {
  let harness: BrokerHarness

  beforeEach(async () => { harness = await startBroker(TOKEN_TEXT, EXTENSION_ORIGIN) })
  afterEach(async () => { await harness.close() })

  const rawCall = (method: string, path: string, body: unknown, headers: Record<string, string>): Promise<TestResponse> => harness.rawCall(method, path, body, headers)
  const call = (client: ClientKind, method: string, path: string, body?: unknown): Promise<TestResponse> => harness.call(client, method, path, body)

  const deliverKey = randomBytes(32)
  const registration = (receiverPort: number, overrides: Record<string, unknown> = {}) => ({
    appId: 'mail-thunder', displayName: 'Mail-Thunder',
    deliverUrl: `http://127.0.0.1:${receiverPort}/v1/keyvault/deliver`,
    deliverKeyB64: deliverKey.toString('base64url'),
    expiresAt: Date.now() + 60 * 60 * 1000,
    ...overrides,
  })
  const handoffBody = () => ({
    requestId: randomUUID(), purpose: 'mail_account',
    match: { email: 'user@example.com', hosts: ['imap.example.com', 'smtp.example.com', 'example.com'] },
    expiresAt: Date.now() + 120_000,
  })

  it('rejects non-loopback deliverUrl, Authorization headers, and unregistered apps', async () => {
    expect(isLoopbackDeliverUrl('http://127.0.0.1:8123/v1/keyvault/deliver')).toBe(true)
    for (const bad of ['http://localhost:8123/x', 'https://127.0.0.1:8123/x', 'http://127.0.0.1/x', 'http://192.168.1.2:8123/x', 'http://127.0.0.1:8123/x?y=1']) {
      expect((await call('local', 'POST', '/v1/apps/register', registration(8123, { deliverUrl: bad }))).status).toBe(400)
    }
    expect((await call('local', 'POST', '/v1/apps/register', registration(8123, { deliverKeyB64: 'short' }))).status).toBe(400)
    expect((await call('local', 'POST', '/v1/apps/register', registration(8123, { password: 'x' }))).status).toBe(400)
    expect((await rawCall('POST', '/v1/apps/register', registration(8123), { authorization: `Bearer ${TOKEN_TEXT}` })).status).toBe(403)
    // The extension cannot impersonate a requesting app. The root-token local
    // vault holder can list pending requests, but a paired app token cannot.
    expect((await call('extension', 'POST', '/v1/apps/register', registration(8123))).status).toBe(403)
    expect((await call('local', 'GET', '/v1/apps/pending')).body).toEqual({ handoffs: [] })
    expect((await call('local', 'POST', '/v1/apps/mail-thunder/handoff', handoffBody())).status).toBe(404)
  })

  it('lets the extension read vault-holder routes without an Origin header, as Chromium sends GET', async () => {
    // Chromium omits Origin on extension GET requests, so these arrive on the same path as the desktop vault.
    for (const path of ['/v1/apps/pending', '/v1/apps/pairings', '/v1/apps/paired']) {
      expect((await harness.call('extension', 'GET', path, undefined, { omitOrigin: true })).status, path).toBe(200)
    }
  })

  it('delivers once to the registered loopback receiver with a valid HMAC and reports DELIVERED', async () => {
    const receiver = await startReceiver(deliverKey)
    try {
      const registered = await call('local', 'POST', '/v1/apps/register', registration(receiver.port))
      expect(registered.status).toBe(200)
      expect(registered.body).toMatchObject({ appId: 'mail-thunder' })

      const body = handoffBody()
      expect((await call('local', 'POST', '/v1/apps/mail-thunder/handoff', {
        ...body, match: { ...body.match, hosts: ['com'] },
      })).status).toBe(400)
      const requested = await call('local', 'POST', '/v1/apps/mail-thunder/handoff', body)
      expect(requested.status).toBe(202)
      const { handoffId } = requested.body as { handoffId: string; state: string; candidateCount: number | null }
      expect(requested.body).toMatchObject({ state: 'PENDING_LOCAL_APPROVAL', candidateCount: null })
      expect(handoffId).toMatch(/^[A-Za-z0-9_-]{43}$/)
      expect(JSON.stringify(requested.body)).not.toContain(deliverKey.toString('base64url'))
      expect((await call('local', 'POST', '/v1/apps/mail-thunder/handoff', body)).status).toBe(409)

      const pending = await call('extension', 'GET', '/v1/apps/pending')
      expect(pending.status).toBe(200)
      expect(pending.body).toMatchObject({ handoffs: [{ handoffId, appId: 'mail-thunder', displayName: 'Mail-Thunder', purpose: 'mail_account', match: body.match }] })
      expect(JSON.stringify(pending.body)).not.toContain('deliverKey')

      const desktopPending = await call('local', 'GET', '/v1/apps/pending')
      expect(desktopPending.body).toEqual(pending.body)

      expect((await call('local', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/result`, { status: 'seen', candidateCount: 2 })).status).toBe(204)
      expect((await call('local', 'GET', `/v1/apps/mail-thunder/handoff/${handoffId}`)).body).toEqual({ state: 'PENDING_LOCAL_APPROVAL', candidateCount: 1, errorCode: null })

      const approved = await call('extension', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/result`, { status: 'approve' })
      expect(approved.status).toBe(200)
      const grant = approved.body as { deliverUrl: string; deliverKeyB64: string; executionToken: string }
      expect(grant.deliverUrl).toBe(`http://127.0.0.1:${receiver.port}/v1/keyvault/deliver`)
      expect(grant.deliverKeyB64).toBe(deliverKey.toString('base64url'))
      // approval is one-time: a second approve is refused and the handoff leaves the pending list
      expect((await call('extension', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/result`, { status: 'approve' })).status).toBe(409)
      expect((await call('extension', 'GET', '/v1/apps/pending')).body).toEqual({ handoffs: [] })

      // the extension delivers directly to the receiver (not through the broker) with the contract signature
      const payload = JSON.stringify({ requestId: body.requestId, handoffId, credential: { username: 'user@example.com', password: 'test-secret-not-real', totpSeed: null }, siteOrigin: 'https://example.com' })
      const deliver = (timestamp: string, key: Buffer) => deliverToReceiver(receiver.port, handoffId, timestamp, key, payload)
      expect(await deliver(String(Date.now()), randomBytes(32))).toBe(403)
      expect(await deliver(String(Date.now()), Buffer.from(grant.deliverKeyB64, 'base64url'))).toBe(200)
      expect(await deliver(String(Date.now()), Buffer.from(grant.deliverKeyB64, 'base64url'))).toBe(403)
      expect(receiver.accepted).toEqual([handoffId])
      expect(receiver.rejected).toBe(2)

      expect((await call('local', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/result`, { status: 'delivered', executionToken: 'x'.repeat(43) })).status).toBe(409)
      expect((await call('local', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/result`, { status: 'delivered', executionToken: grant.executionToken })).status).toBe(204)
      expect((await call('local', 'GET', `/v1/apps/mail-thunder/handoff/${handoffId}`)).body).toEqual({ state: 'DELIVERED', candidateCount: 1, errorCode: null })
      expect((await call('extension', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/result`, { status: 'delivered', executionToken: grant.executionToken })).status).toBe(409)
      expect((await call('local', 'GET', `/v1/apps/other-app/handoff/${handoffId}`)).status).toBe(404)
    } finally {
      await new Promise<void>((resolve) => receiver.server.close(() => resolve()))
    }
  })

  // §4 carries the fixed failure code so the app and the human can tell a locked vault from an unreachable
  // receiver from a refusal - each needs a different response. Only the fixed set, never a free-form string.
  it('reports the failure code on FAILED and nothing else', async () => {
    expect((await call('local', 'POST', '/v1/apps/register', registration(9010))).status).toBe(200)
    const fail = async (errorCode: string) => {
      const created = (await call('local', 'POST', '/v1/apps/mail-thunder/handoff', handoffBody())).body as { handoffId: string }
      const grant = (await call('extension', 'POST', `/v1/apps/mail-thunder/handoff/${created.handoffId}/result`, { status: 'approve' })).body as { executionToken: string }
      const reported = await call('extension', 'POST', `/v1/apps/mail-thunder/handoff/${created.handoffId}/result`, { status: 'failed', executionToken: grant.executionToken, errorCode })
      return { handoffId: created.handoffId, reported }
    }
    // four codes plus the malformed one: the five-per-minute handoff rate limit is shared with fill requests
    for (const errorCode of ['LOCKED', 'DELIVER_UNREACHABLE', 'DELIVER_REJECTED', 'USER_CANCELLED']) {
      const { handoffId, reported } = await fail(errorCode)
      expect(reported.status).toBe(204)
      expect((await call('local', 'GET', `/v1/apps/mail-thunder/handoff/${handoffId}`)).body).toEqual({ state: 'FAILED', candidateCount: null, errorCode })
    }
    // anything outside the fixed set is refused at the schema, so it can never reach the status response
    const { handoffId, reported } = await fail('C:/vault/顧客A/mail が開けません')
    expect(reported.status).toBe(400)
    expect((await call('local', 'GET', `/v1/apps/mail-thunder/handoff/${handoffId}`)).body).toMatchObject({ state: 'PENDING_LOCAL_APPROVAL', errorCode: null })
  })

  // §9.1: `mail.account.provision` is a third purpose. The broker forwards it and its matcher unchanged and
  // opens no rotation axis - there is no old value to promote or roll back to when a mailbox is created.
  it('accepts the provisioning purpose and keeps the API-bearing matcher rules to API-bearing purposes', async () => {
    expect((await call('local', 'POST', '/v1/apps/register', registration(9020))).status).toBe(200)
    const provision = {
      requestId: randomUUID(), purpose: 'mail_account_provision',
      match: { email: 'new@example.com', hosts: ['api.xserver.ne.jp', 'example.com'] },
      expiresAt: Date.now() + 120_000,
    }
    const requested = await call('local', 'POST', '/v1/apps/mail-thunder/handoff', provision)
    expect(requested.status).toBe(202)
    const { handoffId } = requested.body as { handoffId: string }
    expect((await call('extension', 'GET', '/v1/apps/pending')).body).toMatchObject({ handoffs: [{
      handoffId, purpose: 'mail_account_provision', match: provision.match, apiMatch: null,
    }] })
    // The rotation route is bound to the rotation purpose alone (§8.3).
    expect((await call('local', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/rotation`, { outcome: 'promote', verified: true })).status).toBe(409)

    // A second matcher, and an entry selected by host alone, belong to the two API-bearing purposes only.
    const withApiMatch = (purpose: string) => ({
      requestId: randomUUID(), purpose, match: { email: 'user@example.com', hosts: ['example.com'] },
      apiMatch: { email: '', hosts: ['api.xserver.ne.jp'] }, expiresAt: Date.now() + 120_000,
    })
    expect((await call('local', 'POST', '/v1/apps/mail-thunder/handoff', withApiMatch('mail_account'))).status).toBe(400)
    expect((await call('local', 'POST', '/v1/apps/mail-thunder/handoff', withApiMatch('mail_account_provision'))).status).toBe(202)
    expect((await call('local', 'POST', '/v1/apps/mail-thunder/handoff', { ...handoffBody(), match: { email: '', hosts: ['example.com'] } })).status).toBe(400)
    expect((await call('local', 'POST', '/v1/apps/mail-thunder/handoff', { ...handoffBody(), purpose: 'mail_account_deletion' })).status).toBe(400)
  })

  it('accepts site_login and profile-only app_unlock, preserving profileHint in the pending handoff', async () => {
    expect((await call('local', 'POST', '/v1/apps/register', registration(9021))).status).toBe(200)
    const site = { ...handoffBody(), requestId: randomUUID(), purpose: 'site_login' }
    expect((await call('local', 'POST', '/v1/apps/mail-thunder/handoff', site)).status).toBe(202)

    const unlock = {
      requestId: randomUUID(), purpose: 'app_unlock',
      match: { email: '', hosts: [], profileHint: 'PC-PRIME-CORE', fieldHints: ['Application master secret'] },
      expiresAt: Date.now() + 120_000,
    }
    expect((await call('local', 'POST', '/v1/apps/mail-thunder/handoff', unlock)).status).toBe(202)
    expect((await call('extension', 'GET', '/v1/apps/pending')).body).toMatchObject({ handoffs: [
      { purpose: 'site_login', match: site.match },
      { purpose: 'app_unlock', match: unlock.match },
    ] })
    expect((await call('local', 'POST', '/v1/apps/mail-thunder/handoff', {
      ...unlock, requestId: randomUUID(), match: { email: '', hosts: [] },
    })).status).toBe(400)
    expect((await call('local', 'POST', '/v1/apps/mail-thunder/handoff', {
      ...site, requestId: randomUUID(), match: { email: '', hosts: [], profileHint: 'profile' },
    })).status).toBe(400)
    expect((await call('local', 'POST', '/v1/apps/mail-thunder/handoff', {
      ...site, requestId: randomUUID(), match: { ...site.match, fieldHints: ['password'] },
    })).status).toBe(400)
  })

  it('records DENIED and FAILED terminal states', async () => {
    expect((await call('local', 'POST', '/v1/apps/register', registration(9000))).status).toBe(200)
    const denied = (await call('local', 'POST', '/v1/apps/mail-thunder/handoff', handoffBody())).body as { handoffId: string }
    expect((await call('extension', 'POST', `/v1/apps/mail-thunder/handoff/${denied.handoffId}/result`, { status: 'denied' })).status).toBe(204)
    expect((await call('local', 'GET', `/v1/apps/mail-thunder/handoff/${denied.handoffId}`)).body).toMatchObject({ state: 'DENIED' })

    const failed = (await call('local', 'POST', '/v1/apps/mail-thunder/handoff', handoffBody())).body as { handoffId: string }
    const grant = (await call('extension', 'POST', `/v1/apps/mail-thunder/handoff/${failed.handoffId}/result`, { status: 'approve' })).body as { executionToken: string }
    expect((await call('extension', 'POST', `/v1/apps/mail-thunder/handoff/${failed.handoffId}/result`, { status: 'failed', executionToken: grant.executionToken, errorCode: 'DELIVER_UNREACHABLE' })).status).toBe(204)
    expect((await call('local', 'GET', `/v1/apps/mail-thunder/handoff/${failed.handoffId}`)).body).toMatchObject({ state: 'FAILED' })

    // A locked vault cannot count candidates, so the extension ends the handoff without ever delivering:
    // approve (for the one-shot execution token) -> failed(LOCKED). candidateCount stays null.
    const locked = (await call('local', 'POST', '/v1/apps/mail-thunder/handoff', handoffBody())).body as { handoffId: string }
    const lockedGrant = (await call('extension', 'POST', `/v1/apps/mail-thunder/handoff/${locked.handoffId}/result`, { status: 'approve' })).body as { executionToken: string }
    expect((await call('extension', 'POST', `/v1/apps/mail-thunder/handoff/${locked.handoffId}/result`, { status: 'failed', executionToken: lockedGrant.executionToken, errorCode: 'LOCKED' })).status).toBe(204)
    expect((await call('local', 'GET', `/v1/apps/mail-thunder/handoff/${locked.handoffId}`)).body).toEqual({ state: 'FAILED', candidateCount: null, errorCode: 'LOCKED' })
    // A terminal handoff stays immutable regardless of which root-token vault
    // holder observes it next.
    expect((await call('local', 'POST', `/v1/apps/mail-thunder/handoff/${locked.handoffId}/result`, { status: 'denied' })).status).toBe(409)
  })
})

describe('BrokerStore handoff limits and expiry', () => {
  const register = (store: BrokerStore, now: number) => store.registerApp({ appId: 'mail-thunder', displayName: 'Mail-Thunder', deliverUrl: 'http://127.0.0.1:5000/v1/keyvault/deliver', deliverKeyB64: Buffer.alloc(32, 1).toString('base64url'), expiresAt: now + 48 * 60 * 60 * 1000 })
  const body = (now: number) => ({ requestId: randomUUID(), purpose: 'mail_account' as const, match: { email: 'a@b.test', hosts: ['b.test'] }, expiresAt: now + 600_000 })

  it('caps handoff life at 120 s and registration at 24 h, then expires pending handoffs', () => {
    let now = 1_000_000
    const store = new BrokerStore(() => now)
    const app = register(store, now)
    expect(app.expiresAt).toBe(now + 24 * 60 * 60 * 1000)
    const created = store.requestHandoff('mail-thunder', body(now))
    expect(store.pendingHandoffs()[0]?.expiresAt).toBe(now + 120_000)
    now += 120_000
    expect(store.handoffStatus('mail-thunder', created.handoffId).state).toBe('EXPIRED')
    expect(() => store.submitHandoffResult('mail-thunder', created.handoffId, { status: 'approve' })).toThrowError(/INVALID_STATE_TRANSITION/)
    expect(store.pendingHandoffs()).toEqual([])
    now += 5 * 60 * 1000
    expect(() => store.handoffStatus('mail-thunder', created.handoffId)).toThrowError(/REQUEST_NOT_FOUND/)
    now += 24 * 60 * 60 * 1000
    expect(() => store.requestHandoff('mail-thunder', body(now))).toThrowError(/APP_NOT_REGISTERED/)
  })

  it('shares the three-pending cap and five-per-minute rate limit with fill requests', () => {
    const now = 2_000_000
    const store = new BrokerStore(() => now)
    register(store, now)
    for (let index = 0; index < 3; index += 1) store.requestHandoff('mail-thunder', body(now))
    expect(() => store.requestHandoff('mail-thunder', body(now))).toThrowError(/REQUEST_QUEUE_FULL/)
    for (const pending of store.pendingHandoffs()) store.submitHandoffResult('mail-thunder', pending.handoffId, { status: 'denied' })
    store.requestHandoff('mail-thunder', body(now))
    store.requestHandoff('mail-thunder', body(now))
    expect(() => store.requestHandoff('mail-thunder', body(now))).toThrowError(BrokerError)
    expect(() => store.requestHandoff('mail-thunder', body(now))).toThrowError(/RATE_LIMITED/)
  })

  it('fails open handoffs when the app re-registers and never echoes the deliver key in status', () => {
    const now = 3_000_000
    const store = new BrokerStore(() => now)
    register(store, now)
    const created = store.requestHandoff('mail-thunder', body(now))
    register(store, now)
    expect(store.handoffStatus('mail-thunder', created.handoffId)).toEqual({ state: 'FAILED', candidateCount: null, errorCode: 'INTERNAL_ERROR' })
    expect(JSON.stringify(store.pendingHandoffs())).not.toContain('deliverKey')
  })

  it('keeps a kv run that still asks when another kv starts, and ends one that went away', () => {
    let now = 4_000_000
    const store = new BrokerStore(() => now)
    const start = () => {
      store.registerApp({ appId: 'key-vault-cli', displayName: 'Key-Vault CLI', deliverUrl: 'http://127.0.0.1:5000/v1/keyvault/deliver', deliverKeyB64: randomBytes(32).toString('base64url'), expiresAt: now + 120_000 })
      return store.requestHandoff('key-vault-cli', { ...body(now), purpose: 'vault_cli_get' }).handoffId
    }
    const waiting = start()
    const gone = start()
    now += 4_000
    expect(store.handoffStatus('key-vault-cli', waiting).state).toBe('PENDING_LOCAL_APPROVAL')
    now += 1_000
    const next = start()
    expect(store.pendingHandoffs().map(item => item.handoffId)).toEqual([waiting, next])
    expect(store.handoffStatus('key-vault-cli', gone).state).toBe('FAILED')
  })
})
