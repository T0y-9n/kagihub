import { randomBytes, randomUUID } from 'node:crypto'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { BrokerStore } from '../src/store.js'
import { deliverToReceiver, startBroker, startReceiver, type BrokerHarness, type ClientKind, type TestResponse } from './handoff-harness.js'

// Contract §8 (KEYVAULT_HANDOFF_CONTRACT.md v1.1): mailbox password rotation. Everything here runs against
// the real broker over real loopback HTTP with the real challenge auth - no stand-in for the server.

const TOKEN_TEXT = Buffer.alloc(32, 11).toString('base64url')
const EXTENSION_ORIGIN = `chrome-extension://${'d'.repeat(32)}`
const DAY_MS = 24 * 60 * 60 * 1000

describe('rotation handoff over real HTTP (§8.2 / §8.3)', () => {
  let harness: BrokerHarness

  beforeEach(async () => { harness = await startBroker(TOKEN_TEXT, EXTENSION_ORIGIN) })
  afterEach(async () => { await harness.close() })

  const call = (client: ClientKind, method: string, path: string, body?: unknown): Promise<TestResponse> => harness.call(client, method, path, body)

  const deliverKey = randomBytes(32)
  const registration = (receiverPort: number) => ({
    appId: 'mail-thunder', displayName: 'Mail-Thunder',
    deliverUrl: `http://127.0.0.1:${receiverPort}/v1/keyvault/deliver`,
    deliverKeyB64: deliverKey.toString('base64url'),
    expiresAt: Date.now() + 60 * 60 * 1000,
  })
  const rotationBody = () => ({
    requestId: randomUUID(), purpose: 'mail_password_rotation',
    match: { email: 'user@example.com', hosts: ['mail.example.com', 'example.com'] },
    // §8.4: the XServer API key entry is found by host alone - its username is a server ID, not an address.
    apiMatch: { email: '', hosts: ['api.xserver.ne.jp'] },
    expiresAt: Date.now() + 120_000,
  })
  const accountBody = () => ({
    requestId: randomUUID(), purpose: 'mail_account',
    match: { email: 'user@example.com', hosts: ['example.com'] },
    expiresAt: Date.now() + 120_000,
  })

  /** Runs request -> seen -> approve -> deliver -> delivered and returns the handoff id. */
  async function deliverRotation(receiverPort: number, body: Record<string, unknown>): Promise<string> {
    const requested = await call('local', 'POST', '/v1/apps/mail-thunder/handoff', body)
    expect(requested.status).toBe(202)
    const { handoffId } = requested.body as { handoffId: string }
    const grant = (await call('extension', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/result`, { status: 'approve' })).body as { executionToken: string }
    // The extension's delivery body: old value under `credential`, new value and the API key under
    // `rotation`, flat, as Mail-Thunder's receiver types it (`DeliveredRotation` in keyvault.rs).
    // What the extension actually builds is asserted in app-handoff-delivery.test.ts.
    const payload = JSON.stringify({
      requestId: body.requestId, handoffId,
      credential: { username: 'user@example.com', password: 'old-value-not-real', totpSeed: null },
      rotation: { newPassword: 'new-value-not-real', apiKey: 'api-value-not-real', serverName: 'xs123453.xsrv.jp', mailAccount: 'user@example.com' },
      siteOrigin: 'https://mail.example.com',
    })
    expect(await deliverToReceiver(receiverPort, handoffId, String(Date.now()), deliverKey, payload)).toBe(200)
    expect((await call('extension', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/result`, { status: 'delivered', executionToken: grant.executionToken })).status).toBe(204)
    return handoffId
  }

  it('carries both matchers to the extension and never echoes a secret or the deliver key', async () => {
    const receiver = await startReceiver(deliverKey)
    try {
      expect((await call('local', 'POST', '/v1/apps/register', registration(receiver.port))).status).toBe(200)
      const body = rotationBody()
      const requested = await call('local', 'POST', '/v1/apps/mail-thunder/handoff', body)
      expect(requested.status).toBe(202)
      expect(requested.body).toMatchObject({ state: 'PENDING_LOCAL_APPROVAL', candidateCount: null })
      const { handoffId } = requested.body as { handoffId: string }

      const pending = await call('extension', 'GET', '/v1/apps/pending')
      expect(pending.body).toMatchObject({ handoffs: [{
        handoffId, purpose: 'mail_password_rotation', match: body.match, apiMatch: body.apiMatch,
      }] })
      expect(JSON.stringify(pending.body)).not.toContain('deliverKey')
      // the rotation axis does not exist before delivery, and cannot be reported on
      expect((await call('extension', 'GET', '/v1/apps/rotations')).body).toEqual({ rotations: [] })
      expect((await call('local', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/rotation`, { outcome: 'promote', verified: true })).status).toBe(409)
    } finally {
      await new Promise<void>((resolve) => receiver.server.close(() => resolve()))
    }
  })

  it('promotes once: the second report is refused and the state stays ROTATION_PROMOTED', async () => {
    const receiver = await startReceiver(deliverKey)
    try {
      expect((await call('local', 'POST', '/v1/apps/register', registration(receiver.port))).status).toBe(200)
      const handoffId = await deliverRotation(receiver.port, rotationBody())
      expect((await call('local', 'GET', `/v1/apps/mail-thunder/handoff/${handoffId}`)).body).toMatchObject({ state: 'DELIVERED' })
      expect((await call('extension', 'GET', '/v1/apps/rotations')).body).toEqual({ rotations: [{
        handoffId, appId: 'mail-thunder', displayName: 'Mail-Thunder', state: 'ROTATION_PENDING',
        deliveredAt: expect.any(Number), resolvedAt: null, verified: null,
      }] })

      const promoted = await call('local', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/rotation`, { outcome: 'promote', verified: true })
      expect(promoted.status).toBe(200)
      expect(promoted.body).toEqual({ state: 'ROTATION_PROMOTED' })
      expect((await call('extension', 'GET', '/v1/apps/rotations')).body).toMatchObject({ rotations: [{ state: 'ROTATION_PROMOTED', verified: true }] })

      // one report only, in either direction
      expect((await call('local', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/rotation`, { outcome: 'promote', verified: true })).status).toBe(409)
      expect((await call('local', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/rotation`, { outcome: 'rollback', verified: false })).status).toBe(409)
      expect((await call('extension', 'GET', '/v1/apps/rotations')).body).toMatchObject({ rotations: [{ state: 'ROTATION_PROMOTED' }] })
      // the handoff state machine of §3 is untouched by the rotation axis
      expect((await call('local', 'GET', `/v1/apps/mail-thunder/handoff/${handoffId}`)).body).toMatchObject({ state: 'DELIVERED' })
    } finally {
      await new Promise<void>((resolve) => receiver.server.close(() => resolve()))
    }
  })

  it('rolls back once and keeps the outcome readable by the extension', async () => {
    const receiver = await startReceiver(deliverKey)
    try {
      expect((await call('local', 'POST', '/v1/apps/register', registration(receiver.port))).status).toBe(200)
      const handoffId = await deliverRotation(receiver.port, rotationBody())
      const rolled = await call('local', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/rotation`, { outcome: 'rollback', verified: false })
      expect(rolled.status).toBe(200)
      expect(rolled.body).toEqual({ state: 'ROTATION_ROLLED_BACK' })
      expect((await call('extension', 'GET', '/v1/apps/rotations')).body).toMatchObject({ rotations: [{ handoffId, state: 'ROTATION_ROLLED_BACK', verified: false }] })
      expect((await call('local', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/rotation`, { outcome: 'promote', verified: true })).status).toBe(409)
    } finally {
      await new Promise<void>((resolve) => receiver.server.close(() => resolve()))
    }
  })

  it('refuses a rotation report on a mail_account handoff', async () => {
    const receiver = await startReceiver(deliverKey)
    try {
      expect((await call('local', 'POST', '/v1/apps/register', registration(receiver.port))).status).toBe(200)
      const body = accountBody()
      const { handoffId } = (await call('local', 'POST', '/v1/apps/mail-thunder/handoff', body)).body as { handoffId: string }
      const grant = (await call('extension', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/result`, { status: 'approve' })).body as { executionToken: string }
      const payload = JSON.stringify({ requestId: body.requestId, handoffId, credential: { username: 'u', password: 'old-value-not-real', totpSeed: null }, siteOrigin: 'https://example.com' })
      expect(await deliverToReceiver(receiver.port, handoffId, String(Date.now()), deliverKey, payload)).toBe(200)
      expect((await call('extension', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/result`, { status: 'delivered', executionToken: grant.executionToken })).status).toBe(204)
      expect((await call('local', 'GET', `/v1/apps/mail-thunder/handoff/${handoffId}`)).body).toMatchObject({ state: 'DELIVERED' })

      const refused = await call('local', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/rotation`, { outcome: 'promote', verified: true })
      expect(refused.status).toBe(409)
      expect(refused.body).toEqual({ error: 'ROTATION_NOT_APPLICABLE' })
      expect((await call('extension', 'GET', '/v1/apps/rotations')).body).toEqual({ rotations: [] })
    } finally {
      await new Promise<void>((resolve) => receiver.server.close(() => resolve()))
    }
  })

  it('keeps the report on the local-process side and the rotation list on the extension side', async () => {
    const receiver = await startReceiver(deliverKey)
    try {
      expect((await call('local', 'POST', '/v1/apps/register', registration(receiver.port))).status).toBe(200)
      const handoffId = await deliverRotation(receiver.port, rotationBody())
      expect((await call('extension', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/rotation`, { outcome: 'promote', verified: true })).status).toBe(403)
      expect((await call('local', 'GET', '/v1/apps/rotations')).status).toBe(401)
      // an unknown app never sees another app's rotation
      expect((await call('local', 'POST', `/v1/apps/other-app/handoff/${handoffId}/rotation`, { outcome: 'promote', verified: true })).status).toBe(404)
      expect((await call('local', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/rotation`, { outcome: 'promote' })).status).toBe(400)
      expect((await call('local', 'POST', `/v1/apps/mail-thunder/handoff/${handoffId}/rotation`, { outcome: 'cancel', verified: true })).status).toBe(400)
    } finally {
      await new Promise<void>((resolve) => receiver.server.close(() => resolve()))
    }
  })

  it('accepts an empty match email only for a rotation matcher that names a host', async () => {
    expect((await call('local', 'POST', '/v1/apps/register', registration(9100))).status).toBe(200)
    const rotation = { ...rotationBody(), match: { email: '', hosts: ['api.xserver.ne.jp'] }, apiMatch: undefined }
    expect((await call('local', 'POST', '/v1/apps/mail-thunder/handoff', rotation)).status).toBe(202)
    expect((await call('local', 'POST', '/v1/apps/mail-thunder/handoff', { ...rotationBody(), match: { email: '', hosts: [] } })).status).toBe(400)
    expect((await call('local', 'POST', '/v1/apps/mail-thunder/handoff', { ...accountBody(), match: { email: '', hosts: ['example.com'] } })).status).toBe(400)
    expect((await call('local', 'POST', '/v1/apps/mail-thunder/handoff', { ...accountBody(), apiMatch: { email: '', hosts: ['api.xserver.ne.jp'] } })).status).toBe(400)
  })
})

describe('rotation retention and the 24 h unresolved rule (§8.3)', () => {
  const register = (store: BrokerStore, now: number) => store.registerApp({
    appId: 'mail-thunder', displayName: 'Mail-Thunder', deliverUrl: 'http://127.0.0.1:5000/v1/keyvault/deliver',
    deliverKeyB64: Buffer.alloc(32, 3).toString('base64url'), expiresAt: now + 48 * 60 * 60 * 1000,
  })
  const rotationRequest = (now: number) => ({
    requestId: randomUUID(), purpose: 'mail_password_rotation' as const,
    match: { email: 'user@example.com', hosts: ['mail.example.com'] },
    apiMatch: { email: '', hosts: ['api.xserver.ne.jp'] },
    expiresAt: now + 120_000,
  })

  function deliver(store: BrokerStore, now: number): string {
    const created = store.requestHandoff('mail-thunder', rotationRequest(now))
    const grant = store.submitHandoffResult('mail-thunder', created.handoffId, { status: 'approve' })
    store.submitHandoffResult('mail-thunder', created.handoffId, { status: 'delivered', executionToken: grant.executionToken ?? '' })
    return created.handoffId
  }

  it('outlives the five minute terminal retention and becomes ROTATION_UNRESOLVED after 24 h', () => {
    let now = 1_000_000
    const store = new BrokerStore(() => now)
    register(store, now)
    const handoffId = deliver(store, now)
    expect(store.rotations()).toMatchObject([{ handoffId, state: 'ROTATION_PENDING', deliveredAt: now }])

    // a delivered mail_account handoff is gone after five minutes; a rotation one is still reportable
    now += 10 * 60 * 1000
    expect(store.handoffStatus('mail-thunder', handoffId).state).toBe('DELIVERED')
    expect(store.rotations()).toMatchObject([{ state: 'ROTATION_PENDING' }])

    now += DAY_MS
    expect(store.rotations()).toMatchObject([{ handoffId, state: 'ROTATION_UNRESOLVED', resolvedAt: now, verified: null }])
    // an unresolved rotation can no longer be closed by a late report - the human decides from here
    expect(() => store.reportRotation('mail-thunder', handoffId, { outcome: 'promote', verified: true })).toThrowError(/INVALID_STATE_TRANSITION/)

    now += DAY_MS
    expect(store.rotations()).toEqual([])
  })

  it('drops a resolved rotation 24 h after the report', () => {
    let now = 2_000_000
    const store = new BrokerStore(() => now)
    register(store, now)
    const handoffId = deliver(store, now)
    expect(store.reportRotation('mail-thunder', handoffId, { outcome: 'rollback', verified: false })).toEqual({ state: 'ROTATION_ROLLED_BACK' })
    now += DAY_MS - 1000
    expect(store.rotations()).toMatchObject([{ state: 'ROTATION_ROLLED_BACK' }])
    now += 2000
    expect(store.rotations()).toEqual([])
    expect(() => store.reportRotation('mail-thunder', handoffId, { outcome: 'promote', verified: true })).toThrowError(/REQUEST_NOT_FOUND/)
  })

  it('never opens the rotation axis for a handoff that expired or was denied', () => {
    let now = 3_000_000
    const store = new BrokerStore(() => now)
    register(store, now)
    const denied = store.requestHandoff('mail-thunder', rotationRequest(now))
    store.submitHandoffResult('mail-thunder', denied.handoffId, { status: 'denied' })
    expect(store.rotations()).toEqual([])
    expect(() => store.reportRotation('mail-thunder', denied.handoffId, { outcome: 'promote', verified: true })).toThrowError(/INVALID_STATE_TRANSITION/)

    const expired = store.requestHandoff('mail-thunder', rotationRequest(now))
    now += 121_000
    expect(store.handoffStatus('mail-thunder', expired.handoffId).state).toBe('EXPIRED')
    expect(store.rotations()).toEqual([])
  })
})
