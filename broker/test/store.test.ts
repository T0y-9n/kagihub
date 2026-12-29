import { describe, expect, it } from 'vitest'
import { BrokerError, BrokerStore } from '../src/store.js'

const activeTab = { origin: 'https://example.com', tabId: 10, windowId: 20, documentId: 'document-a' }
const entries = [
  { id: 'credential-a', origins: ['https://example.com'] },
  { id: 'credential-b', origins: ['https://other.example'] },
]

describe('BrokerStore', () => {
  it('leaves another app and browser login free when one app has three pending handoffs', () => {
    const store = new BrokerStore()
    const expiresAt = Date.now() + 60_000
    for (const appId of ['mail-one', 'mail-two']) {
      store.registerApp({ appId, displayName: appId, deliverUrl: 'http://127.0.0.1:5998/deliver', deliverKeyB64: '', expiresAt })
    }
    const request = (appId: string, requestId: string) => store.requestHandoff(appId, {
      requestId, purpose: 'mail_account', match: { email: '', hosts: ['example.com'] }, expiresAt,
    })
    for (const id of ['a', 'b', 'c']) request('mail-one', id)
    expect(() => request('mail-one', 'd')).toThrowError(/REQUEST_QUEUE_FULL/)
    expect(request('mail-two', 'a').state).toBe('PENDING_LOCAL_APPROVAL')
    expect(store.requestLogin('https://example.com/login').status).toBe('PENDING_EXECUTION')
  })

  it('returns anonymous, origin-bound, short-lived handles only', () => {
    let now = 1000
    const store = new BrokerStore(() => now)
    store.createSession(activeTab, entries, now + 120_000)
    const candidates = store.candidatesForActiveTab()
    expect(candidates).toHaveLength(1)
    expect(candidates[0]).toMatchObject({
      siteOrigin: 'https://example.com',
      candidateLabel: 'candidate-1',
      matchReason: 'exact_origin',
    })
    expect(JSON.stringify(candidates)).not.toMatch(/credential-a|username|password|title|path|space/)
    expect(candidates[0]?.handle).toMatch(/^[A-Za-z0-9_-]{43}$/)
    now += 60_001
    expect(() => store.requestFill(candidates[0]!.handle)).toThrowError(BrokerError)
  })

  it('reuses one live handle per credential instead of growing on repeated listing', () => {
    const now = 3000
    const store = new BrokerStore(() => now)
    store.createSession(activeTab, entries, now + 120_000)
    const first = store.candidatesForActiveTab()[0]!
    const second = store.candidatesForActiveTab()[0]!
    expect(second.handle).toBe(first.handle)
    store.requestFill(first.handle)
    expect(store.candidatesForActiveTab()[0]!.handle).not.toBe(first.handle)
  })

  it('consumes candidate handles once and exposes request state through a separate handle', () => {
    const now = 5000
    const store = new BrokerStore(() => now)
    const session = store.createSession(activeTab, entries, now + 120_000)
    const candidate = store.candidatesForActiveTab()[0]!
    const requested = store.requestFill(candidate.handle)
    expect(requested.status).toBe('PENDING_LOCAL_APPROVAL')
    expect(() => store.requestFill(candidate.handle)).toThrowError(/INVALID_HANDLE/)

    const pending = store.pendingRequests(session.id)
    expect(pending).toHaveLength(1)
    expect(pending[0]).toMatchObject({
      credentialId: 'credential-a',
      activeTab,
    })

    const executing = store.submitResult(pending[0]!.requestId, session.id, { status: 'executing' })
    expect(executing.executionToken).toMatch(/^[A-Za-z0-9_-]{43}$/)
    expect(store.requestStatus(requested.requestHandle).status).toBe('EXECUTING')
    expect(() => store.submitResult(pending[0]!.requestId, session.id, { status: 'filled', executionToken: 'wrong' }))
      .toThrowError(/INVALID_STATE_TRANSITION/)
    store.submitResult(pending[0]!.requestId, session.id, {
      status: 'filled',
      executionToken: executing.executionToken!,
    })
    expect(store.requestStatus(requested.requestHandle).status).toBe('FILLED')
    expect(() => store.requestStatus(requested.requestHandle)).toThrowError(/REQUEST_NOT_FOUND/)
  })

  it('revokes the prior active-tab epoch when the extension registers a new one', () => {
    const now = 10_000
    const store = new BrokerStore(() => now)
    const first = store.createSession(activeTab, entries, now + 120_000)
    const candidate = store.candidatesForActiveTab()[0]!
    store.createSession({ ...activeTab, tabId: 11, documentId: 'document-b' }, entries, now + 120_000)
    expect(() => store.pendingRequests(first.id)).toThrowError(/SESSION_NOT_FOUND/)
    expect(() => store.requestFill(candidate.handle)).toThrowError(/INVALID_HANDLE/)
  })

  it('caps pending work at three requests', () => {
    const now = 20_000
    const store = new BrokerStore(() => now)
    store.createSession(activeTab, entries, now + 120_000)
    for (let index = 0; index < 3; index += 1) {
      store.requestFill(store.candidatesForActiveTab()[0]!.handle)
    }
    expect(() => store.requestFill(store.candidatesForActiveTab()[0]!.handle)).toThrowError(/REQUEST_QUEUE_FULL/)
  })

  it('limits fill requests to five per minute even after denials', () => {
    const now = 30_000
    const store = new BrokerStore(() => now)
    const session = store.createSession(activeTab, entries, now + 120_000)
    for (let index = 0; index < 5; index += 1) {
      const requested = store.requestFill(store.candidatesForActiveTab()[0]!.handle)
      const pending = store.pendingRequests(session.id)[0]!
      store.submitResult(pending.requestId, session.id, { status: 'denied' })
      store.requestStatus(requested.requestHandle)
    }
    expect(() => store.requestFill(store.candidatesForActiveTab()[0]!.handle)).toThrowError(/RATE_LIMITED/)
  })

  it('queues a session-independent browser login without a credential identifier', () => {
    const now = 40_000
    const store = new BrokerStore(() => now)
    const firstSession = store.createSession(activeTab, entries, now + 120_000)
    const requested = store.requestLogin('https://example.com/login', '仕事/Example')
    expect(requested).toMatchObject({ status: 'PENDING_EXECUTION', expiresAt: now + 60_000 })

    const firstPending = store.pendingRequests(firstSession.id)
    expect(firstPending).toEqual([{
      requestId: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/),
      kind: 'browser_login',
      targetUrl: 'https://example.com/login',
      entryPath: '仕事/Example',
      createdAt: now,
      expiresAt: now + 60_000,
    }])
    expect(JSON.stringify(firstPending)).not.toMatch(/credentialId|username|password|entryId|sessionId/)

    const secondSession = store.createSession({ ...activeTab, documentId: 'document-b' }, entries, now + 120_000)
    const pending = store.pendingRequests(secondSession.id)[0]!
    const executing = store.submitResult(pending.requestId, secondSession.id, { status: 'executing' })
    store.submitResult(pending.requestId, secondSession.id, {
      status: 'filled',
      executionToken: executing.executionToken!,
    })
    expect(store.requestStatus(requested.requestHandle).status).toBe('FILLED')
    expect(() => store.requestStatus(requested.requestHandle)).toThrowError(/REQUEST_NOT_FOUND/)
  })

  it('enforces HTTPS and no embedded credentials in the domain operation', () => {
    const store = new BrokerStore(() => 45_000)
    expect(() => store.requestLogin('http://example.com/login')).toThrowError(/INVALID_LOGIN_TARGET/)
    expect(() => store.requestLogin('https://user:pass@example.com/login')).toThrowError(/INVALID_LOGIN_TARGET/)
    expect(() => store.requestLogin('https://example.com/login', ' bad/path')).toThrowError(/INVALID_ENTRY_PATH/)
  })

  it('shares the three-item pending queue between fill and browser-login requests', () => {
    const now = 50_000
    const store = new BrokerStore(() => now)
    store.createSession(activeTab, entries, now + 120_000)
    store.requestFill(store.candidatesForActiveTab()[0]!.handle)
    store.requestLogin('https://example.com/login')
    store.requestFill(store.candidatesForActiveTab()[0]!.handle)
    expect(() => store.requestLogin('https://other.example/login')).toThrowError(/REQUEST_QUEUE_FULL/)
  })

  it('shares the per-minute request rate between browser-login and fill operations', () => {
    const now = 60_000
    const store = new BrokerStore(() => now)
    const session = store.createSession(activeTab, entries, now + 120_000)
    for (let index = 0; index < 5; index += 1) {
      const requested = store.requestLogin(`https://example.com/login/${index}`)
      const pending = store.pendingRequests(session.id)[0]!
      store.submitResult(pending.requestId, session.id, { status: 'denied' })
      store.requestStatus(requested.requestHandle)
    }
    expect(() => store.requestFill(store.candidatesForActiveTab()[0]!.handle)).toThrowError(/RATE_LIMITED/)
  })

  it('binds credential.use execution and results to the first polling extension session', () => {
    const now = 70_000
    const store = new BrokerStore(() => now)
    const first = store.createSession(activeTab, entries, now + 120_000)
    store.requestCredentialUse('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb')
    const pending = store.pendingRequests(first.id)[0]!
    expect(pending).toMatchObject({ kind: 'credential_use', sessionId: first.id })

    const second = store.createSession({ ...activeTab, documentId: 'document-b' }, entries, now + 120_000)
    expect(store.pendingRequests(second.id)).toEqual([])
    expect(() => store.submitResult(pending.requestId, second.id, { status: 'executing' }))
      .toThrowError(/REQUEST_NOT_FOUND/)
  })
})
