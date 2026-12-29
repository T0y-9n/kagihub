import { describe, expect, it } from 'vitest'
import { BrokerStore } from '../src/store.js'
import { requestCardFillBodySchema } from '../src/schemas.js'

const tab = { origin: 'https://checkout-fixture.test', tabId: 1, windowId: 2, documentId: 'checkout-document' }
const expected = { host: 'checkout-fixture.test', merchant: 'Fixture shop', amount: '19.50', currency: 'USD' }

describe('card fill requests', () => {
  it('binds an approval to one HTTPS session and returns only terminal reason codes', () => {
    const store = new BrokerStore()
    const session = store.createSession(tab, [], Date.now() + 120_000)
    const status = store.requestCardFill(expected)
    expect(status).toMatchObject({ status: 'PENDING_LOCAL_APPROVAL' })
    const [pending] = store.pendingRequests(session.id)
    expect(pending).toMatchObject({ kind: 'card_fill', activeTab: tab, expected })
    expect(() => store.submitResult(pending!.requestId, 'wrong-session', { status: 'executing' })).toThrow('REQUEST_NOT_FOUND')
    const { executionToken } = store.submitResult(pending!.requestId, session.id, { status: 'executing' })
    expect(() => store.submitResult(pending!.requestId, session.id, { status: 'executing' })).toThrow('INVALID_STATE_TRANSITION')
    store.submitResult(pending!.requestId, session.id, { status: 'failed', executionToken: executionToken!, errorCode: 'PAYMENT_MISMATCH' })
    expect(store.requestStatus(status.requestHandle)).toEqual({ ...status, status: 'FAILED', resultCode: 'PAYMENT_MISMATCH' })
  })

  it('rejects a different expected host and aborts if the active session changes', () => {
    const store = new BrokerStore()
    store.createSession(tab, [], Date.now() + 120_000)
    expect(() => store.requestCardFill({ host: 'other-fixture.test' })).toThrow('PAYMENT_MISMATCH')
    const status = store.requestCardFill({})
    store.createSession({ ...tab, documentId: 'new-document' }, [], Date.now() + 120_000)
    expect(store.requestStatus(status.requestHandle).status).toBe('ABORTED')
  })

  it('rejects unexpected values and card fields at the request boundary', () => {
    expect(requestCardFillBodySchema.safeParse(expected).success).toBe(true)
    expect(requestCardFillBodySchema.safeParse({ ...expected, cardNumber: 'test-only' }).success).toBe(false)
    expect(requestCardFillBodySchema.safeParse({ ...expected, amount: '19.50 USD' }).success).toBe(false)
  })

  it('keeps refusals terminal and prevents execution after expiry', () => {
    let now = Date.now()
    const store = new BrokerStore(() => now)
    const session = store.createSession(tab, [], now + 120_000)
    const denied = store.requestCardFill({})
    const [first] = store.pendingRequests(session.id)
    store.submitResult(first!.requestId, session.id, { status: 'denied' })
    expect(() => store.submitResult(first!.requestId, session.id, { status: 'executing' })).toThrow('INVALID_STATE_TRANSITION')
    expect(store.requestStatus(denied.requestHandle).status).toBe('DENIED')
    const expired = store.requestCardFill({})
    const [second] = store.pendingRequests(session.id)
    now = expired.expiresAt
    expect(() => store.submitResult(second!.requestId, session.id, { status: 'executing' })).toThrow('INVALID_STATE_TRANSITION')
    expect(store.requestStatus(expired.requestHandle).status).toBe('EXPIRED')
  })
})
