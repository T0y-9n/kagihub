import assert from 'node:assert/strict'
import test from 'node:test'
import * as capture from './password-capture-envelope.js'

const now = 10_000
const session = { id: 'one', expiresAt: now + 100 }
const envelope = { id: 'first', origin: 'https://example.test', tabId: 12, documentId: 'origin-document', sessionId: session.id, expiresAt: now + 50 }
const choice = { candidateId: envelope.id, tabId: envelope.tabId, documentId: envelope.documentId, sessionId: session.id, selectedAt: now - 1 }

test('a pending or expired candidate cannot be delivered', () => {
  for (const selection of [undefined, false, {}, { ...choice, candidateId: 'second' },
    { ...choice, sessionId: 'other' }, { ...choice, selectedAt: now + 1 }]) {
    assert.equal(capture.mayDeliverPasswordCapture(envelope, session, selection, now), false)
  }
  for (const expiresAt of [now, NaN, Infinity]) {
    assert.equal(capture.mayDeliverPasswordCapture({ ...envelope, expiresAt }, session, choice, now), false)
    assert.equal(capture.mayDeliverPasswordCapture(envelope, { ...session, expiresAt }, choice, now), false)
  }
})

test('a selection applies only to its candidate and current session', () => {
  assert.equal(capture.mayDeliverPasswordCapture(envelope, session, choice, now), true)
  assert.equal(capture.mayDeliverPasswordCapture({ ...envelope, sessionId: 'other' }, session, choice, now), false)
  assert.equal(capture.mayDeliverPasswordCapture(envelope, null, choice, now), false)
})

test('listing projects only non-secret metadata and skips incomplete or expired records', () => {
  const metadata = { id: envelope.id, sessionId: session.id, expiresAt: envelope.expiresAt, origin: 'https://example.test' }
  const record = { ...envelope, ...metadata, version: 1, ephemeralPublicKey: 'A'.repeat(87), ciphertext: 'A'.repeat(22), iv: 'A'.repeat(16), account: 'unlisted' }
  assert.deepEqual(capture.passwordCaptureReviewMetadata(record, session, now), metadata)
  for (const item of [envelope, { ...record, origin: 'http://example.test' },
    { ...record, origin: 'https://example.test/path' }, { ...record, expiresAt: now },
    { ...record, sessionId: 'other' }]) {
    assert.equal(capture.passwordCaptureReviewMetadata(item, session, now), null)
  }
})

test('open ignores caller-supplied approval and is bound to one stored choice and origin', () => {
  const item = { ...envelope, origin: 'https://example.test' }
  const request = { id: item.id, origin: item.origin, sessionId: item.sessionId, reviewApproved: true, reviewSelection: choice }
  assert.equal(capture.selectedPasswordCapture(item, session, request, now), null)
  const selected = { ...item, reviewSelection: choice, version: 1,
    ephemeralPublicKey: 'A'.repeat(87), iv: 'A'.repeat(16), ciphertext: 'A'.repeat(22), other: 'unlisted' }
  for (const change of [{ id: 'another' }, { origin: 'https://other.test' }, { sessionId: 'other' }]) {
    assert.equal(capture.selectedPasswordCapture(selected, session, { ...request, ...change }, now), null)
  }
  assert.deepEqual(capture.selectedPasswordCapture(selected, session, request, now), {
    id: item.id, sessionId: item.sessionId, expiresAt: item.expiresAt, origin: item.origin, tabId: item.tabId, documentId: item.documentId,
    version: 1, ephemeralPublicKey: 'A'.repeat(87), iv: 'A'.repeat(16), ciphertext: 'A'.repeat(22),
  })
})

test('a selection bound to another tab or document cannot authorize delivery', () => {
  assert.equal(capture.mayDeliverPasswordCapture(envelope, session, { ...choice, tabId: 13 }, now), false)
  assert.equal(capture.mayDeliverPasswordCapture(envelope, session, { ...choice, documentId: 'different' }, now), false)
  assert.equal(capture.mayDeliverPasswordCapture({ ...envelope, documentId: '' }, session, { ...choice, documentId: '' }, now), false)
})
