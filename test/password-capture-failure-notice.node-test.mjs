import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import * as failureNotice from '../extension/password-capture-failure-notice.js'
import {
  acknowledgePasswordCaptureFailureNotice,
  createPasswordCaptureFailureNotice,
  discardPasswordCaptureFailureNoticesForOrigins,
  discardPasswordCaptureFailureNoticesForTabAtOrigin,
  markPasswordCaptureFailureNoticeReady,
  queuePasswordCaptureFailureNotice,
  readPasswordCaptureFailureNotice,
  removePasswordCaptureFailureNotice,
} from '../extension/password-capture-failure-notice.js'

const now = 10_000
const sender = { id: 'extension-id', frameId: 0, documentId: 'old-document', origin: 'https://login.example.test',
  url: 'https://login.example.test/submit', tab: { id: 7 } }

test('a capture failure notice contains only a safe reason and its tab and origin binding', () => {
  const username = `fixture-${randomUUID()}`
  const password = `fixture-${randomUUID()}`
  const notice = createPasswordCaptureFailureNotice({ error: 'VAULT_NOT_BOUND', appConfigured: true,
    username, password }, sender, 'notice-1', now)

  assert.equal(JSON.stringify(notice).includes(username), false)
  assert.equal(JSON.stringify(notice).includes(password), false)

  assert.deepEqual(notice, {
    noticeId: 'notice-1',
    tabId: 7,
    origin: sender.origin,
    sourceDocumentId: sender.documentId,
    error: 'VAULT_NOT_BOUND',
    appConfigured: true,
    ready: false,
    createdAt: now,
    sequence: 1,
    expiresAt: now + 5 * 60 * 1000,
  })
})

test('failure notices reject unsupported reasons and non-HTTPS or unbound senders', () => {
  const validFailure = { error: 'VAULT_NOT_BOUND', appConfigured: true }
  assert.equal(createPasswordCaptureFailureNotice({ error: 'SITE_NOT_ALLOWED' }, sender, 'notice-1', now), null)
  assert.equal(createPasswordCaptureFailureNotice(validFailure, { ...sender, url: 'http://login.example.test' }, 'notice-1', now), null)
  assert.equal(createPasswordCaptureFailureNotice(validFailure, { ...sender, origin: 'https://other.example.test' }, 'notice-1', now), null)
  assert.equal(createPasswordCaptureFailureNotice(validFailure, { ...sender, frameId: 1 }, 'notice-1', now), null)
})

test('a capture processing failure can be carried without retaining the exception details', () => {
  const notice = createPasswordCaptureFailureNotice({ error: 'CAPTURE_FAILED', detail: 'fixture-private-diagnostic' },
    sender, 'notice-failed', now)

  assert.equal(notice?.error, 'CAPTURE_FAILED')
  assert.equal(JSON.stringify(notice).includes('fixture-private-diagnostic'), false)
  assert.equal(notice?.appConfigured, false)
})

test('a notice can be read by its source document or later document until display is acknowledged', () => {
  const notice = createPasswordCaptureFailureNotice({ error: 'CAPTURE_QUEUE_FULL' }, sender, 'notice-1', now)
  assert.equal(readPasswordCaptureFailureNotice([notice], sender, now + 1).notice, null)
  const prepared = markPasswordCaptureFailureNoticeReady([notice], sender, 'notice-1', now + 1)
  const sourceResult = readPasswordCaptureFailureNotice(prepared.notices, sender, now + 2)
  const nextDocumentResult = readPasswordCaptureFailureNotice(prepared.notices, { ...sender, documentId: 'new-document' }, now + 2)

  assert.equal(prepared.marked, true)
  assert.deepEqual(sourceResult.notice, { noticeId: 'notice-1', error: 'CAPTURE_QUEUE_FULL', appConfigured: false })
  assert.deepEqual(nextDocumentResult.notice, sourceResult.notice)
  assert.deepEqual(sourceResult.notices, prepared.notices)
  assert.deepEqual(nextDocumentResult.notices, prepared.notices)
})

test('another tab, another origin, or an expired notice cannot read the failure reason', () => {
  const notice = createPasswordCaptureFailureNotice({ error: 'CAPTURE_QUEUE_FULL' }, sender, 'notice-1', now)
  for (const requester of [{ ...sender, tab: { id: 8 }, documentId: 'new-document' },
    { ...sender, origin: 'https://other.example.test', url: 'https://other.example.test/' , documentId: 'new-document' }]) {
    const result = readPasswordCaptureFailureNotice([notice], requester, now + 1)
    assert.equal(result.notice, null)
    assert.deepEqual(result.notices, [notice])
  }
  const expired = readPasswordCaptureFailureNotice([notice], { ...sender, documentId: 'new-document' }, notice.expiresAt)
  assert.equal(expired.notice, null)
  assert.deepEqual(expired.notices, [])
})

test('the queue replaces an old notice for the same tab and discards expired entries', () => {
  const oldNotice = createPasswordCaptureFailureNotice({ error: 'CAPTURE_QUEUE_FULL' }, sender, 'notice-old', now)
  const newerNotice = createPasswordCaptureFailureNotice({ error: 'VAULT_NOT_BOUND', appConfigured: false },
    { ...sender, documentId: 'next-old-document' }, 'notice-new', now + 1)
  const result = queuePasswordCaptureFailureNotice([oldNotice], newerNotice, now + 1)

  assert.deepEqual(result, [newerNotice])
  assert.deepEqual(queuePasswordCaptureFailureNotice([oldNotice], newerNotice, oldNotice.expiresAt), [newerNotice])
})

test('only the matching tab, origin, document, and displayed notice ID can acknowledge it', () => {
  const pending = createPasswordCaptureFailureNotice({ error: 'CAPTURE_QUEUE_FULL' }, sender, 'notice-1', now)
  const notice = markPasswordCaptureFailureNoticeReady([pending], sender, 'notice-1', now + 1).notices[0]
  for (const [requester, noticeId] of [[sender, 'other-id'], [{ ...sender, tab: { id: 8 } }, 'notice-1'],
    [{ ...sender, origin: 'https://other.example.test', url: 'https://other.example.test/' }, 'notice-1']]) {
    assert.equal(acknowledgePasswordCaptureFailureNotice([notice], requester, noticeId, now).acknowledged, false)
  }
  const acknowledged = acknowledgePasswordCaptureFailureNotice([notice], sender, 'notice-1', now)
  assert.equal(acknowledged.acknowledged, true)
  assert.deepEqual(acknowledged.notices, [])
})

test('only a pending notice from the original tab and document can be marked ready', () => {
  const notice = createPasswordCaptureFailureNotice({ error: 'CAPTURE_QUEUE_FULL' }, sender, 'notice-1', now)
  assert.equal(markPasswordCaptureFailureNoticeReady([notice], { ...sender, documentId: 'other-document' }, 'notice-1', now + 1).marked, false)
  assert.equal(markPasswordCaptureFailureNoticeReady([notice], { ...sender, tab: { id: 8 } }, 'notice-1', now + 1).marked, false)
  assert.equal(markPasswordCaptureFailureNoticeReady([notice], sender, 'other-id', now + 1).marked, false)
})

test('an OS notification result removes only the pending notice with its exact ID', () => {
  const first = createPasswordCaptureFailureNotice({ error: 'CAPTURE_QUEUE_FULL' }, sender, 'notice-1', now)
  const second = createPasswordCaptureFailureNotice({ error: 'VAULT_NOT_BOUND', appConfigured: true },
    { ...sender, tab: { id: 8 } }, 'notice-2', now)
  const result = removePasswordCaptureFailureNotice([first, second], 7, sender.origin, 'notice-1', now + 1)
  assert.equal(result.removed, true)
  assert.deepEqual(result.notices, [second])
  assert.equal(removePasswordCaptureFailureNotice(result.notices, 7, sender.origin, 'other-id', now + 1).removed, false)
})

test('a navigation to a different origin discards pending notices for that tab', () => {
  const notice = createPasswordCaptureFailureNotice({ error: 'CAPTURE_QUEUE_FULL' }, sender, 'notice-1', now)
  assert.deepEqual(discardPasswordCaptureFailureNoticesForTabAtOrigin([notice], 7, 'https://other.example.test', now), [])
  assert.deepEqual(discardPasswordCaptureFailureNoticesForTabAtOrigin([notice], 8, 'https://other.example.test', now), [notice])
})

test('a failed capture cannot restore its notice after the source tab leaves and returns to the origin', () => {
  assert.equal(typeof failureNotice.createPasswordCaptureFailureNoticeContext, 'function')
  const context = failureNotice.createPasswordCaptureFailureNoticeContext(sender)

  failureNotice.invalidatePasswordCaptureFailureNoticeContext(context, sender.tab.id, 'https://other.example.test')
  failureNotice.invalidatePasswordCaptureFailureNoticeContext(context, sender.tab.id, sender.origin)

  assert.equal(failureNotice.capturePasswordCaptureFailureNoticeContextIsCurrent(context, sender), false)
})

test('a site stop only targets the tab still showing the requested HTTPS origin', () => {
  assert.equal(typeof failureNotice.passwordCaptureOriginStopTargetMatches, 'function')
  const matches = failureNotice.passwordCaptureOriginStopTargetMatches

  assert.equal(matches({ id: 7, url: sender.url }, 7, sender.origin), true)
  assert.equal(matches({ id: 8, url: sender.url }, 7, sender.origin), false)
  assert.equal(matches({ id: 7, url: 'https://other.example.test/' }, 7, sender.origin), false)
  assert.equal(matches({ id: 7, url: sender.url, pendingUrl: 'https://other.example.test/' }, 7, sender.origin), false)
})

test('revoking an origin removes all pending notices for that origin', () => {
  const first = createPasswordCaptureFailureNotice({ error: 'CAPTURE_QUEUE_FULL' }, sender, 'notice-1', now)
  const second = createPasswordCaptureFailureNotice({ error: 'VAULT_NOT_BOUND', appConfigured: true },
    { ...sender, tab: { id: 8 } }, 'notice-2', now)
  assert.deepEqual(discardPasswordCaptureFailureNoticesForOrigins([first, second], [sender.origin], now), [])
})

test('the browser acceptance checks the same fallback notice element the content script creates', async () => {
  const content = await readFile(new URL('../extension/password-capture-content.js', import.meta.url), 'utf8')
  const acceptance = await readFile(new URL('../extension/e2e/password-capture-form.mjs', import.meta.url), 'utf8')
  const noticePrefix = content.match(/const id = `([^$]+)-\$\{noticeId\}`/u)?.[1]

  assert.equal(typeof noticePrefix, 'string')
  assert.ok(acceptance.includes(`id^="${noticePrefix}-"`))
})
