import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import {
  createPasswordCaptureFailureNotice,
  createPasswordCaptureFailureNoticeMemory,
  discardPasswordCaptureFailureNoticesBefore,
  readPasswordCaptureFailureNotice,
} from '../extension/password-capture-failure-notice.js'
import * as failureNoticeModule from '../extension/password-capture-failure-notice.js'

const sender = {
  id: 'extension-id',
  frameId: 0,
  origin: 'https://login.example.test',
  url: 'https://login.example.test/sign-in',
  documentId: 'source-document',
  tab: { id: 7 },
}

test('worker-memory failure notices survive same-origin document navigation without retaining exception details', () => {
  const memory = createPasswordCaptureFailureNoticeMemory()
  const notice = createPasswordCaptureFailureNotice(
    { error: 'CAPTURE_FAILED', detail: 'fixture-private-diagnostic' }, sender, 'notice-memory', 100,
  )
  assert.equal(memory.queue(notice, 100), true)
  assert.equal(memory.canAcknowledge(sender, 'notice-memory', 100), false)
  assert.equal(memory.markReady(sender, 'notice-memory', 101), true)
  assert.equal(memory.canAcknowledge({ ...sender, tab: { id: 8 } }, 'notice-memory', 102), false)
  assert.equal(memory.canAcknowledge(sender, 'notice-memory', 102), true)

  const nextDocument = { ...sender, documentId: 'submitted-document' }
  const result = memory.read(nextDocument, 102)
  assert.deepEqual(result.notice, { noticeId: 'notice-memory', error: 'CAPTURE_FAILED', appConfigured: false })
  assert.equal(JSON.stringify(result).includes('fixture-private-diagnostic'), false)
  assert.equal(memory.acknowledge(nextDocument, 'notice-memory', 103), true)
  assert.equal(memory.read(nextDocument, 104).notice, null)
})

test('worker-memory failure notices expire and do not cross tab, origin, or revocation boundaries', () => {
  const memory = createPasswordCaptureFailureNoticeMemory()
  const notice = createPasswordCaptureFailureNotice({ error: 'CAPTURE_FAILED' }, sender, 'notice-memory', 100)
  memory.queue(notice, 100)
  memory.markReady(sender, 'notice-memory', 101)

  assert.equal(memory.read({ ...sender, tab: { id: 8 } }, 102).notice, null)
  assert.equal(memory.read({ ...sender, origin: 'https://other.example.test', url: 'https://other.example.test/' }, 102).notice, null)
  memory.discardOrigins([sender.origin], 103)
  assert.equal(memory.read({ ...sender, documentId: 'submitted-document' }, 104).notice, null)

  const expiringMemory = createPasswordCaptureFailureNoticeMemory()
  expiringMemory.queue(notice, 100)
  expiringMemory.markReady(sender, 'notice-memory', 101)
  assert.equal(expiringMemory.read({ ...sender, documentId: 'submitted-document' }, 100 + 5 * 60 * 1000).notice, null)
})

test('a tab leaving an origin keeps its existing capture and notice IDs invalid after returning', () => {
  const createInvalidationMemory = failureNoticeModule.createPasswordCaptureOriginInvalidationMemory
  assert.equal(typeof createInvalidationMemory, 'function')
  if (typeof createInvalidationMemory !== 'function') return
  const invalidations = createInvalidationMemory()
  invalidations.track({ id: 'capture-a', tabId: 7, origin: sender.origin, expiresAt: 10_000 }, 100)
  invalidations.track({ id: 'notice-a', tabId: 7, origin: sender.origin, expiresAt: 10_000 }, 100)
  invalidations.track({ id: 'capture-other-tab', tabId: 8, origin: sender.origin, expiresAt: 10_000 }, 100)
  const storedNotice = { id: 'stored-a', tabId: 7, origin: sender.origin, expiresAt: 10_000 }

  assert.equal(invalidations.invalidateTabLeavingOrigin(7, 'https://other.example.test', [storedNotice], 101), 3)
  assert.equal(invalidations.isInvalidated('capture-a', 102), true)
  assert.equal(invalidations.isInvalidated('notice-a', 102), true)
  assert.equal(invalidations.isInvalidated('stored-a', 102), true)
  assert.equal(invalidations.isInvalidated('capture-other-tab', 102), false)

  invalidations.track({ id: 'capture-b', tabId: 7, origin: 'https://other.example.test', expiresAt: 10_000 }, 103)
  invalidations.invalidateTabLeavingOrigin(7, sender.origin, [], 104)
  assert.equal(invalidations.isInvalidated('capture-a', 105), true)
  assert.equal(invalidations.isInvalidated('notice-a', 105), true)
  assert.equal(invalidations.isInvalidated('capture-b', 105), true)
  assert.equal(invalidations.isInvalidated('new-a', 105), false)
  assert.equal(invalidations.isInvalidated('capture-a', 10_001), false)
})

test('origin invalidations can be restored after the service worker restarts', () => {
  const createInvalidationMemory = failureNoticeModule.createPasswordCaptureOriginInvalidationMemory
  assert.equal(typeof createInvalidationMemory, 'function')
  if (typeof createInvalidationMemory !== 'function') return
  const firstWorker = createInvalidationMemory()
  firstWorker.track({ id: 'notice-a', tabId: 7, origin: sender.origin, expiresAt: 10_000 }, 100)
  firstWorker.invalidateTabLeavingOrigin(7, 'https://other.example.test', [], 101)

  const persisted = firstWorker.invalidatedItems(102)
  assert.deepEqual(persisted, [{ id: 'notice-a', tabId: 7, origin: sender.origin, expiresAt: 10_000 }])
  const restartedWorker = createInvalidationMemory()
  restartedWorker.restoreInvalidatedItems(persisted, 103)
  assert.equal(restartedWorker.isInvalidated('notice-a', 104), true)
  assert.equal(restartedWorker.isInvalidated('notice-a', 10_001), false)
})

test('the newest notice wins when a prior session notice and a memory fallback overlap', () => {
  const older = createPasswordCaptureFailureNotice({ error: 'CAPTURE_QUEUE_FULL' }, sender, 'notice-old', 100)
  const newer = createPasswordCaptureFailureNotice({ error: 'CAPTURE_FAILED' }, sender, 'notice-new', 200)
  older.ready = true
  newer.ready = true

  assert.equal(readPasswordCaptureFailureNotice([older, newer], { ...sender, documentId: 'submitted-document' }, 201)
    .notice?.noticeId, 'notice-new')
})

test('acknowledging one notice does not remove another notice created in the same millisecond', () => {
  const acknowledged = createPasswordCaptureFailureNotice({ error: 'CAPTURE_QUEUE_FULL' }, sender, 'notice-ack', 100)
  const newer = createPasswordCaptureFailureNotice({ error: 'CAPTURE_FAILED' }, sender, 'notice-new', 100)
  const remaining = discardPasswordCaptureFailureNoticesBefore(
    [acknowledged, newer], sender.tab.id, sender.origin, acknowledged.createdAt, acknowledged.noticeId,
    acknowledged.sequence, 101,
  )

  assert.deepEqual(remaining.map(item => item.noticeId), ['notice-new'])
  assert.deepEqual(discardPasswordCaptureFailureNoticesBefore(
    [acknowledged, newer], sender.tab.id, sender.origin, newer.createdAt, newer.noticeId, newer.sequence, 101,
  ), [])
})

test('background converts thrown capture errors to the safe notice path with a separate notification ID', async () => {
  const background = await readFile(new URL('../extension/background.js', import.meta.url), 'utf8')
  assert.match(background, /catch \{\s*result = \{ ok: false, error: "CAPTURE_FAILED" \};/u)
  assert.match(background, /passwordCaptureFailureNoticeMemory\.queue\(notice\)/u)
  assert.match(background, /if \(!capturePasswordCaptureFailureNoticeContextIsCurrent\(context, sender\)\)[\s\S]*?passwordCaptureFailureNoticeMemory\.queue\(notice\)/u)
  assert.match(background, /markPasswordCaptureFailureNoticeReadyForSender\(noticeId, sender, context\)/u)
  assert.match(background, /readPasswordCaptureFailureNotice\(\[\.\.\.eligible, \.\.\.liveMemoryNotices\], sender\)/u)
  assert.match(background, /passwordCaptureOriginInvalidationMemory\.track\(candidate, checkedAt\)/u)
  assert.match(background, /passwordCaptureOriginInvalidationMemory\.track\(notice\)/u)
  assert.match(background, /passwordCaptureOriginInvalidationMemory\.invalidateTabLeavingOrigin\(tabId, observedOrigin\)/u)
  assert.match(background, /currentQueue = queueBefore\.filter\(item => item && !passwordCaptureOriginInvalidationMemory\.isInvalidated\(item\.id, checkedAt\)/u)
  assert.match(background, /eligibleQueue = queue\.filter\(item => !passwordCaptureOriginInvalidationMemory\.isInvalidated\(item\?\.id, now\)\)/u)
  assert.match(background, /!passwordCaptureOriginInvalidationMemory\.isInvalidated\(item\?\.id\)\s+&&\s+item\?\.tabId === tabId/u)
  const readFlow = background.match(/async function readPasswordCaptureFailureNoticeForSender[\s\S]*?\nasync function acknowledgePasswordCaptureFailureNoticeForSender/u)?.[0] ?? ''
  assert.doesNotMatch(readFlow, /invalidateTabLeavingOrigin/u)
  assert.match(readFlow, /restorePasswordCaptureOriginInvalidationMarkers/u)
  assert.match(readFlow, /captureTabOrigin\(currentTab\?\.pendingUrl \|\| currentTab\?\.url\) !== origin/u)
  assert.match(readFlow, /memoryResult\.notices\.filter\(item =>\s+!passwordCaptureOriginInvalidationMemory\.isInvalidated\(item\?\.noticeId\)\)/u)
  assert.match(readFlow, /readPasswordCaptureFailureNotice\(\[\.\.\.eligible, \.\.\.liveMemoryNotices\], sender\)/u)
  assert.doesNotMatch(readFlow, /readPasswordCaptureFailureNotice\(\[\.\.\.eligible, \.\.\.memoryResult\.notices\], sender\)/u)
  const expireFlow = background.match(/function expirePasswordCaptureTab[\s\S]*?\nchrome\.tabs\.onRemoved/u)?.[0] ?? ''
  assert.match(expireFlow, /\[\.\.\.queue, \.\.\.lockedQueue, \.\.\.failureNotices\]/u)
  assert.match(expireFlow, /persistPasswordCaptureOriginInvalidationMarkers/u)
  assert.ok(expireFlow.indexOf('persistPasswordCaptureOriginInvalidationMarkers') < expireFlow.indexOf('chrome.storage.session.set'))
  assert.match(background, /restorePasswordCaptureOriginInvalidationMarkers\(\[\.\.\.queue, \.\.\.lockedQueue\]\)/u)
  assert.match(background, /discardPasswordCaptureFailureNoticesBefore\(sessionResult\.notices, sender\.tab\.id, origin/u)
  assert.match(background, /notice\.kind === "capture-failed" \? PASSWORD_CAPTURE_FAILED_NOTIFICATION_PREFIX/u)
  assert.match(background, /notificationId\.startsWith\(PASSWORD_CAPTURE_FAILED_NOTIFICATION_PREFIX\)/u)
  assert.match(background, /passwordCaptureFailureNoticeMemory\.canAcknowledge\(sender, request\.noticeId\)/u)
  assert.doesNotMatch(background, /acknowledged: Boolean\(target\)/u)
  const storeFlow = background.match(/async function storePasswordCaptureFailureNotice[\s\S]*?\nasync function markPasswordCaptureFailureNoticeReadyForSender/u)?.[0] ?? ''
  const writeIndex = storeFlow.indexOf('chrome.storage.session.set')
  const postWriteContextIndex = storeFlow.indexOf('capturePasswordCaptureFailureNoticeContextIsCurrent(context, sender)', writeIndex)
  assert.ok(writeIndex >= 0 && postWriteContextIndex > writeIndex)
  const ackFlow = background.match(/async function acknowledgePasswordCaptureFailureNoticeForSender[\s\S]*?\nasync function clearPasswordCaptureNotification/u)?.[0] ?? ''
  assert.ok(ackFlow.indexOf('chrome.storage.session.set') < ackFlow.indexOf('passwordCaptureFailureNoticeMemory.acknowledge'))
})
