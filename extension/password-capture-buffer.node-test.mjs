import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import test from 'node:test'
import { isDeepStrictEqual } from 'node:util'
import * as buffer from './password-capture-buffer.js'
import { createPasswordCaptureBufferKey, decryptLockedPasswordCapture, encryptLockedPasswordCapture } from './password-capture-buffer.js'

const now = 1_800_000_000_000
const candidate = {
  id: `candidate-${randomUUID()}`, origin: 'https://login.example.test', vaultOrigin: 'https://vault.example.test',
  vaultBinding: 'A'.repeat(43), tabId: 4, documentId: 'form-document',
  username: `generated-account-${randomUUID()}`, password: `generated-password-${randomUUID()}`, passwordKind: 'current',
  capturedAt: now - 1, expiresAt: now + 60_000,
}

test('worker-start loss notices count unique locked candidates not still in the active queue, including expired ones', () => {
  const collect = buffer.collectPasswordCaptureStartupLossNotices
  assert.equal(typeof collect, 'function', 'worker-start loss notices must be available')
  const locked = [
    { version: 1, id: 'lost-one', vaultBinding: 'A'.repeat(43), expiresAt: now + 60_000 },
    { version: 1, id: 'lost-one', vaultBinding: 'A'.repeat(43), expiresAt: now + 60_000 },
    { version: 1, id: 'still-readable', vaultBinding: 'A'.repeat(43), expiresAt: now + 60_000 },
    { version: 1, id: 'other-vault', vaultBinding: 'B'.repeat(43), expiresAt: now + 60_000 },
    { version: 1, id: 'expired', vaultBinding: 'A'.repeat(43), expiresAt: now },
    { version: 1, id: '', expiresAt: now + 60_000 },
  ]
  const active = [{ id: 'still-readable', sessionId: 'session-a', expiresAt: now + 30_000 }]
  const notices = collect({}, locked, active, { id: 'session-a', vaultBinding: 'A'.repeat(43), expiresAt: now + 60_000 }, true, now, () => 'notice-a')
  assert.deepEqual(notices, {
    ['A'.repeat(43)]: { id: 'notice-a', vaultBinding: 'A'.repeat(43), discardedCount: 0, lostLockedCount: 2 },
    ['B'.repeat(43)]: { id: 'notice-a', vaultBinding: 'B'.repeat(43), discardedCount: 0, lostLockedCount: 1 },
  })
})

test('worker restart records locked candidate loss when there is no live capture session', () => {
  const collect = buffer.collectPasswordCaptureStartupLossNotices
  assert.equal(typeof collect, 'function', 'worker startup must account for locked candidates without a capture session')
  const binding = 'A'.repeat(43)
  const notices = collect({}, [
    { version: 1, id: 'locked-a', vaultBinding: binding, expiresAt: now + 60_000 },
    { version: 1, id: 'locked-a', vaultBinding: binding, expiresAt: now + 60_000 },
    { version: 1, id: 'expired', vaultBinding: binding, expiresAt: now },
  ], [], null, false, now, () => 'restart-notice')

  assert.deepEqual(notices, {
    [binding]: { id: 'restart-notice', vaultBinding: binding, discardedCount: 0, lostLockedCount: 2 },
  })
})

test('pruned locked candidates leave a per-vault count unless the same candidate remains available elsewhere', () => {
  const collect = buffer.collectPasswordCaptureQueueLossNotices
  assert.equal(typeof collect, 'function', 'removing locked candidates must preserve a non-secret loss notice')
  const binding = 'A'.repeat(43)
  const locked = [
    { version: 1, id: 'expired', vaultBinding: binding, expiresAt: now, username: candidate.username, password: candidate.password },
    { version: 1, id: 'closed-tab', vaultBinding: binding, expiresAt: now + 60_000 },
    { version: 1, id: 'closed-tab', vaultBinding: binding, expiresAt: now + 60_000 },
    { version: 1, id: 'still-in-locked-queue', vaultBinding: binding, expiresAt: now + 60_000 },
    { version: 1, id: 'active-candidate', vaultBinding: binding, expiresAt: now + 60_000 },
    { version: 1, id: 'other-vault', vaultBinding: 'B'.repeat(43), expiresAt: now + 60_000 },
    { version: 1, id: '', expiresAt: now + 60_000 },
  ]
  const survivors = [locked[3]]
  const active = [{ id: 'active-candidate', sessionId: 'session-a', expiresAt: now + 30_000 }]
  const activeSession = { id: 'session-a', vaultBinding: binding, expiresAt: now + 60_000 }

  const notices = collect({}, active, active, [activeSession], [activeSession], locked, survivors, () => 'pruned-notice')

  assert.ok(isDeepStrictEqual(notices, {
    [binding]: { id: 'pruned-notice', vaultBinding: binding, discardedCount: 0, lostLockedCount: 2 },
    ['B'.repeat(43)]: { id: 'pruned-notice', vaultBinding: 'B'.repeat(43), discardedCount: 0, lostLockedCount: 1 },
  }), 'loss notices must contain only per-vault counts')
  assert.equal(JSON.stringify(notices).includes(candidate.password), false)
  assert.equal(JSON.stringify(notices).includes(candidate.username), false)
  assert.equal(JSON.stringify(notices).includes('login.example.test'), false)
})

test('queue cleanup counts both queue types once when a duplicated candidate is removed from both', () => {
  const collect = buffer.collectPasswordCaptureQueueLossNotices
  assert.equal(typeof collect, 'function', 'active and locked queue cleanup must share one loss accounting path')
  const binding = 'A'.repeat(43)
  const session = { id: 'session-a', vaultBinding: binding, expiresAt: now + 60_000 }
  const activeBefore = [
    { id: 'duplicate', sessionId: session.id, expiresAt: now },
    { id: 'still-active', sessionId: session.id, expiresAt: now + 60_000 },
  ]
  const activeAfter = [{ id: 'still-active', sessionId: session.id, expiresAt: now + 60_000 }]
  const lockedBefore = [
    { version: 1, id: 'duplicate', vaultBinding: binding, expiresAt: now },
    { version: 1, id: 'locked-only', vaultBinding: binding, expiresAt: now + 60_000 },
    { version: 1, id: 'still-locked', vaultBinding: 'B'.repeat(43), expiresAt: now + 60_000 },
  ]
  const lockedAfter = [lockedBefore[2]]

  const notices = collect({}, activeBefore, activeAfter, [session], [session], lockedBefore, lockedAfter, () => 'queue-notice')

  assert.deepEqual(notices, {
    [binding]: { id: 'queue-notice', vaultBinding: binding, discardedCount: 1, lostLockedCount: 1 },
  })
  assert.equal(JSON.stringify(notices).includes('duplicate'), false)
})

test('queue cleanup does not report a locked candidate that remains in the active queue', () => {
  const collect = buffer.collectPasswordCaptureQueueLossNotices
  assert.equal(typeof collect, 'function', 'queue loss accounting must compare both queues before recording a loss')
  const binding = 'A'.repeat(43)
  const session = { id: 'session-a', vaultBinding: binding, expiresAt: now + 60_000 }
  const active = [{ id: 'same-candidate', sessionId: session.id, expiresAt: now + 60_000 }]
  const locked = [{ version: 1, id: 'same-candidate', vaultBinding: binding, expiresAt: now + 60_000 }]

  const notices = collect({}, active, active, [session], [session], locked, [], () => 'duplicate-notice')

  assert.deepEqual(notices, {})
})

test('a locked candidate is promoted when the matching active entry has already expired', () => {
  const hasCandidate = buffer.hasPasswordCaptureQueueCandidate
  assert.equal(typeof hasCandidate, 'function', 'promotion must check only entries that survive active-queue cleanup')
  const active = [
    { id: 'expired-copy', sessionId: 'session-a', expiresAt: now },
    { id: 'live-copy', sessionId: 'session-a', expiresAt: now + 60_000 },
  ]

  assert.equal(hasCandidate(active, 'expired-copy', 'session-a', now), false)
  assert.equal(hasCandidate(active, 'live-copy', 'session-a', now), true)
  assert.equal(hasCandidate(active, 'live-copy', 'session-b', now), false)
})

test('vault tab reuse requires the current tab URL to match the exact configured app origin', () => {
  const matchesVault = buffer.isPasswordCaptureVaultTab
  assert.equal(typeof matchesVault, 'function', 'a stale owner tab must not be activated on another site')

  assert.equal(matchesVault({ url: 'https://vault.example.test/capture?open=1' }, 'https://vault.example.test'), true)
  assert.equal(matchesVault({ url: 'https://vault.example.test/capture?open=1', pendingUrl: 'https://vault.example.test/entries' }, 'https://vault.example.test'), true)
  assert.equal(matchesVault({ url: 'blob:https://vault.example.test/document-id' }, 'https://vault.example.test'), false)
  assert.equal(matchesVault({ url: 'https://vault.example.test/capture?open=1', pendingUrl: 'blob:https://vault.example.test/document-id' }, 'https://vault.example.test'), false)
  assert.equal(matchesVault({ url: 'https://vault.example.test/capture?open=1', pendingUrl: 'https://outside.example.test' }, 'https://vault.example.test'), false)
  assert.equal(matchesVault({ url: 'https://outside.example.test' }, 'https://vault.example.test'), false)
  assert.equal(matchesVault({ url: 'https://outside.example.test', pendingUrl: 'https://vault.example.test' }, 'https://vault.example.test'), false)
  const credentialedUrl = new URL('https://vault.example.test')
  credentialedUrl.username = 'fixture-user'
  credentialedUrl.password = 'fixture-pass'
  assert.equal(matchesVault({ url: credentialedUrl.href }, 'https://vault.example.test'), false)
  assert.equal(matchesVault({ url: 'https://vault.example.test/capture?open=1', pendingUrl: credentialedUrl.href }, 'https://vault.example.test'), false)
  assert.equal(matchesVault({ url: 'http://127.0.0.1:4173/' }, 'http://127.0.0.1:4173'), true)
})

test('loss notices remain until the matching vault acknowledges the latest notice id', () => {
  const record = buffer.recordPasswordCaptureLossNotice
  const read = buffer.readPasswordCaptureLossNotice
  const acknowledge = buffer.acknowledgePasswordCaptureLossNotice
  assert.equal(typeof record, 'function', 'loss notice writer must be available')
  assert.equal(typeof read, 'function', 'loss notice reader must be available')
  assert.equal(typeof acknowledge, 'function', 'loss notice acknowledgement must be available')
  const binding = 'A'.repeat(43)
  const otherBinding = 'B'.repeat(43)
  const first = record({}, binding, { discardedCount: 2 }, 'notice-a')
  const second = record(first, binding, { lostLockedCount: 3 }, 'notice-b')
  const notice = read(second, binding)
  assert.deepEqual(notice, { id: 'notice-b', vaultBinding: binding, discardedCount: 2, lostLockedCount: 3 })
  assert.equal(read(second, otherBinding), null)
  assert.deepEqual(acknowledge(second, binding, 'notice-a'), second)
  assert.deepEqual(acknowledge(second, binding, 'notice-b'), {})
})

test('ordinary session cleanup counts active losses including TTL-expired candidates', () => {
  const collect = buffer.collectPasswordCaptureQueueLossNotices
  assert.equal(typeof collect, 'function', 'expired-session cleanup must retain non-secret loss counts')
  const binding = 'A'.repeat(43)
  const activeSession = { id: 'capture-session', vaultBinding: binding, expiresAt: now - 1 }
  const activeQueue = [
    { id: 'candidate-a', sessionId: activeSession.id, expiresAt: now + 60_000 },
    { id: 'candidate-a', sessionId: activeSession.id, expiresAt: now + 60_000 },
    { id: 'expired', sessionId: activeSession.id, expiresAt: now },
    { id: 'other-session', sessionId: 'another-session', expiresAt: now + 60_000 },
  ]
  const notices = collect({}, activeQueue, [], [activeSession], [], [], [], () => 'cleanup-notice')
  assert.deepEqual(notices, {
    [binding]: { id: 'cleanup-notice', vaultBinding: binding, discardedCount: 2, lostLockedCount: 0 },
  })
})

test('locked capture storage contains only ciphertext and is decryptable only by the worker memory key', async () => {
  const key = await createPasswordCaptureBufferKey()
  const envelope = await encryptLockedPasswordCapture(candidate, key, now)
  assert.equal(JSON.stringify(envelope).includes(candidate.username), false)
  assert.equal(JSON.stringify(envelope).includes(candidate.password), false)
  assert.ok(isDeepStrictEqual(await decryptLockedPasswordCapture(envelope, key, now), candidate), 'decrypted candidate did not match the submitted values')
  await assert.rejects(decryptLockedPasswordCapture(envelope, await createPasswordCaptureBufferKey(), now))
})

test('locked capture envelopes reject tampered bindings and expired candidates', async () => {
  const key = await createPasswordCaptureBufferKey()
  const envelope = await encryptLockedPasswordCapture(candidate, key, now)
  await assert.rejects(decryptLockedPasswordCapture({ ...envelope, origin: 'https://other.example.test' }, key, now))
  await assert.rejects(decryptLockedPasswordCapture({ ...envelope, vaultBinding: 'B'.repeat(43) }, key, now))
  await assert.rejects(decryptLockedPasswordCapture(envelope, key, candidate.expiresAt))
})

test('maximum-length escaped passwords remain recoverable from the locked buffer', async () => {
  const key = await createPasswordCaptureBufferKey()
  const longCandidate = { ...candidate, password: '\0'.repeat(10_000) }
  const envelope = await encryptLockedPasswordCapture(longCandidate, key, now)
  assert.ok(isDeepStrictEqual(await decryptLockedPasswordCapture(envelope, key, now), longCandidate), 'maximum-length candidate did not match the submitted values')
})
