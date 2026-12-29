import assert from 'node:assert/strict'
import test from 'node:test'

const flow = await import('./passwordCaptureReview.ts').catch(error => {
  if (error.code === 'ERR_MODULE_NOT_FOUND' && error.url?.endsWith('/passwordCaptureReview.ts')) return {}
  throw error
})
const captured = () => ({
  id: crypto.randomUUID(), origin: 'https://login.example.test', tabId: 1, documentId: crypto.randomUUID(),
  username: crypto.randomUUID(), password: crypto.randomUUID(), passwordKind: 'current',
  capturedAt: Date.now(), expiresAt: Date.now() + 60000,
})
test('review offers only metadata and writable destinations', async () => {
  assert.equal(typeof flow.prepareCaptureReview, 'function')
  const candidate = captured()
  const view = await flow.prepareCaptureReview(candidate, [], ['personal'])
  assert.equal(JSON.stringify(view).includes(candidate.username) || JSON.stringify(view).includes(candidate.password), false)
  assert.deepEqual(view.spaces, ['personal'])
  assert.equal(view.origin, candidate.origin)
  assert.equal(view.options.length, 0)
})

test('an unavailable item can never become a new personal login through a shared read-only match', async () => {
  assert.equal(typeof flow.prepareCaptureReview, 'function')
  const candidate = captured()
  const entry = { id: crypto.randomUUID(), kind: 'login', title: '既存', space: 'shared', fields: [
    { purpose: 'username', value: candidate.username }, { purpose: 'password', value: candidate.password },
  ], url: candidate.origin }
  const view = await flow.prepareCaptureReview(candidate, [entry], ['personal'])
  assert.equal(JSON.stringify(view).includes(candidate.username) || JSON.stringify(view).includes(candidate.password), false)
  assert.equal(view.options.length, 0)
  assert.equal(view.allowCreate, false)
})

test('ambiguous accounts show each title and its own decision without revealing field values', async () => {
  assert.equal(typeof flow.prepareCaptureReview, 'function')
  const candidate = captured()
  candidate.passwordKind = 'new'
  const entry = (id, title, password) => ({ id, title, kind: 'login', space: 'personal', url: candidate.origin, fields: [
    { purpose: 'username', value: candidate.username }, { purpose: 'password', value: password },
  ] })
  const entries = [entry('a', '主', candidate.password), entry('b', '副', crypto.randomUUID())]
  const view = await flow.prepareCaptureReview(candidate, entries, ['personal'])
  assert.equal(JSON.stringify(view).includes(candidate.username) || JSON.stringify(view).includes(candidate.password), false)
  assert.deepEqual(view.options.map(option => [option.id, option.title, option.kind]), [
    ['a', '主', 'mark-used'], ['b', '副', 'replace-password'],
  ])
})

test('two confirmations write once and notify only after the local write resolves, including a lost acknowledgement', async () => {
  assert.equal(typeof flow.CaptureConfirmations, 'function')
  const confirmations = new flow.CaptureConfirmations()
  let release
  const pending = new Promise(resolve => { release = resolve })
  const events = []
  const write = async () => { events.push('write'); await pending }
  const ack = async () => { events.push('ack'); if (events.length === 2) throw Error('disconnected') }
  const id = crypto.randomUUID(), until = Date.now() + 60000
  const first = confirmations.commit(id, until, write, ack)
  const second = confirmations.commit(id, until, write, ack)
  await Promise.resolve()
  assert.deepEqual(events, ['write'])
  release()
  await Promise.allSettled([first, second])
  await confirmations.commit(id, until, write, ack)
  assert.deepEqual(events, ['write', 'ack', 'ack'])
})
test('a failed local write keeps the candidate unacknowledged and retryable', async () => {
  assert.equal(typeof flow.CaptureConfirmations, 'function')
  const confirmations = new flow.CaptureConfirmations()
  let acknowledgements = 0
  const id = crypto.randomUUID(), until = Date.now() + 60000
  const ack = async () => { acknowledgements++ }
  await assert.rejects(confirmations.commit(id, until, async () => { throw Error('aborted') }, ack))
  assert.equal(acknowledgements, 0)
  await confirmations.commit(id, until, async () => {}, ack)
  assert.equal(acknowledgements, 1)
})

test('an imported ID occurring in both spaces keeps the user-selected space and touches only that copy', async () => {
  const candidate = captured()
  const entries = ['personal', 'shared'].map(space => ({ id: 'same-id', space, title: space,
    kind: 'login', url: candidate.origin, fields: [
      { purpose: 'username', value: candidate.username }, { purpose: 'password', value: candidate.password },
    ] }))
  const view = await flow.prepareCaptureReview(candidate, entries, ['shared', 'personal'])
  assert.equal(JSON.stringify(view).includes(candidate.username) || JSON.stringify(view).includes(candidate.password), false)
  assert.deepEqual(view.options.map(option => option.space).sort(), ['personal', 'shared'])
  const updated = await flow.applyReviewedCapture(entries, candidate, { kind: 'mark-used', entryId: 'same-id', space: 'shared', siteAccepted: true })
  assert.equal(updated?.[0] === entries[0], true)
  assert.equal(typeof updated[1].lastUsedAt, 'string')
})


test('a changed normal-login password can be replaced only after site acceptance is confirmed', async () => {
  const candidate = captured()
  const target = { id: 'target', space: 'personal', title: '既存', kind: 'login', url: candidate.origin, fields: [
    { purpose: 'username', value: candidate.username }, { purpose: 'password', value: crypto.randomUUID() },
  ] }
  const review = await flow.prepareCaptureReview(candidate, [target], ['personal'])
  assert.equal(review.allowCreate, false)
  assert.deepEqual(review.options.map(option => [option.id, option.kind]), [['target', 'replace-password']])
  assert.equal((await flow.applyReviewedCapture([target], candidate, {
    kind: 'replace-password', space: 'personal', entryId: 'target',
  })) === null, true)
  const updated = await flow.applyReviewedCapture([target], candidate, {
    kind: 'replace-password', space: 'personal', entryId: 'target', siteAccepted: true,
  })
  assert.equal(updated?.[0].fields.find(field => field.purpose === 'password').value, candidate.password)
})

test('a changed normal-login password never offers replacement without an account match and preserves every ambiguous target choice', async () => {
  const candidate = captured()
  const target = { id: 'target', space: 'personal', title: '既存', kind: 'login', url: candidate.origin, fields: [
    { id: 'username', purpose: 'username', value: candidate.username },
    { id: 'password', purpose: 'password', value: crypto.randomUUID() },
  ] }
  const unmatched = { ...target, id: 'unmatched', fields: target.fields.map(field =>
    field.purpose === 'username' ? { ...field, value: crypto.randomUUID() } : field) }
  const noMatch = await flow.prepareCaptureReview(candidate, [unmatched], ['personal'])
  assert.equal(noMatch.options.some(option => option.kind === 'replace-password'), false)

  const second = { ...target, id: 'second', fields: target.fields.map(field =>
    field.purpose === 'password' ? { ...field, value: crypto.randomUUID() } : field) }
  const ambiguous = await flow.prepareCaptureReview(candidate, [target, second], ['personal'])
  assert.deepEqual(ambiguous.options.map(option => [option.id, option.kind]), [
    ['target', 'replace-password'], ['second', 'replace-password'],
  ])
})

test('a confirmed current-password replacement changes only the selected item and rejects an unattested decision', async () => {
  const candidate = captured()
  const target = { id: 'target', space: 'personal', title: '既存', kind: 'login', url: candidate.origin, updatedAt: 'old-update', lastUsedAt: 'old-use', fields: [
    { id: 'username', purpose: 'username', value: candidate.username },
    { id: 'password', purpose: 'password', value: crypto.randomUUID() },
  ] }
  const sibling = { ...target, id: 'sibling', fields: target.fields.map(field =>
    field.purpose === 'password' ? { ...field, value: crypto.randomUUID() } : field) }
  const entries = [target, sibling]
  const decision = { kind: 'replace-password', entryId: 'target', space: 'personal' }
  assert.equal(await flow.applyReviewedCapture(entries, candidate, decision), null)

  const updated = await flow.applyReviewedCapture(entries, candidate, { ...decision, siteAccepted: true })
  assert.notEqual(updated, null)
  assert.equal(updated?.[0].fields.find(field => field.purpose === 'password').value, candidate.password)
  assert.notEqual(updated?.[0].updatedAt, 'old-update')
  assert.notEqual(updated?.[0].lastUsedAt, 'old-use')
  assert.deepEqual(updated?.[1], sibling)
})

test('locking while a candidate is being classified suppresses its confirmation view', async () => {
  const lifetime = new AbortController()
  const pending = flow.prepareCaptureReview(captured(), [], ['personal'], lifetime.signal)
  lifetime.abort()
  await assert.rejects(pending, { name: 'AbortError' })
})
