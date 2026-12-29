import assert from 'node:assert/strict'
import { test } from 'node:test'
import { SiteRotationTickets } from './site-rotation.js'

const context = { origin: 'https://site.test', tabId: 5, documentId: 'one', rotationId: 'r', entryId: 'entry', generation: 'generation', purpose: 'password', mode: 'change' }
test('a ticket authorizes one unchanged frame and expires at the exact deadline', () => {
  const tickets = new SiteRotationTickets()
  for (const key of ['origin', 'tabId', 'documentId', 'rotationId', 'entryId', 'generation', 'purpose', 'mode']) {
    const id = tickets.issue(context, 1)
    assert.equal(tickets.consume(id, { ...context, [key]: 'different' }, 2), false)
    assert.equal(tickets.consume(id, context, 3), false)
  }
  const expired = tickets.issue(context, 0)
  assert.equal(tickets.consume(expired, context, 60000), false)
  const id = tickets.issue(context, 0)
  assert.equal(tickets.consume(id, context, 59999), true)
  assert.equal(tickets.consume(id, context, 59999), false)
})
test('a new review and a vault lock each invalidate the previous ticket', () => {
  const tickets = new SiteRotationTickets()
  const old = tickets.issue(context, 0)
  const latest = tickets.issue(context, 1)
  assert.equal(tickets.consume(old, context, 2), false)
  tickets.clear()
  assert.equal(tickets.consume(latest, context, 2), false)
})
