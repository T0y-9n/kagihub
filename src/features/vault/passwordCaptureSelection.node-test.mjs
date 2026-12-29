import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import test from 'node:test'
import { applyPasswordCapture } from './passwordCapture.ts'

const origin = 'https://vault-check.example.test'
const now = Date.UTC(2026, 10, 23)

function login(id, account, password) {
  return {
    id, kind: 'login', title: id, url: origin, parentId: null, space: 'personal',
    description: '', environment: 'other', ownerLabel: '', tags: [], favorite: false,
    updatedAt: new Date(now - 1000).toISOString(),
    fields: [
      { id: id + '-u', purpose: 'username', label: 'ID', value: account, sensitive: false, autofill: true },
      { id: id + '-p', purpose: 'password', label: 'Password', value: password, sensitive: true, autofill: true },
    ],
  }
}

function candidate(username, password) {
  return { id: randomUUID(), origin, tabId: 1, documentId: 'doc', username, password,
    passwordKind: 'current', capturedAt: now - 1000, expiresAt: now + 1000 }
}

test('only the selected matching account can receive the use date, even when accounts share a password', async () => {
  const secret = randomUUID()
  const first = login('first', 'account-a', secret)
  const second = login('second', 'account-b', secret)
  const duplicate = login('duplicate', 'account-b', secret)
  const entries = [first, second, duplicate]
  const submission = candidate('account-b', secret)
  const markUsed = entryId => applyPasswordCapture(entries, submission, { kind: 'mark-used', entryId, siteAccepted: true }, now)

  assert.equal((await markUsed('first')) === null, true)
  const saved = await markUsed('second')
  assert.deepEqual(saved.map(entry => entry.lastUsedAt ?? null), [null, new Date(now).toISOString(), null])
  assert.equal(saved[1].updatedAt, second.updatedAt)
})

test('saving a new account keeps the selected folder and rejects an unavailable or invalid destination', async () => {
  const secret = randomUUID()
  const otherLogin = login('existing', 'account-a', secret)
  const folder = { ...otherLogin, id: 'folder', kind: 'group', fields: [], url: '' }
  const sharedFolder = { ...folder, id: 'shared-folder', space: 'shared' }
  const entries = [otherLogin, folder, sharedFolder]
  const submission = candidate('new-account', randomUUID())
  const save = parentId => applyPasswordCapture(entries, submission,
    { kind: 'create', title: 'New account', space: 'personal', parentId, siteAccepted: true }, now)

  assert.equal((await save('folder'))?.at(-1)?.parentId, 'folder')
  for (const invalid of ['missing', 'existing', 'shared-folder']) {
    assert.equal((await save(invalid)) === null, true)
  }
  assert.equal((await save(null))?.at(-1)?.parentId, null)
})
