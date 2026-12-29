import assert from 'node:assert/strict'
import test from 'node:test'
import * as permissions from '../extension/password-capture-permissions.js'
import { createPasswordCaptureOriginStore, mergeGrantedPasswordCaptureOrigins, registerGrantedPasswordCaptureOrigins } from '../extension/password-capture-permissions.js'

function originStore(readOrigins, writeOrigins) {
  let lockTail = Promise.resolve()
  const runExclusive = async (action) => {
    const previous = lockTail
    let release
    lockTail = new Promise(resolve => { release = resolve })
    await previous
    try { return await action() } finally { release() }
  }
  return createPasswordCaptureOriginStore({ runExclusive, readOrigins, writeOrigins })
}

test('granted exact HTTPS origins are recorded once without accepting wider or unsafe permissions', () => {
  const current = ['https://saved.example.test', 'https://saved.example.test', 'http://insecure.example.test']
  const granted = [
    'https://login.example.test/*',
    'https://login.example.test/*',
    'https://*/*',
    'http://insecure.example.test/*',
    'https://login.example.test/path/*',
  ]

  assert.deepEqual(mergeGrantedPasswordCaptureOrigins(current, granted), [
    'https://saved.example.test',
    'https://login.example.test',
  ])
})

test('granted origins keep the existing site limit without discarding stored sites', () => {
  const current = Array.from({ length: 100 }, (_, index) => `https://site-${index}.example.test`)

  assert.deepEqual(mergeGrantedPasswordCaptureOrigins(current, ['https://extra.example.test/*']), current)
})

test('permission grants select only already-open top-level tabs still on the exact HTTPS origin', () => {
  const select = permissions.passwordCaptureInitializationTabIds
  assert.equal(typeof select, 'function', 'existing granted-site tabs need a safe initialization target selector')
  const credentialedUrl = new URL('https://login.example.test/sign-in')
  credentialedUrl.username = 'fixture-user'
  credentialedUrl.password = 'fixture-pass'

  assert.deepEqual(select([
    { id: 1, url: 'https://login.example.test/sign-in' },
    { id: 2, url: 'https://sub.login.example.test/sign-in' },
    { id: 3, url: 'http://login.example.test/sign-in' },
    { id: 4, url: 'https://login.example.test/sign-in', pendingUrl: 'https://outside.example.test/' },
    { id: 5, url: 'https://login.example.test/sign-in', pendingUrl: 'https://login.example.test/next' },
    { id: 6, url: 'https://outside.example.test/', pendingUrl: 'https://login.example.test/next' },
    { id: 7, url: credentialedUrl.href },
    { url: 'https://login.example.test/sign-in' },
  ], 'https://login.example.test'), [1, 5])
})

test('a granted site is persisted after the popup closes without waiting for its response', async () => {
  let listener
  let popupOpen = true
  let storedOrigins = []
  const refreshed = []
  const store = originStore(async () => storedOrigins, async origins => { storedOrigins = origins })
  const permissionEvents = {
    addListener(callback) { listener = callback },
  }
  const settle = registerGrantedPasswordCaptureOrigins({
    onAdded: permissionEvents,
    updateOrigins: store.update,
    refresh: async () => { refreshed.push(popupOpen) },
  })

  popupOpen = false
  listener({ origins: ['https://login.example.test/*'] })
  await settle()

  assert.deepEqual(storedOrigins, ['https://login.example.test'])
  assert.deepEqual(refreshed, [false])
})

test('a granted event and a popup change cannot overwrite each other', async () => {
  let listener
  let storedOrigins = []
  const store = originStore(async () => storedOrigins, async origins => { storedOrigins = origins })
  const permissionEvents = { addListener(callback) { listener = callback } }
  const settle = registerGrantedPasswordCaptureOrigins({
    onAdded: permissionEvents,
    updateOrigins: store.update,
    refresh: async () => undefined,
  })

  listener({ origins: ['https://granted.example.test/*'] })
  const popupUpdate = store.update(current => [...current, 'https://enabled.example.test'])
  await Promise.all([settle(), popupUpdate])

  assert.deepEqual([...storedOrigins].sort(), ['https://enabled.example.test', 'https://granted.example.test'])
})
