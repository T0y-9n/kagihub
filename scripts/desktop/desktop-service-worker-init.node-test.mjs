import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { runInNewContext } from 'node:vm'
import { setImmediate as nextTurn } from 'node:timers/promises'
import test from 'node:test'

const initScriptPath = new URL('../../src-tauri/src/desktop_service_worker_init.js', import.meta.url)

async function loadInitScript() {
  return readFile(initScriptPath, 'utf8')
}

function createContext({ origin, controlled = false, controllerScript = '/sw.js', registrations = [], cacheNames = [], sessionStorage = new Map() }) {
  const calls = { registered: [], unregistered: [], deletedCaches: [], reloads: 0 }
  const serviceWorker = {
    controller: controlled ? { scriptURL: `${origin}${controllerScript}` } : null,
    async getRegistrations() { return registrations },
    async register(scriptUrl) {
      calls.registered.push(scriptUrl)
      return { scope: `${origin}/` }
    },
  }
  const context = {
    URL,
    DOMException,
    location: {
      origin,
      reload() { calls.reloads += 1 },
    },
    document: { baseURI: `${origin}/` },
    navigator: { serviceWorker },
    caches: {
      async keys() { return cacheNames },
      async delete(name) { calls.deletedCaches.push(name); return true },
    },
    sessionStorage: {
      getItem(name) { return sessionStorage.get(name) ?? null },
      setItem(name, value) { sessionStorage.set(name, value) },
      removeItem(name) { sessionStorage.delete(name) },
    },
    console: { warn() {}, error() {} },
  }
  context.window = {
    location: context.location,
    navigator: context.navigator,
    caches: context.caches,
    sessionStorage: context.sessionStorage,
  }
  return { calls, context, serviceWorker }
}

test('desktop startup removes its old root service worker and Workbox caches before reloading', async () => {
  const origin = 'https://tauri.localhost'
  const unregistered = []
  const registration = {
    scope: `${origin}/`,
    active: { scriptURL: `${origin}/sw.js` },
    async unregister() { unregistered.push(this.scope); return true },
  }
  const otherOriginRegistration = {
    scope: 'https://example.test/',
    active: { scriptURL: 'https://example.test/sw.js' },
    async unregister() { unregistered.push(this.scope); return true },
  }
  const unrelatedDesktopRegistration = {
    scope: `${origin}/`,
    active: { scriptURL: `${origin}/other-worker.js` },
    async unregister() { unregistered.push(this.scope) },
  }
  const { calls, context, serviceWorker } = createContext({
    origin,
    controlled: true,
    registrations: [registration, otherOriginRegistration, unrelatedDesktopRegistration],
    cacheNames: [
      `workbox-precache-v2-${origin}/`,
      `workbox-precache-v2-${origin}/other/`,
      'workbox-runtime-test',
      'user-cache',
    ],
  })
  runInNewContext(await loadInitScript(), context)
  await nextTurn()

  assert.deepEqual(unregistered, [`${origin}/`])
  assert.deepEqual(calls.deletedCaches, [`workbox-precache-v2-${origin}/`])
  assert.equal(calls.reloads, 1)
  await assert.rejects(serviceWorker.register('/sw.js'), { name: 'AbortError' })
  await assert.rejects(serviceWorker.register('/another-worker.js'), { name: 'AbortError' })
  assert.deepEqual(calls.registered, [])
})

test('desktop startup reloads once when an old controller remains without a registration', async () => {
  const origin = 'https://tauri.localhost'
  const sessionStorage = new Map()
  const otherScopeRegistration = {
    scope: `${origin}/other/`,
    active: { scriptURL: `${origin}/other/sw.js` },
    async unregister() { throw new Error('must not unregister another scope') },
  }
  const first = createContext({ origin, controlled: true, registrations: [otherScopeRegistration], sessionStorage })
  runInNewContext(await loadInitScript(), first.context)
  await nextTurn()
  assert.equal(first.calls.reloads, 1)
  assert.deepEqual(first.calls.unregistered, [])

  const second = createContext({ origin, controlled: false, sessionStorage })
  runInNewContext(await loadInitScript(), second.context)
  await nextTurn()

  assert.equal(second.calls.reloads, 0)
  assert.equal(sessionStorage.has('key-vault-desktop-service-worker-recovery'), false)
})

test('cache deletion failure does not prevent releasing the old controller', async () => {
  const origin = 'https://tauri.localhost'
  const registration = {
    scope: `${origin}/`,
    active: { scriptURL: `${origin}/sw.js` },
    async unregister() { return true },
  }
  const { calls, context } = createContext({ origin, controlled: true, registrations: [registration] })
  context.caches.keys = async () => [`workbox-precache-v2-${origin}/`]
  context.caches.delete = async () => { throw new Error('cache unavailable') }

  runInNewContext(await loadInitScript(), context)
  await nextTurn()

  assert.equal(calls.reloads, 1)
})

test('desktop startup leaves service workers alone outside the Tauri origin', async () => {
  const origin = 'https://vault.example.test'
  const unregistered = []
  const registration = {
    scope: `${origin}/`,
    async unregister() { unregistered.push(this.scope); return true },
  }
  const { calls, context, serviceWorker } = createContext({
    origin,
    controlled: true,
    registrations: [registration],
    cacheNames: ['workbox-precache-v2-pwa'],
  })

  runInNewContext(await loadInitScript(), context)
  await nextTurn()
  await serviceWorker.register('/sw.js')

  assert.deepEqual(unregistered, [])
  assert.deepEqual(calls.deletedCaches, [])
  assert.equal(calls.reloads, 0)
  assert.deepEqual(calls.registered, ['/sw.js'])
})
