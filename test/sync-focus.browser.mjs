import assert from 'node:assert/strict'
import test from 'node:test'
import 'tsx/esm'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

async function prepare() {
  const { generateKeyFile } = await import('/src/core/index.ts')
  const { createLocalVault, saveLocalVault } = await import('/src/storage/vaultPersistence.ts')
  const { indexedDbEncryptedVaultStore } = await import('/src/storage/encryptedVaultStore.ts')
  const { draftToEntry } = await import('/src/features/vault/entryDraft.ts')
  const { configureVaultSync } = await import('/src/sync/vaultSync.ts')
  const { HttpEncryptedSyncTransport } = await import('/src/sync/syncClient.ts')
  const passphrase = crypto.randomUUID()
  const key = await generateKeyFile()
  const session = await createLocalVault(passphrase, key)
  const frame = document.createElement('iframe')
  const doc = () => frame.contentDocument

  window.flow = {
    doc,
    async connectThenEdit(address, token) {
      const transport = new HttpEncryptedSyncTransport(address)
      for (const space of ['shared', 'personal']) {
        await transport.create(space, session.identity.spaceIds[space], token, session[space].envelope)
      }
      await configureVaultSync(address, token, session)
      // Not synchronized yet, so the app has something to send as soon as it is unlocked.
      await saveLocalVault([draftToEntry({
        kind: 'login', title: 'Item', url: '', username: '', password: '', parentId: null, space: 'personal',
        tags: '', description: '', environment: 'other', ownerLabel: '', favorite: false,
      })], session)
      frame.src = '/'
      document.body.replaceChildren(frame)
    },
    focus: () => { frame.contentWindow.dispatchEvent(new Event('focus')) },
    syncState: () => doc().querySelector('.sync-chip')?.className ?? '',
    unlock() {
      const form = doc().querySelector('.unlock-card')
      const input = form.querySelector('input[type=password]')
      Object.getOwnPropertyDescriptor(frame.contentWindow.HTMLInputElement.prototype, 'value').set.call(input, passphrase)
      input.dispatchEvent(new Event('input', { bubbles: true }))
      const transfer = new DataTransfer()
      transfer.items.add(new File([JSON.stringify(key)], 'generated.kvkey', { type: 'application/json' }))
      const keyInput = form.querySelector('input[type=file]')
      keyInput.files = transfer.files
      keyInput.dispatchEvent(new Event('change', { bubbles: true }))
      form.querySelector('[type=submit]').click()
    },
  }
  return (await indexedDbEncryptedVaultStore.getMetadata()).wrappedManagementKey
}

test('a window brought to the front while it is sending still takes in what it sent', { timeout: 240_000 }, async () => {
  const { buildServer } = await import('../server/src/app.ts')
  const port = await freePort()
  const origin = 'http://127.0.0.1:' + port
  const pwa = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser, server
  try {
    await pwa.listen()
    browser = await launchChromium({ profilePrefix: 'kv-sync-focus-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, origin + '/robots.txt'), clients)
    const run = expression => evaluate(page, expression)
    const wait = (expression, label) => retry(() => run(expression), label)
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", 'test page')
    const encryptedManagementKey = await run('(' + prepare.toString() + ')()')
    const vault = await run("import('/src/storage/encryptedVaultStore.ts').then(store => store.indexedDbEncryptedVaultStore.getMetadata())")
    const token = crypto.randomUUID() + crypto.randomUUID()
    server = await buildServer({ databasePath: ':memory:', allowedOrigins: [origin],
      revisionRetention: 50, maxEnvelopeBytes: 1024 * 1024, trustProxy: false, bootstrap: {
        organizationId: vault.organizationId, organizationName: 'Test',
        ownerUserId: vault.userId, ownerEmail: 'owner@example.test', ownerDisplayName: 'Owner',
        ownerDeviceId: '00000000-0000-4000-8000-000000000003', ownerDeviceName: 'Device',
        ownerDeviceToken: token, encryptedManagementKey,
      } })
    // The real server, answering slowly enough for the window to come to the front in the middle.
    let slow = false
    const sent = []
    server.addHook('onRequest', async request => {
      if (!slow) return
      if (request.method === 'PUT' && request.url.split('/').at(-2) === 'spaces') sent.push(request.url)
      await new Promise(resolve => setTimeout(resolve, 150))
    })
    const settled = async () => {
      await new Promise(resolve => setTimeout(resolve, 300))
      await wait("!flow.syncState().includes('syncing')", 'the end of the synchronization')
      return run("flow.syncState() + ' ' + flow.doc().querySelector('.sync-chip').title")
    }
    const address = await server.listen({ port: 0, host: '127.0.0.1' })
    await run('flow.connectThenEdit(' + JSON.stringify(address) + ',' + JSON.stringify(token) + ')')
    await wait("flow.doc()?.querySelector('.unlock-card [type=submit]')?.disabled === false", 'unlock screen')
    slow = true
    await run('flow.unlock()')
    await retry(async () => sent.length > 0, 'the app starts sending')
    await run('flow.focus()')
    assert.match(await settled(), /\bsynced\b/u, 'the window is in step with what it sent')
    assert.deepEqual(sent, [...new Set(sent)], 'each space is sent once')
    await run('flow.focus()')
    assert.match(await settled(), /\bsynced\b/u, 'the window stays in step')
  } finally {
    // The browser goes first: the server waits for the requests its pages still have open.
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await Promise.all([server?.close(), pwa.close()]) }
  }
})
