import assert from 'node:assert/strict'
import test from 'node:test'
import 'tsx/esm'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

// Connecting again on a device that is already connected: another device has saved since, and this one may hold
// edits it never sent. These run the real storage, sync client, server and window.
async function prepare() {
  const core = await import('/src/core/index.ts')
  const storage = await import('/src/storage/vaultPersistence.ts')
  const { indexedDbEncryptedVaultStore: store } = await import('/src/storage/encryptedVaultStore.ts')
  const { withPulledEntries } = await import('/src/storage/pulledEntries.ts')
  const { draftToEntry } = await import('/src/features/vault/entryDraft.ts')
  const { configureVaultSync, synchronizeVault } = await import('/src/sync/vaultSync.ts')
  const { HttpEncryptedSyncTransport } = await import('/src/sync/syncClient.ts')
  const pass = crypto.randomUUID()
  const key = await core.generateKeyFile()
  const login = title => draftToEntry({ kind: 'login', title, url: '', username: crypto.randomUUID(),
    password: crypto.randomUUID(), parentId: null, space: 'shared', tags: '', description: '', environment: 'other',
    ownerLabel: '', favorite: false })
  const seeded = await storage.saveLocalVault([login('first')], await storage.createLocalVault(pass, key))
  const reopen = () => storage.unlockLocalVault(pass, key)
  const titles = entries => entries.map(entry => entry.title).sort()
  let address, token, here, frame
  const doc = () => frame.contentDocument
  const fill = (input, value) => {
    Object.getOwnPropertyDescriptor(frame.contentWindow.HTMLInputElement.prototype, 'value').set.call(input, value)
    input.dispatchEvent(new Event('input', { bubbles: true }))
  }
  const add = async (open, title) => {
    const entry = login(title), entries = [...open.entries, entry]
    return { session: await storage.saveLocalEntry(entries, open.session, entry), entries }
  }
  window.probe = {
    doc,
    async configure(...connection) {
      [address, token] = connection
      await configureVaultSync(address, token, seeded)
      const { state } = await synchronizeVault((await reopen()).session)
      here = await reopen()
      return state
    },
    // The other device is this vault opened from the same records; afterwards this device gets its own back.
    async otherDeviceAdds(title) {
      const metadata = await store.getMetadata()
      const records = await Promise.all(Object.values(metadata.spaceIds).map(id => store.get(id)))
      const { state } = await synchronizeVault((await add(await reopen(), title)).session)
      await store.replaceAll(records, metadata)
      return state
    },
    async addHere(title) { here = await add(here, title) },
    async reconnect() {
      const connected = await configureVaultSync(address, token, here.session)
      here = withPulledEntries(here.entries, connected)
      return connected.needsMerge ? await this.sync() : 'synced'
    },
    async sync() {
      const result = await synchronizeVault(here.session)
      here = withPulledEntries(here.entries, result)
      return result.state
    },
    async where() {
      const { session, entries } = await reopen()
      const record = await new HttpEncryptedSyncTransport(address).pull(session.identity.spaceIds.shared, token)
      const remote = await core.decryptVaultEnvelope(record.envelope, session.shared.dek)
      return { window: titles(here.entries), local: titles(entries), server: titles(remote.entries) }
    },
    openApp() {
      frame = document.createElement('iframe')
      frame.style.cssText = 'display:block;border:0;width:100%;height:100vh'
      frame.src = '/'
      document.body.style.margin = '0'
      document.body.replaceChildren(frame)
    },
    unlock() {
      const form = doc().querySelector('.unlock-card')
      fill(form.querySelector('input[type=password]'), pass)
      const transfer = new DataTransfer()
      transfer.items.add(new File([JSON.stringify(key)], 'generated.kvkey', { type: 'application/json' }))
      const keyInput = form.querySelector('input[type=file]')
      keyInput.files = transfer.files
      keyInput.dispatchEvent(new Event('change', { bubbles: true }))
      form.querySelector('[type=submit]').click()
    },
    press(text) {
      const button = [...doc().querySelectorAll('button')].find(one => !one.disabled &&
        (one.getAttribute('aria-label') === text || one.querySelector('strong')?.textContent === text || one.textContent.trim() === text))
      button?.click()
      return Boolean(button)
    },
    enterConnection() {
      const dialog = doc().querySelector('.sync-dialog')
      fill(dialog.querySelector('input[type=url]'), address)
      fill(dialog.querySelector('input[type=password]'), token)
    },
  }
  return (await store.getMetadata()).wrappedManagementKey
}

async function withSyncedVault(verify) {
  const { buildServer } = await import('../server/src/app.ts')
  const port = await freePort()
  const origin = 'http://127.0.0.1:' + port
  const pwa = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser, server
  try {
    await pwa.listen()
    browser = await launchChromium({ profilePrefix: 'kv-sync-reconnect-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, origin + '/robots.txt'), clients)
    const run = expression => evaluate(page, expression)
    await retry(() => run("location.pathname === '/robots.txt' && document.readyState === 'complete'"), '試験ページ')
    const encryptedManagementKey = await run('(' + prepare.toString() + ')()')
    const vault = await run("import('/src/storage/encryptedVaultStore.ts').then(store => store.indexedDbEncryptedVaultStore.getMetadata())")
    const token = crypto.randomUUID() + crypto.randomUUID()
    server = await buildServer({ port: 0, host: '127.0.0.1', databasePath: ':memory:', allowedOrigins: [origin],
      revisionRetention: 50, maxEnvelopeBytes: 1024 * 1024, trustProxy: false, bootstrap: {
        organizationId: vault.organizationId, organizationName: '検品',
        ownerUserId: vault.userId, ownerEmail: 'owner@example.test', ownerDisplayName: '試験',
        ownerDeviceId: '00000000-0000-4000-8000-000000000003', ownerDeviceName: '試験端末', ownerDeviceToken: token, encryptedManagementKey,
      } })
    const address = await server.listen({ port: 0, host: '127.0.0.1' })
    assert.equal(await run('probe.configure(' + JSON.stringify(address) + ',' + JSON.stringify(token) + ')'), 'synced')
    await verify(run)
  } finally {
    if (server) await server.close()
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await pwa.close() }
  }
}

const everywhere = titles => ({ window: titles, local: titles, server: titles })

test('つなぎ直した後に 1 件保存しても、ほかの端末が足した登録は消えない', { timeout: 90_000 }, () => withSyncedVault(async run => {
  assert.equal(await run("probe.otherDeviceAdds('from the other device')"), 'synced')
  assert.equal(await run('probe.reconnect()'), 'synced')
  await run("probe.addHere('added afterwards')")
  assert.equal(await run('probe.sync()'), 'synced')
  assert.deepEqual(await run('probe.where()'), everywhere(['added afterwards', 'first', 'from the other device']))
}))

test('まだ送っていない手元の登録は、つなぎ直しても残り、ほかの端末の登録と合わさる', { timeout: 90_000 }, () => withSyncedVault(async run => {
  assert.equal(await run("probe.otherDeviceAdds('from the other device')"), 'synced')
  await run("probe.addHere('not sent yet')")
  assert.equal(await run('probe.reconnect()'), 'synced')
  assert.deepEqual(await run('probe.where()'), everywhere(['first', 'from the other device', 'not sent yet']))
}))

test('画面からつなぎ直すと、ほかの端末が足した登録がすぐ一覧に出る', { timeout: 90_000 }, () => withSyncedVault(async run => {
  const wait = (expression, label) => retry(() => run(expression), label)
  const shows = title => `probe.doc().body.textContent.includes(${JSON.stringify(title)})`
  await run('probe.openApp()')
  await wait("probe.doc()?.querySelector('.unlock-card [type=submit]')?.disabled === false", '解錠画面')
  await run('probe.unlock()')
  await wait(shows('first'), '一覧')
  await wait("probe.press('設定')", '設定の入口')
  await wait("probe.press('同期設定')", '同期設定の入口')
  await wait("!!probe.doc().querySelector('.sync-dialog .sync-mode-switch')", '同期設定')
  await run("probe.doc().querySelector('.sync-mode-switch button:last-child').click()")
  await wait("!!probe.doc().querySelector('.sync-dialog input[type=password]')", '接続の欄')
  await run('probe.enterConnection()')
  assert.equal(await run("probe.otherDeviceAdds('from the other device')"), 'synced')
  const before = Date.now()
  await wait("probe.doc().querySelector('.sync-dialog .modal-actions button.primary')?.disabled === false", '接続のボタン')
  await run("probe.doc().querySelector('.sync-dialog .modal-actions button.primary').click()")
  await wait(shows('from the other device'), '足された登録')
  // The window also looks at the server every 30 seconds, so a later appearance would prove nothing.
  assert.ok(Date.now() - before < 15_000, '一覧に出るまで ' + (Date.now() - before) + ' ms')
}))
