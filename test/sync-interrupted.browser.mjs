import assert from 'node:assert/strict'
import test from 'node:test'
import 'tsx/esm'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

// The real app, its real storage and a real sync server. Only the moment the server answers is chosen here.
async function prepare() {
  const { generateKeyFile } = await import('/src/core/index.ts')
  const storage = await import('/src/storage/vaultPersistence.ts')
  const { indexedDbEncryptedVaultStore } = await import('/src/storage/encryptedVaultStore.ts')
  const { draftToEntry } = await import('/src/features/vault/entryDraft.ts')
  const { configureVaultSync, readVaultSyncConfig, synchronizeVault } = await import('/src/sync/vaultSync.ts')
  const password = crypto.randomUUID()
  const key = await generateKeyFile()
  const item = (title, space) => draftToEntry({ kind: 'login', title, url: '', username: crypto.randomUUID(),
    password: crypto.randomUUID(), parentId: null, space, tags: '', description: '', environment: 'other', ownerLabel: '', favorite: false })
  const items = [item('共有の項目', 'shared'), item('個人の項目', 'personal')]
  const seeded = await storage.saveLocalVault(items, await storage.createLocalVault(password, key))
  const reopen = () => storage.unlockLocalVault(password, key)
  let doc
  window.flow = {
    doc: () => doc?.(),
    async configure(address, token) {
      await configureVaultSync(address, token, seeded)
      await synchronizeVault((await reopen()).session)
      // One shared change waits to be sent, so the app starts with something to synchronize.
      const { session, entries } = await reopen()
      await storage.saveLocalVault(entries.map(entry => entry.id === items[0].id ? { ...entry, description: '送信待ち' } : entry), session)
      return flow.sharedRevision()
    },
    async sharedRevision() { return (await readVaultSyncConfig((await reopen()).session)).spaces.shared.remoteRevision },
    mount() {
      const frame = document.createElement('iframe')
      frame.src = '/'
      document.body.append(frame)
      doc = () => frame.contentDocument
      flow.unlock = () => {
        const form = doc().querySelector('.unlock-card')
        const input = form.querySelector('input[type=password]')
        Object.getOwnPropertyDescriptor(frame.contentWindow.HTMLInputElement.prototype, 'value').set.call(input, password)
        input.dispatchEvent(new Event('input', { bubbles: true }))
        const transfer = new DataTransfer()
        transfer.items.add(new File([JSON.stringify(key)], 'generated.kvkey', { type: 'application/json' }))
        const file = form.querySelector('input[type=file]')
        file.files = transfer.files
        file.dispatchEvent(new Event('change', { bubbles: true }))
        form.querySelector('[type=submit]').click()
      }
    },
    button: text => [...doc().querySelectorAll('button')].find(button => button.textContent.trim() === text),
    row: title => [...doc().querySelectorAll('.list-pane button')].find(button => button.textContent.includes(title)),
    archived: async title => (await reopen()).entries.find(entry => entry.title === title).archived === true,
    notice: () => doc().querySelector('.notice-toast')?.textContent ?? '',
  }
  return (await indexedDbEncryptedVaultStore.getMetadata()).wrappedManagementKey
}

async function withSyncedApp(check) {
  const { buildServer } = await import('../server/src/app.ts')
  const port = await freePort()
  const origin = `http://127.0.0.1:${port}`
  const pwa = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  // `refuse` turns requests away and `hold` keeps back the finished answer; each decides from the request.
  const gate = { refuse: () => false, hold: () => undefined }
  let browser, server
  try {
    await pwa.listen()
    browser = await launchChromium({ profilePrefix: 'kv-sync-interrupted-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `${origin}/robots.txt`), clients)
    const run = expression => evaluate(page, expression)
    const wait = (expression, message) => retry(() => run(expression), message, 12_000)
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページの起動')
    const encryptedManagementKey = await run(`(${prepare.toString()})()`)
    const vault = await run("import('/src/storage/encryptedVaultStore.ts').then(store => store.indexedDbEncryptedVaultStore.getMetadata())")
    const token = crypto.randomUUID() + crypto.randomUUID()
    server = await buildServer({ port: 0, host: '127.0.0.1', databasePath: ':memory:', allowedOrigins: [origin],
      revisionRetention: 50, maxEnvelopeBytes: 1024 * 1024, trustProxy: false, bootstrap: {
        organizationId: vault.organizationId, organizationName: '検品',
        ownerUserId: vault.userId, ownerEmail: 'owner@example.test', ownerDisplayName: '試験',
        ownerDeviceId: '00000000-0000-4000-8000-000000000003', ownerDeviceName: '試験端末', ownerDeviceToken: token, encryptedManagementKey,
      } })
    server.addHook('onRequest', async (request, reply) => {
      if (request.method !== 'OPTIONS' && gate.refuse(request)) await reply.code(503).send({ error: 'unavailable' })
    })
    server.addHook('onSend', async (request, _reply, payload) => { await gate.hold(request); return payload })
    const address = await server.listen({ port: 0, host: '127.0.0.1' })
    const initial = await run(`flow.configure(${JSON.stringify(address)}, ${JSON.stringify(token)})`)
    const start = async () => {
      await run('flow.mount()')
      await wait("!!flow.doc()?.querySelector('.unlock-card [type=submit]:enabled')", '解錠ボタンが押せる')
      await run('flow.unlock()')
      await wait("!!flow.row('共有の項目')", '項目が表示される')
    }
    const archive = async title => {
      await run(`flow.button('${title.slice(0, 2)}の金庫').click()`)
      await wait(`!!flow.row('${title}')`, `${title}が一覧に在る`)
      await run(`flow.row('${title}').click()`)
      await wait("flow.button('アーカイブする')?.disabled === false", '項目の詳細が出る')
      await run("flow.button('アーカイブする').click()")
    }
    const sharedStored = () => wait(`flow.sharedRevision().then(revision => revision > ${initial})`, '共有の同期が端末に保存される')
    await check({ run, wait, gate, spaceIds: vault.spaceIds, start, archive, sharedStored })
  } finally {
    gate.hold = () => undefined
    for (const client of clients) client.close()
    // The browser first: the server waits for its open connections.
    try { await browser?.shutdown() } finally { await Promise.all([server?.close(), pwa.close()]) }
  }
}

test('共有だけ同期できて個人で止まっても、続けて保存できる', { timeout: 80_000 }, () =>
  withSyncedApp(async ({ run, wait, gate, spaceIds, start, archive, sharedStored }) => {
    let sharedSent = false, refused = 0
    gate.hold = request => { if (request.method === 'PUT' && request.url.endsWith(spaceIds.shared)) sharedSent = true }
    gate.refuse = request => sharedSent && request.url.endsWith(spaceIds.personal) && ++refused > 0
    await start()
    await sharedStored()
    await retry(async () => refused > 0, '個人の同期が断られる', 20_000)
    await archive('共有の項目')
    await wait("flow.archived('共有の項目').then(done => done || flow.notice().includes('更新されました'))", '保存の結果が出る')
    assert.equal(await run("flow.archived('共有の項目')"), true, await run('flow.notice()'))
  }))

test('共有を送っている間に個人の項目を保存しても、続けて保存できる', { timeout: 80_000 }, () =>
  withSyncedApp(async ({ run, wait, gate, spaceIds, start, archive, sharedStored }) => {
    const held = Promise.withResolvers(), release = Promise.withResolvers()
    gate.hold = request => {
      if (request.method !== 'PUT' || !request.url.endsWith(spaceIds.shared)) return undefined
      held.resolve()
      return release.promise
    }
    try {
      await start()
      await Promise.race([held.promise, new Promise((_, reject) => { setTimeout(() => reject(Error('共有の送信が始まらない')), 20_000).unref() })])
      await archive('個人の項目')
      await wait("flow.archived('個人の項目')", '送信中の保存が残る')
    } finally { release.resolve() }
    await sharedStored()
    await archive('共有の項目')
    await wait("flow.archived('共有の項目').then(done => done || flow.notice().includes('更新されました'))", '保存の結果が出る')
    assert.equal(await run("flow.archived('共有の項目')"), true, await run('flow.notice()'))
  }))
