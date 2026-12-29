import assert from 'node:assert/strict'
import test from 'node:test'
import 'tsx/esm'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

async function prepare() {
  const core = await import('/src/core/index.ts')
  const storage = await import('/src/storage/vaultPersistence.ts')
  const { indexedDbEncryptedVaultStore } = await import('/src/storage/encryptedVaultStore.ts')
  const { draftToEntry } = await import('/src/features/vault/entryDraft.ts')
  const { configureVaultSync, readVaultSyncConfig, synchronizeVault } = await import('/src/sync/vaultSync.ts')
  const { HttpEncryptedSyncTransport } = await import('/src/sync/syncClient.ts')
  const pass = crypto.randomUUID()
  const key = await core.generateKeyFile()
  const initial = await storage.createLocalVault(pass, key)
  const login = draftToEntry({ kind:'login', title:'移す項目', url:'', username:crypto.randomUUID(), password:crypto.randomUUID(),
    parentId:null, space:'shared', tags:'', description:'', environment:'other', ownerLabel:'', favorite:false })
  const folder = { ...login, id:crypto.randomUUID(), kind:'group', space:'personal', title:'移動先', fields:[] }
  const extra = { ...folder, id:crypto.randomUUID(), title:'初期' }
  const seeded = await storage.saveLocalVault([login, folder, extra], initial)
  const reopen = () => storage.unlockLocalVault(pass, key)
  let pending, transport, token, priorBinding
  window.probe = {
    async configure(address, deviceToken) {
      transport = new HttpEncryptedSyncTransport(address)
      token = deviceToken
      const { config } = await configureVaultSync(address, token, seeded)
      priorBinding = config.spaces.personal
      const current = await reopen()
      const entries = current.entries.map(entry => entry.id === extra.id ? { ...entry, title:'送信待ち' } : entry)
      const dirty = await storage.saveLocalVault(entries, current.session)
      pending = () => synchronizeVault(dirty).then(result => result.state)
    },
    start() { window.syncFinished = pending() },
    async sharedRevision() {
      const {session} = await reopen()
      return (await readVaultSyncConfig(session)).spaces.shared.remoteRevision
    },
    async renameShared(title) {
      const {session, entries} = await reopen()
      const changed = { ...entries.find(entry => entry.id === login.id), title }
      const saved = await storage.saveLocalEntry(entries.map(entry => entry.id === login.id ? changed : entry), session, changed)
      return (await synchronizeVault(saved)).state
    },
    async move() {
      const other = await reopen()
      const moved = { ...login, space:'personal', parentId:folder.id }
      await storage.saveLocalEntry(other.entries.map(entry => entry.id === login.id ? moved : entry), other.session, moved)
    },
    async localCounts() {
      const {entries} = await reopen()
      return [entries.filter(e => e.id === login.id && e.space === 'shared').length,
        entries.filter(e => e.id === login.id && e.space === 'personal' && e.parentId === folder.id).length]
    },
    async finishSync() {
      const {session} = await reopen()
      const binding = (await readVaultSyncConfig(session)).spaces.personal
      const checkpointUnchanged = binding.payloadHash === priorBinding.payloadHash && binding.remoteRevision === priorBinding.remoteRevision
      const result = await synchronizeVault(session)
      const remoteCounts = []
      for (const space of ['shared','personal']) {
        const record = await transport.pull(session.identity.spaceIds[space], token)
        const doc = await core.decryptVaultEnvelope(record.envelope, session[space].dek)
        remoteCounts.push(doc.entries.filter(e => e.id === login.id && (space === 'shared' || e.parentId === folder.id)).length)
      }
      return { checkpointUnchanged, state:result.state, remoteCounts }
    },
  }
  return (await indexedDbEncryptedVaultStore.getMetadata()).wrappedManagementKey
}

async function withPausedResponse(method, verify) {
  const { buildServer } = await import('../server/src/app.ts')
  const port = await freePort()
  const origin = 'http://127.0.0.1:' + port
  const pwa = await createServer({logLevel:'error', server:{host:'127.0.0.1',port,strictPort:true}})
  const clients = []
  const paused = Promise.withResolvers()
  const release = Promise.withResolvers()
  let browser, server, armed = false
  try {
    await pwa.listen()
    browser = await launchChromium({profilePrefix:'kv-sync-checkpoint-', clients})
    const page = await attach(await openTarget(browser.debugPort, origin+'/robots.txt'), clients)
    const run = expr => evaluate(page,expr)
    await retry(() => run("location.pathname === '/robots.txt' && document.readyState === 'complete'"), '試験ページ')
    const encryptedManagementKey = await run('('+prepare.toString()+')()')
    const vault = await run("import('/src/storage/encryptedVaultStore.ts').then(store => store.indexedDbEncryptedVaultStore.getMetadata())")
    const token = crypto.randomUUID() + crypto.randomUUID()
    server = await buildServer({port:0, host:'127.0.0.1', databasePath:':memory:', allowedOrigins:[origin],
      revisionRetention:5, maxEnvelopeBytes:1024*1024, trustProxy:false, bootstrap:{
        organizationId: vault.organizationId, organizationName:'検品',
        ownerUserId: vault.userId, ownerEmail:'owner@example.test', ownerDisplayName:'試験',
        ownerDeviceId:'00000000-0000-4000-8000-000000000003', ownerDeviceName:'試験端末', ownerDeviceToken:token, encryptedManagementKey,
      }})
    // Delay delivery of the real response after the real server has committed the push.
    server.addHook('onSend', async (request, _reply, payload) => {
      if (armed && request.method === method && request.url.endsWith(vault.spaceIds.personal)) {
        armed = false
        paused.resolve()
        await release.promise
      }
      return payload
    })
    const address = await server.listen({port:0,host:'127.0.0.1'})
    await run('probe.configure('+JSON.stringify(address)+','+JSON.stringify(token)+')')
    armed = true
    await run('probe.start()')
    await Promise.race([paused.promise, new Promise((_, reject) => {
      setTimeout(() => reject(Error('実同期サーバーの確認応答に到達しませんでした')),15_000).unref()
    })])
    await verify(run, () => release.resolve())
  } finally {
    release.resolve()
    if (server) await server.close()
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await pwa.close() }
  }
}

test('同期の確認応答を待つ間に保存した移動を、端末にもサーバーにも残す', {timeout:90_000}, async () => {
  await withPausedResponse('GET', async (run, resume) => {
    await run('probe.move()')
    assert.deepEqual(await run('probe.localCounts()'), [0,1])
    resume()
    const first = await run('window.syncFinished')
    const local = await run('probe.localCounts()')
    const next = await run('probe.finishSync()')
    const afterNext = await run('probe.localCounts()')
    assert.deepEqual({ first, local, afterNext, next }, { first:'conflict', local:[0,1], afterNext:[0,1], next:{checkpointUnchanged:true,state:'synced',remoteCounts:[0,1]} })
  })
})

test('二つの同期が別の保管庫を更新しても共有の同期進捗を巻き戻さない', {timeout:90_000}, async () => {
  await withPausedResponse('PUT', async (run, resume) => {
    const initial = await run('probe.sharedRevision()')
    assert.equal(await run("probe.renameShared('一回目')"), 'synced')
    const committed = await run('probe.sharedRevision()')
    assert.ok(committed > initial)
    resume()
    const delayed = await run('window.syncFinished')
    const retained = await run('probe.sharedRevision()')
    const following = await run("probe.renameShared('二回目')")
    assert.deepEqual({ delayed, retained, following }, { delayed:'conflict', retained:committed, following:'synced' })
  })
})
