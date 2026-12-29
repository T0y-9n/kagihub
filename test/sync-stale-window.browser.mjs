import assert from 'node:assert/strict'
import test from 'node:test'
import 'tsx/esm'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

// Two desktops (or two tabs) share one IndexedDB. Each holds the session it unlocked with, so once one
// of them saves, the other is behind the stored vault. These run the real storage, sync client and server.
async function prepare() {
  const core = await import('/src/core/index.ts')
  const storage = await import('/src/storage/vaultPersistence.ts')
  const { indexedDbEncryptedVaultStore } = await import('/src/storage/encryptedVaultStore.ts')
  const { draftToEntry } = await import('/src/features/vault/entryDraft.ts')
  const { configureVaultSync, synchronizeVault } = await import('/src/sync/vaultSync.ts')
  const { HttpEncryptedSyncTransport } = await import('/src/sync/syncClient.ts')
  const pass = crypto.randomUUID()
  const key = await core.generateKeyFile()
  const draft = (kind, title, parentId) => draftToEntry({ kind, title, url: '', username: crypto.randomUUID(),
    password: crypto.randomUUID(), parentId, space: 'personal', tags: '', description: '', environment: 'other',
    ownerLabel: '', favorite: false })
  const folder = draft('group', 'フォルダ', null)
  const added = draft('login', '後から足した登録', folder.id)
  const seeded = await storage.saveLocalVault([folder], await storage.createLocalVault(pass, key))
  const reopen = () => storage.unlockLocalVault(pass, key)
  let transport, token, behind, ahead
  window.probe = {
    async configure(address, deviceToken) {
      transport = new HttpEncryptedSyncTransport(address)
      token = deviceToken
      await configureVaultSync(address, token, seeded)
      // The first sync settles both spaces, so what follows starts from "nothing to send".
      const settled = await synchronizeVault((await reopen()).session)
      behind = (await reopen()).session
      ahead = await reopen()
      return settled.state
    },
    async addFromTheOtherWindow() {
      const saved = await storage.saveLocalEntry([...ahead.entries, added], ahead.session, added)
      const result = await synchronizeVault(saved)
      ahead = { session: result.session, entries: [...ahead.entries, added] }
      return result.state
    },
    async syncBehind() { return (await synchronizeVault(behind)).state },
    async syncAhead() {
      const result = await synchronizeVault(ahead.session)
      ahead = { ...ahead, session: result.session }
      return result.state
    },
    async where() {
      const { session, entries } = await reopen()
      const record = await transport.pull(session.identity.spaceIds.personal, token)
      const remote = await core.decryptVaultEnvelope(record.envelope, session.personal.dek)
      return { local: entries.some(entry => entry.id === added.id), server: remote.entries.some(entry => entry.id === added.id) }
    },
  }
  return (await indexedDbEncryptedVaultStore.getMetadata()).wrappedManagementKey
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
    browser = await launchChromium({ profilePrefix: 'kv-sync-stale-', clients, headless: true, withExtension: false })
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

test('古い金庫を持ったままの画面が同期しても、別の画面で足した登録を消さない', { timeout: 90_000 }, () => withSyncedVault(async run => {
  const steps = { added: await run('probe.addFromTheOtherWindow()') }
  steps.afterAdd = await run('probe.where()')
  steps.behind = await run('probe.syncBehind()')
  steps.afterBehind = await run('probe.where()')
  steps.ahead = await run('probe.syncAhead()')
  steps.afterAhead = await run('probe.where()')
  const kept = { local: true, server: true }
  assert.deepEqual(steps, { added: 'synced', afterAdd: kept, behind: 'conflict', afterBehind: kept, ahead: 'synced', afterAhead: kept })
}))
