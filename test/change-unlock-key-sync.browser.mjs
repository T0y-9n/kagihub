import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'

async function prepareSynchronizedVault(baseUrl) {
  const core = await import('/src/core/index.ts')
  const storage = await import('/src/storage/vaultPersistence.ts')
  const encrypted = await import('/src/storage/encryptedVaultStore.ts')
  const bootstrap = await import('/src/sync/bootstrapPackage.ts')
  const currentPhrase = `${crypto.randomUUID()}-${crypto.randomUUID()}`
  const nextPhrase = `${crypto.randomUUID()}-${crypto.randomUUID()}`
  const keyFile = await core.generateKeyFile()
  const session = await storage.createLocalVault(currentPhrase, keyFile)
  const metadata = await encrypted.indexedDbEncryptedVaultStore.getMetadata()
  const setup = bootstrap.buildInitialSetupPackage(metadata, {
    organizationName: '鍵変更の同期試験', ownerEmail: [`owner-${crypto.randomUUID().slice(0, 8)}`, 'example.test'].join('@'),
    ownerDisplayName: 'Owner', ownerDeviceName: '試験ブラウザ', syncBaseUrl: baseUrl, allowedOrigin: location.origin,
  })
  window.unlockSyncState = { currentPhrase, nextPhrase, keyFile, session, setup }
  return setup
}

test('実Chromium・実IndexedDB・実PHP・実MariaDBで変更後の包みを個人・共有・管理者管理鍵へ同期する', { timeout: 240_000 }, async t => {
  if (!await xserverPhpAvailable()) {
    t.skip('WSL に PHP 8（pdo_mysql）と MariaDB を入れてください。')
    return
  }
  const port = await freePort()
  const origin = `http://127.0.0.1:${port}`
  const php = await startXServerPhp(t, { allowedOrigins: [origin] })
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-change-unlock-sync-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `${origin}/robots.txt`), clients)
    const run = expression => evaluate(page, expression)
    await retry(() => run("location.pathname === '/robots.txt' && document.readyState === 'complete'"), '試験ページ', 30_000)
    const setup = await run(`(${prepareSynchronizedVault.toString()})(${JSON.stringify(php.baseUrl)})`)
    await php.install(setup)

    const result = await run(`(async () => {
      const state = window.unlockSyncState
      const sync = await import('/src/sync/vaultSync.ts')
      const core = await import('/src/core/index.ts')
      const security = await import('/src/features/security/changeUnlockKey.ts')
      const storage = await import('/src/storage/vaultPersistence.ts')
      const configured = await sync.configureVaultSync(state.setup.syncBaseUrl, state.setup.bootstrap.ownerDeviceToken, state.session)
      state.session = configured.session
      const before = Object.fromEntries(['shared', 'personal'].map(kind => [kind, structuredClone(state.session[kind].envelope)]))
      const changed = await security.changeUnlockKey({ currentPassphrase: state.currentPhrase,
        currentKeyFile: state.keyFile, newPassphrase: state.nextPhrase, newKeyFile: state.keyFile })
      state.session = changed.session
      const pendingSet = (await (await import('/src/storage/encryptedVaultStore.ts')).indexedDbEncryptedVaultStore.getMetadata())?.pendingUnlockKeyChange === true
      let unsyncedSecondStopped = false
      try {
        const second = await security.changeUnlockKey({ currentPassphrase: state.nextPhrase,
          currentKeyFile: state.keyFile, newPassphrase: crypto.randomUUID() + '-' + crypto.randomUUID(),
          newKeyFile: state.keyFile })
        state.session = second.session
      } catch (caught) {
        unsyncedSecondStopped = caught instanceof Error && caught.message === '先に解錠の鍵を同期してください。'
      }
      const ownWrap = state.session.shared.envelope.wrappedKeys.find(item =>
        item.recipientType === 'user' && item.recipientId === state.session.identity.userId)
      const rivalWrap = { ...await core.wrapSpaceKey(state.session.shared.dek, core.randomBytes(32), 'user',
        state.session.identity.userId, state.session.shared.envelope.vaultId), generation: ownWrap.generation, kdf: ownWrap.kdf }
      let sameGenerationStopped = false
      try { sync.mergeWrappedKeysForSync([ownWrap], [rivalWrap]) }
      catch { sameGenerationStopped = true }
      let syncSettled = false
      let pendingClearedWhileRunning = false
      const synchronization = sync.synchronizeVault(state.session).finally(() => { syncSettled = true })
      while (!syncSettled) {
        const inFlightMetadata = await (await import('/src/storage/encryptedVaultStore.ts')).indexedDbEncryptedVaultStore.getMetadata()
        if (!syncSettled && inFlightMetadata?.pendingUnlockKeyChange !== true) {
          pendingClearedWhileRunning = true
          break
        }
        await new Promise(resolve => setTimeout(resolve, 1))
      }
      const synchronized = await synchronization
      if (synchronized.state !== 'synced') throw new Error(synchronized.label)
      state.session = synchronized.session
      const headers = { Authorization: 'Bearer ' + state.setup.bootstrap.ownerDeviceToken }
      const remote = {}
      for (const kind of ['shared', 'personal']) {
        const response = await fetch(state.setup.syncBaseUrl + '/v1/spaces/' + state.session.identity.spaceIds[kind], { headers })
        remote[kind] = await response.json()
      }
      const management = await (await fetch(state.setup.syncBaseUrl + '/v1/unlock-key/management-wrap', { headers })).json()
      const metadata = await (await import('/src/storage/encryptedVaultStore.ts')).indexedDbEncryptedVaultStore.getMetadata()
      const canOpen = async phrase => {
        try { const opened = await storage.unlockLocalVault(phrase, state.keyFile); storage.clearVaultSession(opened.session); return true }
        catch { return false }
      }
      const answer = {
        state: synchronized.state,
        generations: ['shared', 'personal'].map(kind => remote[kind].envelope.wrappedKeys.find(item =>
          item.recipientType === 'user' && item.recipientId === state.session.identity.userId)?.generation),
        payloadsSame: ['shared', 'personal'].every(kind => JSON.stringify(remote[kind].envelope.payload) === JSON.stringify(before[kind].payload)),
        managementGeneration: management.wrappedManagementKey.generation,
        sameGenerationStopped, pendingSet, unsyncedSecondStopped, pendingCleared: metadata?.pendingUnlockKeyChange !== true,
        pendingHeldUntilSync: !pendingClearedWhileRunning,
        newOpened: await canOpen(state.nextPhrase), oldOpened: await canOpen(state.currentPhrase),
      }
      storage.clearVaultSession(state.session)
      return answer
    })()`)
    assert.deepEqual(result, {
      state: 'synced', generations: [1, 1], payloadsSame: true, managementGeneration: 1, sameGenerationStopped: true,
      pendingSet: true, unsyncedSecondStopped: true, pendingCleared: true, pendingHeldUntilSync: true,
      newOpened: true, oldOpened: false,
    })
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})
