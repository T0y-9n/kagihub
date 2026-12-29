import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

function fixture() {
  const savedAt = '2026-12-09T00:00:00.000Z'
  const metadata = {
    id: 'organization', organizationId: 'organization-a', userId: 'user-a', ownerUserId: 'user-a', role: 'owner',
    spaceIds: { shared: 'shared-a', personal: 'personal-a' }, savedAt,
    encryptedSyncConfig: { iv: 'iv', ciphertext: 'device-config' },
  }
  function record(spaceId, revision) {
    return { spaceId, revision, savedAt, envelope: {
      format: 'key-vault-envelope', formatVersion: 1, vaultId: 'vault-a', spaceId,
      kdf: { name: 'argon2id', salt: 'salt', memoryKiB: 65536, iterations: 3, parallelism: 1 },
      wrappedKeys: [], payload: { algorithm: 'AES-GCM', iv: 'iv', ciphertext: String(revision) }, payloadHash: 'hash',
    } }
  }
  return { metadata, record }
}

test('saved vault backups use Chromium IndexedDB transactions', { timeout: 60_000 }, async (group) => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-backup-storage-', clients, headless: true, withExtension: false })
    const openPage = async () => {
      const client = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
      await retry(() => evaluate(client, "location.pathname === '/robots.txt' && document.readyState === 'complete'"), 'Backup test page did not open')
      return client
    }
    const client = await openPage()
    await evaluate(client, `(async () => {
      globalThis.fixture = (${fixture})
      globalThis.storage = await import('/src/storage/encryptedVaultStore.ts')
    })()`)
    const call = (body) => evaluate(client, `(${body})()`)
    const read = () => evaluate(client, 'storage.readNextSavedVaultBackup()')
    const drainVersions = (page) => evaluate(page, `(async () => {
      const store = await import('/src/storage/encryptedVaultStore.ts')
      const versions = []
      for (let next; (next = await store.readNextSavedVaultBackup());) {
        versions.push(next.shared.revision)
        await store.acknowledgeSavedVaultBackup(next.sequence)
      }
      return versions
    })()`)
    const clear = () => evaluate(client, `new Promise((resolve, reject) => {
      const request = indexedDB.deleteDatabase('key-vault-encrypted')
      request.onsuccess = () => resolve()
      request.onerror = () => reject(request.error)
      request.onblocked = () => reject(new Error('The previous transaction left the database open'))
    })`)
    await group.test('keeps exact committed versions, but no no-op or remote checkpoint', async () => {
      const result = await call(async () => {
        const { metadata, record } = fixture()
        const shared = record('shared-a', 1)
        const personal = record('personal-a', 1)
        await storage.indexedDbEncryptedVaultStore.replaceAll([shared, personal], metadata)
        let notifications = 0
        const unwatch = storage.watchSavedVaultBackups(() => { notifications += 1 })
        try {
          await storage.commitEntryEnvelopes([{ expected: shared }])
          let rejected = false
          try { await storage.commitEntryEnvelopes([{ expected: record('shared-a', 0), replacement: record('shared-a', 2) }]) }
          catch { rejected = true }
          await storage.indexedDbEncryptedVaultStore.putWithMetadata(shared, metadata, shared, metadata.encryptedSyncConfig)
          const queuedBeforeSave = Boolean(await storage.readNextSavedVaultBackup())
          const second = record('shared-a', 2)
          const personalSecond = record('personal-a', 2)
          await storage.commitEntryEnvelopes([{ expected: shared, replacement: second }])
          await storage.commitEntryEnvelopes([{ expected: personal, replacement: personalSecond }])
          const first = await storage.readNextSavedVaultBackup()
          await storage.acknowledgeSavedVaultBackup(first.sequence)
          const next = await storage.readNextSavedVaultBackup()
          return { rejected, queuedBeforeSave, first, next, notifications }
        } finally { unwatch() }
      })
      const { record } = fixture()
      assert.equal(result.rejected, true)
      assert.equal(result.queuedBeforeSave, false)
      assert.deepEqual(result.first.shared, record('shared-a', 2))
      assert.deepEqual(result.first.personal, record('personal-a', 1))
      assert.equal(result.first.metadata.encryptedSyncConfig, undefined)
      assert.deepEqual(result.next.shared, record('shared-a', 2))
      assert.deepEqual(result.next.personal, record('personal-a', 2))
      assert.ok(result.next.sequence > result.first.sequence)
      assert.equal(result.notifications, 2)
    })
    await clear()
    await group.test('queues a key change after both spaces and metadata are promoted', async () => {
      await call(async () => {
        const { metadata, record } = fixture()
        const current = [record('shared-a', 1), record('personal-a', 1)]
        const replacement = [record('shared-a', 2), record('personal-a', 2)]
        await storage.indexedDbEncryptedVaultStore.replaceAll(current, metadata)
        globalThis.unwatch = storage.watchSavedVaultBackups(() => {})
        await storage.stageUnlockKeyChange({
          id: 'stage', expectedMetadata: metadata, replacementMetadata: { ...metadata, pendingUnlockKeyChange: true },
          expectedRecords: current, replacementRecords: replacement, createdAt: metadata.savedAt,
        })
      })
      assert.equal(await read(), undefined)
      await evaluate(client, "storage.promoteUnlockKeyChange('stage').finally(unwatch)")
      const backup = await read()
      const { record } = fixture()
      assert.deepEqual(backup.shared, record('shared-a', 2))
      assert.deepEqual(backup.personal, record('personal-a', 2))
      assert.equal(backup.metadata.pendingUnlockKeyChange, true)
    })
    await clear()
    await group.test('rejects a stale restore and preserves the committed envelopes', async () => {
      const result = await call(async () => {
        const { metadata, record } = fixture()
        const shared = record('shared-a', 1)
        const personal = record('personal-a', 1)
        const store = storage.indexedDbEncryptedVaultStore
        await store.replaceAll([shared, personal], metadata)
        await storage.commitEntryEnvelopes([{ expected: shared, replacement: record('shared-a', 2) }])
        let rejected = false
        try { await store.replaceAll([shared, personal], metadata, { metadata, spaces: [shared, personal], isCurrent: () => true }) }
        catch { rejected = true }
        return { rejected, shared: await store.get(shared.spaceId), personal: await store.get(personal.spaceId) }
      })
      const { record } = fixture()
      assert.deepEqual(result, { rejected: true, shared: record('shared-a', 2), personal: record('personal-a', 1) })
    })
    await clear()
    await group.test('keeps the three newest pending versions when opened in another document', async () => {
      await call(async () => {
        const { metadata, record } = fixture()
        await storage.indexedDbEncryptedVaultStore.replaceAll([record('shared-a', 1), record('personal-a', 1)], metadata)
        const unwatch = storage.watchSavedVaultBackups(() => {})
        try {
          for (let revision = 2; revision <= 7; revision += 1) {
            await storage.commitEntryEnvelopes([{ expected: record('shared-a', revision - 1), replacement: record('shared-a', revision) }])
          }
        } finally { unwatch() }
      })
      const secondClient = await openPage()
      assert.deepEqual(await drainVersions(secondClient), [5, 6, 7])
    })
    await clear()
    await group.test('bounds pending versions left by database version 6 at first open', async () => {
      await call(() => new Promise((resolve, reject) => {
        const { metadata, record } = fixture()
        const open = indexedDB.open('key-vault-encrypted', 6)
        open.onupgradeneeded = () => {
          const backups = open.result.createObjectStore('saved-vault-backups', { keyPath: 'sequence', autoIncrement: true })
          for (let revision = 1; revision <= 5; revision += 1) {
            backups.add({
              id: crypto.randomUUID(), createdAt: metadata.savedAt, day: '20261209', metadata,
              shared: record('shared-a', revision), personal: record('personal-a', 1),
            })
          }
        }
        open.onsuccess = () => { open.result.close(); resolve() }
        open.onerror = () => reject(open.error)
      }))
      assert.deepEqual(await drainVersions(client), [3, 4, 5])
    })
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})
