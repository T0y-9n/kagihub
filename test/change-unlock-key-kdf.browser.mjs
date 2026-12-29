import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

// Runs in the page: a vault whose user wraps use the weakest accepted Argon2 cost, as an older build wrote them.
async function changeWeakVault() {
  const core = await import('/src/core/index.ts')
  const storage = await import('/src/storage/vaultPersistence.ts')
  const encrypted = await import('/src/storage/encryptedVaultStore.ts')
  const security = await import('/src/features/security/changeUnlockKey.ts')
  const store = encrypted.indexedDbEncryptedVaultStore
  const currentPhrase = `${crypto.randomUUID()}-${crypto.randomUUID()}`
  const nextPhrase = `${crypto.randomUUID()}-${crypto.randomUUID()}`
  const keyFile = await core.generateKeyFile()
  storage.clearVaultSession(await storage.createLocalVault(currentPhrase, keyFile))
  const metadata = await store.getMetadata()
  const records = await Promise.all([metadata.spaceIds.shared, metadata.spaceIds.personal].map(spaceId => store.get(spaceId)))
  const secret = await core.readKeyFileSecret(keyFile)
  const strongKek = await core.deriveUserKekFromMetadata(currentPhrase, secret, core.userKdfForEnvelope(records[0].envelope, metadata.userId))
  const weak = await core.deriveUserKek(currentPhrase, secret, { memoryKiB: 19 * 1024, iterations: 2, parallelism: 1 })
  try {
    const weakened = []
    for (const record of records) {
      const own = record.envelope.wrappedKeys.find(item => item.recipientType === 'user' && item.recipientId === metadata.userId)
      const dek = await core.unwrapSpaceKey(own, strongKek, record.envelope.vaultId)
      const wrap = { ...await core.wrapSpaceKey(dek, weak.key, 'user', metadata.userId, record.envelope.vaultId), kdf: weak.kdf }
      dek.fill(0)
      weakened.push({ ...record, revision: record.revision + 1, envelope: { ...record.envelope, kdf: weak.kdf,
        wrappedKeys: record.envelope.wrappedKeys.map(item => item === own ? wrap : item) } })
    }
    const managementKey = await core.unwrapOrganizationManagementKey(metadata.wrappedManagementKey, strongKek, metadata.organizationId)
    const wrappedManagementKey = await core.wrapOrganizationManagementKey(managementKey, weak.key, metadata.userId, metadata.organizationId)
    managementKey.fill(0)
    await store.replaceAll(weakened, { ...metadata, wrappedManagementKey })
  } finally { secret.fill(0); strongKek.fill(0); weak.key.fill(0) }

  const changed = await security.changeUnlockKey({ currentPassphrase: currentPhrase, currentKeyFile: keyFile, newPassphrase: nextPhrase, newKeyFile: keyFile })
  storage.clearVaultSession(changed.session)
  const after = await store.getMetadata()
  const stored = await Promise.all([after.spaceIds.shared, after.spaceIds.personal].map(spaceId => store.get(spaceId)))
  const cost = kdf => ({ memoryKiB: kdf.memoryKiB, iterations: kdf.iterations, parallelism: kdf.parallelism })
  let nextOpens = false
  try { storage.clearVaultSession((await storage.unlockLocalVault(nextPhrase, keyFile)).session); nextOpens = true } catch { /* stays false */ }
  return { costs: stored.map(record => cost(core.userKdfForEnvelope(record.envelope, after.userId))), nextOpens }
}

test('弱い Argon2 の金庫で鍵を変えたら、新しい包みは今の既定 (64 MiB・3 回) に上がる', { timeout: 180_000 }, async () => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-change-unlock-kdf-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
    const run = expression => evaluate(page, expression)
    await retry(() => run("location.pathname === '/robots.txt' && document.readyState === 'complete'"), '試験ページ')
    await run(`void (${changeWeakVault.toString()})().then(value => { window.kdfResult = value }, error => { window.kdfResult = { failure: String(error?.stack || error) } })`)
    const result = await retry(() => run('window.kdfResult'), '鍵の変更', 150_000)
    const strong = { memoryKiB: 64 * 1024, iterations: 3, parallelism: 1 }
    assert.deepEqual(result, { costs: [strong, strong], nextOpens: true })
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})
