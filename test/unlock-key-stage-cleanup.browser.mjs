import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

// Runs in the page: a real vault, one stage left behind long ago and one being written right now.
async function leaveStages() {
  const core = await import('/src/core/index.ts')
  const storage = await import('/src/storage/vaultPersistence.ts')
  const encrypted = await import('/src/storage/encryptedVaultStore.ts')
  const phrase = `${crypto.randomUUID()}-${crypto.randomUUID()}`
  const created = await storage.createLocalVault(phrase, await core.generateKeyFile())
  storage.clearVaultSession(created)
  const metadata = await encrypted.indexedDbEncryptedVaultStore.getMetadata()
  const records = await Promise.all([metadata.spaceIds.shared, metadata.spaceIds.personal]
    .map(spaceId => encrypted.indexedDbEncryptedVaultStore.get(spaceId)))
  const stage = (id, createdAt) => ({ id, expectedRecords: records, replacementRecords: records,
    expectedMetadata: metadata, replacementMetadata: metadata, createdAt })
  const stale = crypto.randomUUID(), fresh = crypto.randomUUID()
  await encrypted.stageUnlockKeyChange(stage(stale, new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString()))
  await encrypted.stageUnlockKeyChange(stage(fresh, new Date().toISOString()))
  window.unlockStages = {
    stale, fresh,
    async present() {
      return { stale: Boolean(await encrypted.readUnlockKeyChangeStage(stale)), fresh: Boolean(await encrypted.readUnlockKeyChangeStage(fresh)) }
    },
  }
  const frame = document.createElement('iframe')
  frame.src = '/'
  frame.style.cssText = 'display:block;border:0;width:1180px;height:820px'
  document.body.append(frame)
  window.unlockStagesFrame = frame
}

test('起動の時に、前に残った鍵の変更の一時保存を消し、いま書いている物は残す', { timeout: 180_000 }, async () => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-unlock-stage-cleanup-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
    const run = expression => evaluate(page, expression)
    const wait = (expression, reason, timeout = 60_000) => retry(() => run(expression), reason, timeout)
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページ')
    await run(`void (${leaveStages.toString()})().catch(error => { window.unlockStagesFailure = String(error?.stack || error) })`)
    await wait("window.unlockStagesFailure || !!window.unlockStagesFrame?.contentDocument?.querySelector('.unlock-card')", '起動した金庫')
    assert.equal(await run('window.unlockStagesFailure || null'), null)
    assert.deepEqual(await run('unlockStages.present()'), { stale: false, fresh: true })
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})
