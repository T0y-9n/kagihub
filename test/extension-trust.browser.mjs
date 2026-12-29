import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

async function exerciseExtensionTrust() {
  const { generateKeyFile } = await import('/src/core/index.ts')
  const storage = await import('/src/storage/vaultPersistence.ts')
  const { indexedDbEncryptedVaultStore } = await import('/src/storage/encryptedVaultStore.ts')
  const phrase = crypto.randomUUID()
  const key = await generateKeyFile()
  const installation = crypto.randomUUID()
  const id = crypto.randomUUID()
  const fingerprint = 'a'.repeat(64)
  const session = await storage.createLocalVault(phrase, key)
  localStorage.setItem('key-vault-desktop-extension-fill-keys-v2', JSON.stringify({ [id]: fingerprint }))
  const trusted = (vault, device = installation) => storage.readLocalTrustedExtensionKeys(vault, device)
  const ignoredLegacy = Object.keys(await trusted(session)).length === 0
  const signal = new AbortController().signal
  const saved = await storage.rememberLocalTrustedExtensionKey(session, installation, id, fingerprint, signal)
  const record = await indexedDbEncryptedVaultStore.get(saved.identity.spaceIds.personal)
  const { session: reopened } = await storage.unlockLocalVault(phrase, key)
  const otherDeviceEmpty = Object.keys(await trusted(reopened, crypto.randomUUID())).length === 0
  const pinned = await storage.rememberLocalTrustedExtensionKey(reopened, installation, id, 'b'.repeat(64), signal)
  const aborted = new AbortController()
  aborted.abort()
  const rejected = await storage.rememberLocalTrustedExtensionKey(pinned, installation, crypto.randomUUID(), fingerprint, aborted.signal)
    .then(() => false, error => error.name === 'AbortError')
  const signing = await storage.ensureLocalDesktopSigningKey(pinned, installation, signal)
  const signingAgain = await storage.ensureLocalDesktopSigningKey(signing.session, installation, signal)
  const { session: afterSigning } = await storage.unlockLocalVault(phrase, key)
  const signingKept = (await storage.readLocalDesktopSigningKey(afterSigning, installation))?.pkcs8 === signing.key.pkcs8
  const signingOtherDevice = await storage.readLocalDesktopSigningKey(afterSigning, crypto.randomUUID())
  const signingRecord = await indexedDbEncryptedVaultStore.get(saved.identity.spaceIds.personal)
  const savedAgain = await indexedDbEncryptedVaultStore.get(saved.identity.spaceIds.personal)
  return {
    ignoredLegacy, otherDeviceEmpty, rejected,
    approvedAfterReopen: (await trusted(reopened))[id] === fingerprint,
    originalPinKept: (await trusted(pinned))[id] === fingerprint,
    sharedUnchanged: saved.shared === session.shared,
    personalAdvanced: saved.personal.revision === session.personal.revision + 1,
    noPlaintextPin: !JSON.stringify(record).includes(fingerprint),
    abortedWriteUnchanged: savedAgain.revision === record.revision + 1,
    signingKept, signingOtherDeviceEmpty: signingOtherDevice === null, signingOnce: signingAgain.key.pkcs8 === signing.key.pkcs8,
    noPlaintextSigningKey: !JSON.stringify(signingRecord).includes(signing.key.pkcs8),
  }
}

test('extension approvals are encrypted and stay bound to one installation', async t => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  await server.listen()
  t.after(() => server.close())
  const clients = []
  const browser = await launchChromium({ profilePrefix: 'kv-extension-trust-', clients, headless: true, withExtension: false })
  t.after(async () => { for (const client of clients) client.close(); await browser.shutdown() })
  const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
  await retry(() => evaluate(page, "location.pathname === '/robots.txt' && document.readyState === 'complete'"), '試験ページ', 30_000)
  const result = await evaluate(page, `(${exerciseExtensionTrust.toString()})()`)
  assert.deepEqual(result, {
    ignoredLegacy: true, otherDeviceEmpty: true, rejected: true, approvedAfterReopen: true,
    originalPinKept: true, sharedUnchanged: true, personalAdvanced: true, noPlaintextPin: true,
    abortedWriteUnchanged: true, signingKept: true, signingOtherDeviceEmpty: true, signingOnce: true, noPlaintextSigningKey: true,
  })
})
