import assert from 'node:assert/strict'
import { writeFile } from 'node:fs/promises'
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
  frame.style.cssText = 'position:fixed;inset:0;width:100%;height:100%;border:0'
  const doc = () => frame.contentDocument
  // Other messages may stand in the same row.
  const banner = () => [...doc()?.querySelectorAll('.context-row .signing-error-banner') ?? []].find(row => row.textContent.includes('」の金庫が'))

  window.flow = {
    doc,
    async connectThenFill(address, token, size) {
      const transport = new HttpEncryptedSyncTransport(address)
      for (const space of ['shared', 'personal']) {
        await transport.create(space, session.identity.spaceIds[space], token, session[space].envelope)
      }
      await configureVaultSync(address, token, session)
      await saveLocalVault([draftToEntry({
        kind: 'login', title: 'Item', url: '', username: '', password: '', parentId: null, space: 'personal',
        tags: '', description: 'x'.repeat(size), environment: 'other', ownerLabel: '', favorite: false,
      })], session)
      frame.src = '/'
      document.body.replaceChildren(frame)
    },
    syncState: () => doc().querySelector('.sync-chip')?.className ?? '',
    banner: () => banner()?.querySelector('span').textContent ?? '',
    press(label) { [...banner().querySelectorAll('button')].find(button => button.textContent === label).click() },
    buttons: () => [...banner().querySelectorAll('button')].map(button => button.textContent),
    historyShown: () => {
      const section = doc()?.querySelector('dialog[open] #settings-section-entries')
      return Boolean(section && !section.hidden && section.textContent.includes('項目の履歴'))
    },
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

/** Opens the app on a Vault holding `size` letters, connected to a real server that takes 256 KiB. */
async function open(size, check) {
  const { buildServer } = await import('../server/src/app.ts')
  const port = await freePort()
  const origin = 'http://127.0.0.1:' + port
  const pwa = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser, server
  try {
    await pwa.listen()
    browser = await launchChromium({ profilePrefix: 'kv-vault-size-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, origin + '/robots.txt'), clients)
    const run = expression => evaluate(page, expression)
    const wait = (expression, label) => retry(() => run(expression), label)
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", 'test page')
    const encryptedManagementKey = await run('(' + prepare.toString() + ')()')
    const vault = await run("import('/src/storage/encryptedVaultStore.ts').then(store => store.indexedDbEncryptedVaultStore.getMetadata())")
    const token = crypto.randomUUID() + crypto.randomUUID()
    server = await buildServer({ databasePath: ':memory:', allowedOrigins: [origin],
      revisionRetention: 50, maxEnvelopeBytes: 256 * 1024, trustProxy: false, bootstrap: {
        organizationId: vault.organizationId, organizationName: 'Test',
        ownerUserId: vault.userId, ownerEmail: 'owner@example.test', ownerDisplayName: 'Owner',
        ownerDeviceId: '00000000-0000-4000-8000-000000000003', ownerDeviceName: 'Device',
        ownerDeviceToken: token, encryptedManagementKey,
      } })
    const address = await server.listen({ port: 0, host: '127.0.0.1' })
    await run(`flow.connectThenFill(${JSON.stringify(address)},${JSON.stringify(token)},${size})`)
    await wait("flow.doc()?.querySelector('.unlock-card [type=submit]')?.disabled === false", 'unlock screen')
    await run('flow.unlock()')
    await wait("flow.banner() !== ''", 'the message about the size')
    // KV_SHOTS=<folder> keeps a picture of the message for a person to look at.
    if (process.env.KV_SHOTS) {
      const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
      await writeFile(`${process.env.KV_SHOTS}/vault-size-${size}.png`, Buffer.from(data, 'base64'))
    }
    await check(run, wait)
  } finally {
    // The browser goes first: the server waits for the requests its pages still have open.
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await Promise.all([server?.close(), pwa.close()]) }
  }
}

test('a Vault close to the limit is told about once, and leads to the item history', { timeout: 120_000 }, () => open(165_000, async (run, wait) => {
  assert.match(await run('flow.banner()'), /「個人」の金庫が、同期できる大きさの上限に近づいています（\d+(?:\.\d)? KB \/ 256 KB）/u)
  assert.match(await run('flow.syncState()'), /\bsynced\b/u)
  await run("flow.press('項目の履歴を開く')")
  await wait('flow.historyShown()', 'the item history in the settings')
  await run("flow.press('閉じる')")
  await wait("flow.banner() === ''", 'the message goes away')
}))

test('a Vault over the limit says that nothing reaches the other devices, and stays', { timeout: 120_000 }, () => open(200_000, async run => {
  assert.match(await run('flow.banner()'), /「個人」の金庫が大きすぎて、同期できません。変更はこの端末に保存されていますが、/u)
  assert.match(await run('flow.syncState()'), /\berror\b/u)
  assert.deepEqual(await run('flow.buttons()'), ['項目の履歴を開く'])
}))
