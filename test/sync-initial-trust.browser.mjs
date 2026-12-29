import assert from 'node:assert/strict'
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'
import 'tsx/esm'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

async function prepare() {
  const { generateKeyFile, wrapSpaceKey } = await import('/src/core/index.ts')
  const { createLocalVault, deriveVerifiedLocalUserKek } = await import('/src/storage/vaultPersistence.ts')
  const { indexedDbEncryptedVaultStore } = await import('/src/storage/encryptedVaultStore.ts')
  const { configureVaultSync, readVaultSyncConfig } = await import('/src/sync/vaultSync.ts')
  const { HttpEncryptedSyncTransport } = await import('/src/sync/syncClient.ts')
  const passphrase = crypto.randomUUID()
  const key = await generateKeyFile()
  const session = await createLocalVault(passphrase, key)
  const frame = document.createElement('iframe')
  frame.style.cssText = 'display:block;border:0;width:100%;height:100vh'
  document.body.style.margin = '0'
  const doc = () => frame.contentDocument

  window.flow = {
    doc,
    async openLegacyVaultWithIndependentWrap(address, token) {
      const transport = new HttpEncryptedSyncTransport(address)
      const { userKek } = await deriveVerifiedLocalUserKek(passphrase, key)
      const { shared, personal, identity } = session
      try {
        const wrap = await wrapSpaceKey(shared.dek, userKek, 'user', identity.userId, shared.envelope.spaceId)
        const wrappedKeys = shared.envelope.wrappedKeys.map(current =>
          current.recipientType === 'user' && current.recipientId === identity.userId ? wrap : current)
        await transport.create('shared', shared.envelope.spaceId, token, { ...shared.envelope, wrappedKeys })
        await transport.create('personal', personal.envelope.spaceId, token, personal.envelope)
      } finally {
        userKek.fill(0)
      }
      frame.src = '/'
      document.body.replaceChildren(frame)
    },
    async localVaultIsUnchanged() {
      const stored = await indexedDbEncryptedVaultStore.get(session.shared.envelope.spaceId)
      return JSON.stringify(stored?.envelope) === JSON.stringify(session.shared.envelope) &&
        !await readVaultSyncConfig(session)
    },
    enterSyncSettings(address, token) {
      const dialog = doc().querySelector('.sync-dialog')
      const setValue = Object.getOwnPropertyDescriptor(frame.contentWindow.HTMLInputElement.prototype, 'value').set
      const serverUrl = dialog.querySelector('input[type=url]')
      const deviceToken = dialog.querySelector('input[type=password]')
      setValue.call(serverUrl, address)
      serverUrl.dispatchEvent(new Event('input', { bubbles: true }))
      setValue.call(deviceToken, token)
      deviceToken.dispatchEvent(new Event('input', { bubbles: true }))
    },
    async connect(address, token) {
      const transport = new HttpEncryptedSyncTransport(address)
      for (const space of ['shared', 'personal']) {
        await transport.create(space, session.identity.spaceIds[space], token, session[space].envelope)
      }
      await configureVaultSync(address, token, session)
      const saved = await readVaultSyncConfig(session)
      frame.src = '/'
      document.body.replaceChildren(frame)
      return Object.fromEntries(Object.entries(saved.initialTrust).map(([space, { revision }]) => [space, revision]))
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

async function runSyncBrowserCase({ legacyRefusal = false } = {}) {
  const { buildServer } = await import('../server/src/app.ts')
  const port = await freePort()
  const origin = 'http://127.0.0.1:' + port
  const pwa = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser, server
  try {
    await pwa.listen()
    browser = await launchChromium({ profilePrefix: 'kv-initial-trust-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, origin + '/robots.txt'), clients)
    const run = expression => evaluate(page, expression)
    const wait = (expression, label) => retry(() => run(expression), label)
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページ')
    const encryptedManagementKey = await run('(' + prepare.toString() + ')()')
    const vault = await run("import('/src/storage/encryptedVaultStore.ts').then(store => store.indexedDbEncryptedVaultStore.getMetadata())")
    const token = crypto.randomUUID() + crypto.randomUUID()
    server = await buildServer({ databasePath: ':memory:', allowedOrigins: [origin],
      revisionRetention: 5, maxEnvelopeBytes: 1024 * 1024, trustProxy: false, bootstrap: {
        organizationId: vault.organizationId, organizationName: '検品',
        ownerUserId: vault.userId, ownerEmail: 'owner@example.test', ownerDisplayName: '試験',
        ownerDeviceId: '00000000-0000-4000-8000-000000000003', ownerDeviceName: '試験端末',
        ownerDeviceToken: token, encryptedManagementKey,
      } })
    const address = await server.listen({ port: 0, host: '127.0.0.1' })
    const connection = JSON.stringify(address) + ',' + JSON.stringify(token)
    if (legacyRefusal) {
      await run('flow.openLegacyVaultWithIndependentWrap(' + connection + ')')
    } else {
      assert.deepEqual(await run('flow.connect(' + connection + ')'), { shared: 1, personal: 1 })
    }
    await wait("flow.doc()?.querySelector('.unlock-card [type=submit]')?.disabled === false", '解錠画面')
    await run('flow.unlock()')
    await wait("!!flow.doc().querySelector('button[aria-label=設定]')", '設定の入口')
    await run("flow.doc().querySelector('button[aria-label=設定]').click()")
    if (legacyRefusal) {
      await wait("Array.from(flow.doc().querySelectorAll('button')).some(button => button.querySelector('strong')?.textContent === '同期設定')", '同期設定の入口')
      await run(`(() => {
        const entry = Array.from(flow.doc().querySelectorAll('button')).find(button => button.querySelector('strong')?.textContent === '同期設定')
        const section = entry.closest('section[id]')
        if (section) flow.doc().querySelector('button[aria-controls="' + section.id + '"]')?.click()
        entry.click()
      })()`)
      await wait("!!flow.doc().querySelector('.sync-dialog')", '同期設定')
      await run("flow.doc().querySelector('.sync-mode-switch button:last-child').click()")
      await run('flow.enterSyncSettings(' + connection + ')')
      await wait("flow.doc().querySelector('.sync-dialog .modal-actions button.primary')?.disabled === false", '同期開始')
      await run("flow.doc().querySelector('.sync-dialog .modal-actions button.primary').click()")
      await wait(`(() => {
        const alert = flow.doc().querySelector('.sync-dialog [role=alert]')
        return alert?.querySelector('strong')?.textContent === '同期を止めました' &&
          alert.querySelector('p')?.textContent === '同期先の鍵が手元と合いません。手元の金庫はそのまま使えます'
      })()`, '旧形式の案内')
      assert.equal(await run('flow.localVaultIsUnchanged()'), true)
      const directory = process.env.KV_LEGACY_SYNC_SCREENSHOTS
      if (directory) await mkdir(directory, { recursive: true })
      for (const [width, height] of [[1366, 768], [1180, 820], [1000, 760], [830, 700]]) {
        await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
        await wait('innerWidth === ' + width, '指定の画面幅')
        await settleWindow(run)
        assert.equal(await run(`(() => {
          const dialog = flow.doc().querySelector('.sync-dialog')
          const status = dialog.querySelector('[role=alert]').getBoundingClientRect()
          const bounds = dialog.getBoundingClientRect()
          return status.top >= bounds.top && status.bottom <= bounds.bottom
        })()`), true, 'the refusal must be visible without scrolling the settings window')
        if (directory) {
          const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
          await writeFile(join(directory, 'legacy-sync-' + width + 'x' + height + '.png'), Buffer.from(data, 'base64'))
        }
      }
      await run("flow.doc().querySelector('.sync-dialog button[aria-label=閉じる]').click(); flow.doc().location.reload(); true")
      await wait("flow.doc()?.querySelector('.unlock-card [type=submit]')?.disabled === false", '再解錠画面')
      await run('flow.unlock()')
      await wait("!!flow.doc().querySelector('button[aria-label=設定]')", '再解錠後の金庫')
      return
    }
    await wait("!!flow.doc().querySelector('.activity-log-setting button')", '操作の記録の入口')
    await run(`(() => {
      const record = flow.doc().querySelector('.activity-log-setting button')
      const section = record.closest('section[id]')
      flow.doc().querySelector('button[aria-controls="' + section.id + '"]')?.click()
      record.click()
    })()`)
    await wait("!!flow.doc().querySelector('.activity-log-dialog')", '操作の記録')
    const screenshotDir = process.env.KV_INITIAL_TRUST_SCREENSHOTS
    if (screenshotDir) await mkdir(screenshotDir, { recursive: true })
    for (const [width, height] of [[1366, 768], [1180, 820], [1000, 760], [830, 700]]) {
      await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
      await wait('innerWidth === ' + width, '指定の画面幅')
      await settleWindow(run)
      const audit = await run(`(() => {
        const app = flow.doc()
        const dialog = app.querySelector('.activity-log-dialog')
        const panel = dialog.querySelector('details')
        const filters = Array.from(dialog.querySelectorAll('.activity-log-filters input, .activity-log-filters select'))
        return { content: panel.textContent, rows: panel.querySelectorAll('time[datetime]').length,
          fits: panel.scrollWidth <= panel.clientWidth,
          opaque: app.defaultView.getComputedStyle(dialog).opacity === '1',
          controls: filters.map(control => control.getBoundingClientRect().height) }
      })()`)
      assert.match(audit.content, /同期の監査記録/u)
      assert.match(audit.content, /共有の金庫を初めて同期しました。サーバーの版（1）を基準として覚えています。/u)
      assert.match(audit.content, /個人の金庫を初めて同期しました。サーバーの版（1）を基準として覚えています。/u)
      assert.equal(audit.opaque, true)
      assert.equal(audit.controls.length, 3)
      assert.ok(audit.controls.every(height => height >= 40))
      assert.equal(audit.rows, 2)
      assert.equal(audit.fits, true)
      if (screenshotDir) {
        const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
        await writeFile(join(screenshotDir, 'initial-trust-' + width + 'x' + height + '.png'), Buffer.from(data, 'base64'))
      }
    }
  } finally {
    await server?.close()
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await pwa.close() }
  }
}

function settleWindow(run) {
  return run(`(async () => {
    const app = flow.doc()
    const tick = () => new Promise(resolve => app.defaultView.requestAnimationFrame(resolve))
    await tick()
    await Promise.all([app.fonts.ready, ...app.getAnimations().map(animation => animation.finished.catch(() => undefined))])
    await tick()
    return true
  })()`)
}

test('shows the first trusted sync revisions after unlocking the vault again', { timeout: 90_000 }, () => runSyncBrowserCase())
test('keeps the local vault usable when setup declines an independently wrapped legacy key', { timeout: 90_000 },
  () => runSyncBrowserCase({ legacyRefusal: true }))
