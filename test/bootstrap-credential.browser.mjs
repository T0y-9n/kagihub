import assert from 'node:assert/strict'
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'

const notice = '最初の設定の接続情報を入れ替えました。古い設定ファイルはもう使えません'

async function prepare() {
  const { generateKeyFile } = await import('/src/core/index.ts')
  const { createLocalVault } = await import('/src/storage/vaultPersistence.ts')
  const { createInitialSetupPackage, ownerSigningFingerprint } = await import('/src/sync/bootstrapPackage.ts')
  const { readVaultSyncConfig } = await import('/src/sync/vaultSync.ts')
  const passphrase = crypto.randomUUID()
  const key = await generateKeyFile()
  const session = await createLocalVault(passphrase, key)
  const frame = document.createElement('iframe')
  frame.style.cssText = 'display:block;border:0;width:100%;height:100vh'
  document.body.style.margin = '0'
  const doc = () => frame.contentDocument
  const button = label => [...doc().querySelectorAll('button')].find(el => el.textContent.includes(label))
  function enter(input, value) {
    Object.getOwnPropertyDescriptor(frame.contentWindow.HTMLInputElement.prototype, 'value').set.call(input, value)
    input.dispatchEvent(new Event('input', { bubbles: true }))
  }
  function upload(input, value) {
    const transfer = new DataTransfer()
    transfer.items.add(new File([JSON.stringify(value)], 'isolated-test.json', { type: 'application/json' }))
    input.files = transfer.files
    input.dispatchEvent(new Event('change', { bubbles: true }))
  }
  window.flow = {
    doc, button, upload,
    createSetup(address) {
      return createInitialSetupPackage({
        organizationName: '接続情報の試験', ownerEmail: 'owner@example.test', ownerDisplayName: '試験用管理者',
        ownerDeviceName: '試験端末', syncBaseUrl: address + '/api', allowedOrigin: location.origin,
      }, session, () => true)
    },
    open() {
      frame.src = '/'
      document.body.replaceChildren(frame)
    },
    unlock() {
      const form = doc().querySelector('.unlock-card')
      enter(form.querySelector('input[type=password]'), passphrase)
      upload(form.querySelector('input[type=file]'), key)
      form.querySelector('[type=submit]').click()
    },
    async confirmSigner(bootstrap) {
      const panel = doc().querySelector('.sync-owner-signer')
      upload(panel.querySelector('input[type=file]'), {
        format: 'key-vault-owner-signing-candidate', version: 1, organizationId: bootstrap.organizationId,
        userId: bootstrap.ownerUserId, deviceId: bootstrap.ownerDeviceId, signingKey: bootstrap.ownerSigningKey,
      })
      enter(panel.querySelector('input:not([type=file])'), await ownerSigningFingerprint(bootstrap.ownerSigningKey.publicKey))
    },
    observeNotice(message) {
      window.shown = 0
      new MutationObserver(records => {
        for (const record of records) {
          for (const node of record.addedNodes) {
            if (node.nodeType === Node.ELEMENT_NODE &&
                node.querySelector('.bootstrap-result [role=status]')?.textContent === message) {
              window.shown++
            }
          }
        }
      }).observe(doc().body, { childList: true, subtree: true })
    },
    async readStatus(oldToken, deviceId) {
      const config = await readVaultSyncConfig(session)
      const get = token => fetch(config.baseUrl + '/v1/devices', { headers: { Authorization: 'Bearer ' + token } })
      const old = await get(oldToken)
      const current = await get(config.deviceToken)
      const own = current.ok && (await current.json()).devices.find(device => device.current)
      return {
        oldStatus: old.status, currentStatus: current.status, sameDevice: own?.id === deviceId,
        pending: Boolean(config.bootstrapCredential || config.bootstrapCredentialNotice),
      }
    },
  }
}

for (const { width, delayed, php: usePhp } of [
  { width: 1366, delayed: false, php: false },
  { width: 390, delayed: true, php: false },
  { width: 1180, delayed: false, php: true },
]) {
  test(`Chromium exchanges bootstrap credentials through ${usePhp ? 'PHP' : 'Fastify'} at ${width}px`, { timeout: 120_000 }, async t => {
    const { buildServer } = await import('../server/dist/app.js')
    const port = await freePort()
    const apiPort = await freePort()
    const origin = `http://127.0.0.1:${port}`
    if (usePhp) assert.equal(await xserverPhpAvailable(), true, 'WSL の PHP と MariaDB が必要です。')
    const php = usePhp ? await startXServerPhp(t, { allowedOrigins: [origin] }) : undefined
    const apiOrigin = php ? new URL(php.baseUrl).origin : `http://127.0.0.1:${apiPort}`
    const pwa = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
    await pwa.listen()
    t.after(() => pwa.close())
    const clients = []
    const browser = await launchChromium({ profilePrefix: 'kv-bootstrap-', clients, headless: true, withExtension: false })
    t.after(async () => {
      for (const client of clients) client.close()
      await browser.shutdown()
    })
    const page = await attach(await openTarget(browser.debugPort, origin + '/robots.txt'), clients, ['Runtime', 'Page'])
    const run = expression => evaluate(page, expression)
    const wait = (expression, label) => retry(() => run(expression), label, 22_000)
    const capture = async (directory, name, selector) => {
      await mkdir(directory, { recursive: true })
      await run(`(async () => {
        const panel = flow.doc().querySelector(${JSON.stringify(selector)})
        await Promise.all(panel.getAnimations().map(animation => animation.finished))
        const frame = flow.doc().defaultView
        await new Promise(resolve => frame.requestAnimationFrame(() => frame.requestAnimationFrame(resolve)))
      })()`)
      const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
      await writeFile(join(directory, name), Buffer.from(data, 'base64'))
    }
    await page.send('Emulation.setDeviceMetricsOverride', { width, height: 768, deviceScaleFactor: 1, mobile: false })
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページ')
    await run(`(${prepare.toString()})()`)
    const setup = await run(`flow.createSetup(${JSON.stringify(apiOrigin)})`)
    let disconnected = 0
    if (php) {
      await php.install(setup)
    } else {
      const server = await buildServer({ databasePath: ':memory:', allowedOrigins: [origin], revisionRetention: 2,
        maxEnvelopeBytes: 1024 * 1024, trustProxy: false, bootstrap: setup.bootstrap })
      t.after(() => server.close())
      if (!delayed) {
        server.addHook('onSend', async (request, reply, payload) => {
          if (request.method === 'PUT' && request.url === '/api/v1/devices/bootstrap-credential' && reply.statusCode === 204) {
            disconnected++
            request.raw.socket.destroy()
          }
          return payload
        })
      }
      await server.listen({ host: '127.0.0.1', port: apiPort })
    }
    const supplied = structuredClone(setup)
    if (delayed) {
      delete supplied.bootstrap.ownerSigningKey
      delete supplied.serverEnvironment.KV_BOOTSTRAP_OWNER_SIGNING_KEY_JSON
    }

    await run('flow.open()')
    await wait("flow.doc()?.querySelector('.unlock-card [type=submit]')?.disabled === false", '解錠画面')
    await run('flow.unlock()')
    await wait("!!flow.doc().querySelector('button[aria-label=設定]')", '金庫画面')
    await run("flow.doc().querySelector('button[aria-label=設定]').click()")
    await wait("!!flow.button('同期設定')", '同期設定の入口')
    await run(`(() => {
      const entry = flow.button('同期設定')
      const section = entry.closest('section[id]')
      if (section) flow.doc().querySelector('button[aria-controls="' + section.id + '"]')?.click()
      entry.click()
    })()`)
    await wait("!!flow.doc().querySelector('.sync-dialog input[type=file]')", '同期設定')
    const screenshots = process.env.KV_BOOTSTRAP_SCREENSHOTS
    if (width === 390) {
      const checkButtons = `selector => {
        const panel = flow.doc().querySelector(selector)
        for (const group of panel.querySelectorAll('.sync-mode-switch, .modal-actions')) {
          const [first, second] = group.children
          if (!first || !second || second.getBoundingClientRect().top < first.getBoundingClientRect().bottom ||
              [...group.children].some(button => button.scrollWidth > button.clientWidth + 1)) return false
        }
        return true
      }`
      assert.equal(await run(`(${checkButtons})('.sync-dialog')`), true, '幅390では初回設定ボタンが縦に並び、文字が切れない')
      await run("flow.doc().querySelector('.sync-mode-switch button:last-child').click()")
      assert.equal(await run(`(${checkButtons})('.sync-dialog')`), true, '幅390では既存サーバー接続ボタンも縦に並ぶ')
      if (screenshots) {
        await capture(screenshots, 'sync-settings-390.png', '.sync-dialog')
      }
      await run("flow.doc().querySelector('.sync-mode-switch button:first-child').click()")
    }
    await run(`flow.observeNotice(${JSON.stringify(notice)})`)
    await run(`flow.upload(flow.doc().querySelector('.sync-dialog input[type=file]'), ${JSON.stringify(supplied)})`)
    await wait("!!flow.button('サーバーへ接続して同期')", '初回設定ファイルを確認')
    await run("flow.button('サーバーへ接続して同期').click()")

    const status = `flow.readStatus(${JSON.stringify(setup.bootstrap.ownerDeviceToken)}, ${JSON.stringify(setup.bootstrap.ownerDeviceId)})`
    if (delayed) {
      await wait("flow.doc().body.textContent.includes('暗号文の初回同期を完了しました')", '初回同期')
      assert.deepEqual(await run(status), { oldStatus: 200, currentStatus: 200, sameDevice: true, pending: true })
      assert.equal(await run('window.shown'), 0)
      await run("flow.doc().querySelector('.sync-mode-switch button:last-child').click()")
      await run(`flow.confirmSigner(${JSON.stringify(setup.bootstrap)})`)
      await wait("flow.button('指紋を照合して端末に保存')?.disabled === false", '指紋の入力')
      await run("flow.button('指紋を照合して端末に保存').click()")
    }
    const resultNotice = `flow.doc().querySelector('.bootstrap-result [role=status]')?.textContent === ${JSON.stringify(notice)}`
    await wait(resultNotice, '接続情報の交換完了')
      .catch(async error => {
        const result = await run(status).catch(() => null)
        const labels = await run(`[...flow.doc().querySelectorAll('.sync-dialog [role=status], .signing-error-banner [role=alert]')].map(node => node.textContent)`)
        throw new Error(`接続情報の交換完了を確認できません。切断回数 ${disconnected}、接続確認 ${JSON.stringify(result)}、画面 ${JSON.stringify(labels)}`, { cause: error })
      })
    assert.equal(await run(`(() => {
      const panel = flow.doc().querySelector('.bootstrap-result')
      const status = panel.querySelector('[role=status]').getBoundingClientRect()
      const close = panel.querySelector('button').getBoundingClientRect()
      return panel.querySelectorAll('button').length === 1 && !panel.querySelector('input') &&
        !flow.doc().querySelector('.sync-dialog:not(.bootstrap-result), .notice-toast') &&
        panel.textContent.includes(${JSON.stringify(apiOrigin + '/api')}) &&
        Number.isFinite(Date.parse(panel.querySelector('time')?.dateTime)) &&
        status.left >= 0 && status.right <= flow.doc().defaultView.innerWidth && status.bottom <= close.top
    })()`), true, '完了画面に同期先、時刻、案内と閉じるボタンが重ならずに並ぶ')
    if (screenshots) {
      for (const screenshotWidth of usePhp ? [width, 1000] : [width]) {
        if (screenshotWidth !== width) {
          await page.send('Emulation.setDeviceMetricsOverride', {
            width: screenshotWidth, height: 768, deviceScaleFactor: 1, mobile: false,
          })
          await wait(`innerWidth === ${screenshotWidth}`, '提出用の画面幅')
        }
        assert.equal(await run(resultNotice), true)
        await capture(screenshots, `bootstrap-credential-${screenshotWidth}.png`, '.bootstrap-result')
      }
    }
    assert.equal(disconnected, delayed || usePhp ? 0 : 1)
    assert.deepEqual(await run(status), { oldStatus: 401, currentStatus: 200, sameDevice: true, pending: false })
    await run("flow.doc().querySelector('.bootstrap-result button').click()")
    await wait("!flow.doc().querySelector('.bootstrap-result')", '最初の表示を閉じる')
    await run("flow.doc().querySelector('.sync-chip').click()")
    await wait("!!flow.button('今すぐ同期')", '同期設定を開き直す')
    await run("flow.button('今すぐ同期').click()")
    await wait("flow.doc().body.textContent.includes('最新の暗号文へ同期しました')", '交換後に再同期')
    assert.equal(await run('window.shown'), 1, '再同期で同じ完了通知を出さない')
  })
}
