import assert from 'node:assert/strict'
import { createServer as createHttpServer } from 'node:http'
import { createServer as createHttpsServer } from 'node:https'
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { captureTestSite, openTestSite } from './capture-test-site.mjs'
import { attach, evaluate, launchChromium, openTarget, retry } from './harness.mjs'
import { startLoopbackTestProxy } from './loopback-test-proxy.mjs'

async function start(server, cleanup) {
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve))
  cleanup.push(() => {
    server.closeAllConnections()
    return new Promise(resolve => server.close(resolve))
  })
  return server.address().port
}

function servePage(_request, response) {
  response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' }).end('<title>鍵ハブ接続試験</title>')
}

const cleanup = []
try {
  const site = await captureTestSite()
  assert.equal(site.protocol, 'https')
  const httpPort = await start(createHttpServer(servePage), cleanup)
  const httpsPort = await start(createHttpsServer(site.tls, servePage), cleanup)
  const httpOrigin = 'http://127.0.0.1:' + httpPort
  const httpsOrigin = 'https://' + site.host + ':' + httpsPort
  const proxy = await startLoopbackTestProxy([httpPort, httpsPort],
    ['localhost', '127.0.0.1'].includes(site.host) ? {} : { mappedHost: site.host })
  cleanup.push(() => proxy.close())

  for (const developmentAppOrigins of [false, true]) {
    const clients = []
    const browser = await launchChromium({
      clients, developmentAppOrigins, profilePrefix: 'kv-app-origin-', headless: true,
      loopbackProxy: proxy.url, certificateSpkiPins: [site.tls.spkiPin]
    })
    try {
      await retry(() => evaluate(browser.worker, 'Boolean(globalThis.chrome?.storage?.local)'), '拡張機能の起動')
      await evaluate(browser.worker, 'chrome.storage.local.set({ keyVaultSettings: { appOrigin: ' + JSON.stringify(httpOrigin) + ' } })')
      const { page: http } = await openTestSite(browser, httpOrigin, clients)
      const lock = '(async () => { try { return (await chrome.runtime.sendMessage('
        + JSON.stringify(browser.extensionId) + ', { type: "KV_LOCK" }))?.ok === true } catch { return false } })()'
      assert.equal(await evaluate(http, lock), developmentAppOrigins)
      if (developmentAppOrigins) continue

      const target = await openTarget(browser.debugPort, 'chrome-extension://' + browser.extensionId + '/options.html')
      const options = await attach(target, clients, ['Page', 'Runtime'])
      await retry(() => evaluate(options, '!document.querySelector("#app-origin-warning")?.hidden'), '旧 HTTP 接続の注意')
      assert.match(await evaluate(options, 'document.querySelector("#app-origin-warning p").textContent'), /配布版は HTTPS の接続先だけにつなぎます/u)
      const pictures = process.env.KV_APP_ORIGIN_SCREENSHOTS
      if (pictures) {
        await mkdir(pictures, { recursive: true })
        for (const width of [1366, 1180, 1000, 390]) {
          await options.send('Emulation.setDeviceMetricsOverride', { width, height: 850, deviceScaleFactor: 1, mobile: false })
          assert.equal(await evaluate(options, 'document.documentElement.scrollWidth <= innerWidth'), true)
          const screenshot = await options.send('Page.captureScreenshot', { format: 'png' })
          await writeFile(join(pictures, 'options-' + width + '.png'), Buffer.from(screenshot.data, 'base64'))
        }
      }
      await evaluate(options, 'document.querySelector("#save-app-origin").click()')
      assert.match(await evaluate(options, 'document.querySelector("#app-origin-status").textContent'), /HTTPS/u)
      await evaluate(options, 'document.querySelector("#app-origin").value = ' + JSON.stringify(httpsOrigin)
        + '; document.querySelector("#save-app-origin").click()')
      await retry(() => evaluate(options, 'document.querySelector("#app-origin-status").textContent.includes("登録しました")'), 'HTTPS 接続先の保存')
      assert.equal(await evaluate(options, 'document.querySelector("#app-origin-warning").hidden'), true)
      const { page: https } = await openTestSite(browser, httpsOrigin, clients, '登録した HTTPS 接続先', site.tls.spkiPin)
      assert.equal(await evaluate(https, lock), true)
    } finally {
      for (const client of clients) client.close()
      await browser.shutdown()
    }
  }
  process.stdout.write('配布用の HTTP 拒否と HTTPS 再登録、開発用の HTTP 許可を確認しました。\n')
} finally {
  for (const dispose of cleanup.reverse()) await dispose()
}
