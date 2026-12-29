import assert from 'node:assert/strict'
import { mkdir, writeFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import { join } from 'node:path'
import test from 'node:test'
import { attach, evaluate, launchChromium, openActionPopup, openTarget, retry } from '../extension/e2e/harness.mjs'
import { createDesktopSigningKey } from '../extension/desktop-trust.js'

// The settings page, the service worker and its two stores in a real browser. The test extension has its own ID, so
// the installed desktop app never hears from it; the exchange itself is tested in broker/test/desktop-session-relay.
test('the settings page connects the desktop only for the number it showed', { timeout: 60_000 }, async () => {
  const clients = []
  const site = createServer((_, response) => response.setHeader('content-type', 'text/html').end('<title>login</title><input type="password">'))
  await new Promise(done => site.listen(0, '127.0.0.1', done))
  const browser = await launchChromium({ clients, profilePrefix: 'kv-desktop-connect-', headless: true })
  try {
    await retry(() => evaluate(browser.worker, 'Boolean(globalThis.chrome?.storage?.local)'), 'the extension starts')
    const open = async (name, width) => {
      const page = await attach(await openTarget(browser.debugPort, `chrome-extension://${browser.extensionId}/${name}`), clients, ['Page', 'Runtime'])
      await page.send('Emulation.setDeviceMetricsOverride', { width, height: 850, deviceScaleFactor: 1, mobile: false })
      return page
    }
    const picture = async (name, page) => {
      const folder = process.env.KV_CONNECT_SCREENSHOTS
      if (!folder) return
      await mkdir(folder, { recursive: true })
      const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
      await writeFile(join(folder, `${name}.png`), Buffer.from(data, 'base64'))
    }
    const options = await open('options.html', 1000)
    const status = () => evaluate(options, 'document.querySelector("#desktop-status").textContent')
    const send = (message) => evaluate(options, `chrome.runtime.sendMessage(${JSON.stringify(message)})`)
    await retry(async () => (await status()) === 'まだつながっていません。', 'the page says it is not connected')

    await evaluate(options, 'document.querySelector("#desktop-connect").click()')
    await retry(async () => (await status()).includes('デスクトップ版が見つかりませんでした'), 'a missing desktop app is named')
    assert.equal(await evaluate(options, 'document.querySelector("#desktop-number").hidden'), true)

    const { publicKey } = await createDesktopSigningKey()
    const wait = () => evaluate(browser.worker, `chrome.storage.session.set({ desktopPairingWaiting: ${JSON.stringify({ appPublicKey: publicKey, code: '123456', expiresAt: Date.now() + 60_000 })} })`)
    await wait()
    assert.deepEqual(await send({ type: 'KV_DESKTOP_CONNECT_ANSWER', same: true, code: '654321' }), { ok: false, error: 'DESKTOP_PAIRING_EXPIRED' })
    assert.equal((await send({ type: 'KV_DESKTOP_CONNECT_ANSWER', same: true, code: '123456' })).ok, false, 'one try per number')
    assert.equal((await send({ type: 'KV_DESKTOP_STATUS' })).connected, false)

    // The popup offers the connection on an ordinary page, so one is in front when it opens.
    await openTarget(browser.debugPort, `http://127.0.0.1:${site.address().port}/`)
    const popup = await attach(await openActionPopup(browser.worker, browser.debugPort, browser.extensionId), clients, ['Page', 'Runtime'])
    await retry(() => evaluate(popup, '[...document.querySelectorAll("button")].some(button => button.textContent === "デスクトップとつなぐ")'), 'the popup leads to the settings page')
    await picture('popup', popup)

    await wait()
    assert.deepEqual(await send({ type: 'KV_DESKTOP_CONNECT_ANSWER', same: true, code: '123456' }), { ok: true })
    const again = await open('options.html', 1000)
    await retry(() => evaluate(again, 'document.querySelector("#desktop-status").textContent === "デスクトップの鍵ハブとつながっています。"'), 'the connection is kept')
    await evaluate(again, 'document.querySelector("#desktop-code").textContent = "123 456"; document.querySelector("#desktop-number").hidden = false')
    await picture('options', again)
  } finally {
    for (const client of clients) client.close()
    await browser.shutdown()
    site.close()
  }
})
