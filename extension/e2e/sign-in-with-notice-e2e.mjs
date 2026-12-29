import assert from 'node:assert/strict'
import { createServer } from 'node:https'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { captureTestSite } from './capture-test-site.mjs'
import { attach, evaluate, extensionDirectory, isolatedExtensionCopy, launchChromium, openTarget, retry } from './harness.mjs'

test('the sign-in notice appears on user input without exposing its text to the page', { timeout: 90_000 }, async t => {
  const site = await captureTestSite()
  assert.equal(site.protocol, 'https')
  const server = createServer(site.tls, (_request, response) => {
    response.setHeader('Content-Type', 'text/html; charset=utf-8')
    response.end('<!doctype html><title>Login</title><input id="account" autocomplete="username">')
  })
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve))
  const origin = 'https://' + site.host + ':' + server.address().port
  const url = origin + '/login'
  const directory = await mkdtemp(join(tmpdir(), 'kv-sign-in-notice-'))
  const clients = []
  let browser
  t.after(async () => {
    for (const client of clients) client.close()
    try {
      await browser?.shutdown()
    } finally {
      await new Promise(resolve => {
        server.close(resolve)
        server.closeAllConnections()
      })
      await rm(directory, { recursive: true, force: true })
    }
  })
  const extensionPath = await isolatedExtensionCopy(extensionDirectory, directory)
  const manifestPath = join(extensionPath, 'manifest.json')
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'))
  const testHost = 'https://' + site.host + '/*'
  manifest.host_permissions.push(testHost)
  manifest.externally_connectable.matches.push(testHost)
  await writeFile(manifestPath, JSON.stringify(manifest))
  browser = await launchChromium({ profilePrefix: 'kv-sign-in-test-', clients, headless: true, extensionPath,
    certificateSpkiPins: [site.tls.spkiPin] })
  const { debugPort, worker, extensionId } = browser
  await retry(() => evaluate(worker, 'Boolean(globalThis.chrome?.storage?.local)'), 'Extension settings did not become ready')
  await evaluate(worker, 'chrome.storage.local.set({keyVaultSettings:' + JSON.stringify({ appOrigin: origin, aiBrokerEnabled: false }) + '})')
  const page = await attach(await openTarget(debugPort, 'about:blank'), clients, ['Page', 'Runtime', 'DOM'])
  const navigate = async target => {
    await page.send('Page.navigate', { url: target })
    await retry(async () => await evaluate(page, 'document.readyState === "complete" && location.href') === target, 'Login test page did not load')
  }
  await navigate(origin + '/vault')
  const request = {
    type: 'KV_SYNC_SESSION', expiresAt: Date.now() + 60_000,
    credentials: [{ id: 'test-sign-in', title: 'Login', space: 'personal', path: 'Login',
      username: '', password: '', urls: [url], signInWith: { provider: 'google', accountLabel: 'Test' } }],
  }
  const session = await evaluate(page, 'chrome.runtime.sendMessage(' + JSON.stringify(extensionId) + ',' + JSON.stringify(request) + ')')
  assert.equal(session?.ok, true)
  await navigate(url)

  const notice = 'Google でログインしてください'
  const browserNodes = async () => JSON.stringify((await page.send('DOM.getDocument', { depth: -1, pierce: true })).root)
  await evaluate(page, 'document.querySelector("#account").focus()')
  await new Promise(resolve => setTimeout(resolve, 800))
  assert.equal((await browserNodes()).includes(notice), false, 'the extension must wait for user interaction')
  const point = await evaluate(page, '(() => { const r = document.querySelector("#account").getBoundingClientRect(); return {x:r.x + 8,y:r.y + 8} })()')
  for (const type of ['mousePressed', 'mouseReleased']) {
    await page.send('Input.dispatchMouseEvent', { type, ...point, button: 'left', clickCount: 1 })
  }
  await retry(async () => (await browserNodes()).includes(notice), 'No notice appeared after the click')
  assert.match(await browserNodes(), /KagiHub:/, 'The notice must identify KagiHub')
  assert.match(await browserNodes(), /🔑/, 'The notice must show the KagiHub mark')
  assert.equal(await evaluate(page, 'document.documentElement.textContent.includes(' + JSON.stringify(notice) + ')'), false)
  assert.equal(await evaluate(page, 'document.getElementById("key-vault-sign-in-with-notice") === null'), true)
  const screenshotDir = process.env.KV_SIGN_IN_NOTICE_SCREENSHOTS
  if (screenshotDir) {
    await mkdir(screenshotDir, { recursive: true })
    for (const [width, height] of [[1366, 768], [1180, 820], [1000, 760], [830, 700]]) {
      await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
      await retry(async () => await evaluate(page, 'innerWidth') === width, 'Browser width did not update')
      await evaluate(page, 'document.fonts.ready.then(() => true)')
      const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
      await writeFile(join(screenshotDir, 'sign-in-notice-' + width + 'x' + height + '.png'), Buffer.from(data, 'base64'))
    }
  }
})
