import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer as httpsServer } from 'node:https'
import test from 'node:test'
import { cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { attach, ensureTargetClosed, evaluate, openActionPopup, openTarget, retry } from './harness.mjs'
import { captureTestBrowser, captureTestSite, launchCaptureBrowser, openTestSite } from './capture-test-site.mjs'
import { startLoopbackTestProxy } from './loopback-test-proxy.mjs'

// PR4 acceptance 1 and 5: on a site the user already allowed, a login sent before the page has
// finished loading (a slow page, the rest of the HTML still on its way) must still become a candidate.
test('許可したサイトで読込が終わる前に送ったログインも保存候補になる', async t => {
  const siteConfig = await captureTestSite()
  if (!siteConfig) return
  if (siteConfig.protocol !== 'https') {
    t.skip('PR4のフォーム捕捉はHTTPSサイトに限定されています。')
    return
  }
  const executable = captureTestBrowser()
  const cleanup = []
  t.after(async () => { for (const finish of cleanup.reverse()) await finish() })

  let submittedCount = 0
  const unfinished = new Set()
  const site = httpsServer(siteConfig.tls, (request, response) => {
    if (request.method === 'POST' && request.url === '/login') {
      submittedCount += 1
      request.resume() // Consume the generated form body without recording or printing credential values.
      response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' })
      response.end('<!doctype html><title>Submitted</title><h1>送信完了</h1>')
      return
    }
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' })
    if (request.url === '/slow-login') {
      // The form arrives at once; the rest of the document never does while the test runs.
      response.write('<!doctype html><title>Slow login</title><form method="post" action="/login"><input name="account" id="account" autocomplete="username"><input name="password" id="password" type="password" autocomplete="current-password"><button type="submit">ログイン</button></form>' + ' '.repeat(4096))
      unfinished.add(response)
      response.on('close', () => unfinished.delete(response))
      return
    }
    response.end(request.url === '/vault'
      ? '<!doctype html><title>Key owner test</title><p>KagiHub capture test origin</p>'
      : '<!doctype html><title>Ready</title><p>KagiHub capture test origin</p>')
  })
  await new Promise((resolve, reject) => site.once('error', reject).listen(0, '127.0.0.1', resolve))
  cleanup.push(() => new Promise(resolve => { for (const response of unfinished) response.destroy(); site.close(resolve) }))
  const origin = `https://${siteConfig.host}:${site.address().port}`
  const proxy = await startLoopbackTestProxy([site.address().port],
    ['localhost', '127.0.0.1'].includes(siteConfig.host) ? {} : { mappedHost: siteConfig.host })
  cleanup.push(() => proxy.close())

  // As in password-capture-form.mjs: the test cannot answer Chrome's permission dialog, so this copy
  // of the extension already holds site access to the test host. The popup's consent is the product's.
  const extensionPath = await mkdtemp(join(tmpdir(), 'kv-pr4-loading-unpacked-'))
  cleanup.push(() => rm(extensionPath, { recursive: true, force: true }))
  await cp(fileURLToPath(new URL('../', import.meta.url)), extensionPath, { recursive: true })
  const manifestFile = join(extensionPath, 'manifest.json'), manifest = JSON.parse(await readFile(manifestFile, 'utf8'))
  manifest.host_permissions.push('https://' + siteConfig.host + '/*')
  await writeFile(manifestFile, JSON.stringify(manifest))

  const clients = []
  const browser = await launchCaptureBrowser(siteConfig, origin, { executable, clients,
    profilePrefix: 'kv-pr4-loading-profile-', loopbackProxy: proxy, extensionPath, headless: true })
  cleanup.push(async () => { for (const client of clients) client.close(); await browser.shutdown() })
  const extensionUrl = `chrome-extension://${browser.extensionId}`
  const options = await attach(await openTarget(browser.debugPort, `${extensionUrl}/options.html`), clients)
  await retry(async () => evaluate(options, "typeof chrome?.storage?.session === 'object'"), 'Extension options did not initialize')

  const { page: owner } = await openTestSite(browser, `${origin}/vault`, clients, '鍵所有者ページ')
  await retry(() => evaluate(owner, "document.title === 'Key owner test'"), 'HTTPS key owner test page did not open')
  const vaultBinding = 'A'.repeat(43)
  await evaluate(options, `chrome.storage.local.set({keyVaultSettings:{appOrigin:${JSON.stringify(origin)}},passwordCaptureVaultBinding:${JSON.stringify(vaultBinding)}});chrome.storage.session.set({unlockedVaultSession:{expiresAt:Date.now()+300000}})`)
  const registered = await evaluate(owner, `(async () => {
    const captureKey = await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'}, false, ['deriveKey'])
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', captureKey.publicKey))
    const publicKey = btoa(String.fromCharCode(...raw)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')
    const result = await chrome.runtime.sendMessage(${JSON.stringify(browser.extensionId)}, {
      type:'KV_PASSWORD_CAPTURE_SESSION', id:crypto.randomUUID(), publicKey, vaultBinding:${JSON.stringify(vaultBinding)},
    })
    return result.ok === true
  })()`)
  assert.equal(registered, true)

  // The user allows the site from the popup on a page of that site that has finished loading.
  const { page } = await openTestSite(browser, `${origin}/ready`, clients, '許可するページ')
  await retry(() => evaluate(page, "document.title === 'Ready'"), 'HTTPS page to allow did not open')
  const popupTarget = await openActionPopup(browser.worker, browser.debugPort, browser.extensionId)
  const popup = await attach(popupTarget, clients, ['Page', 'Runtime'])
  await retry(async () => evaluate(popup, 'document.querySelector("#password-capture-toggle")?.disabled === false'), 'Site consent control did not become available')
  const toggle = await evaluate(popup, `(() => { const r=document.querySelector('#password-capture-toggle').getBoundingClientRect(); return {x:r.x+r.width/2,y:r.y+r.height/2} })()`)
  await popup.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: toggle.x, y: toggle.y })
  await popup.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: toggle.x, y: toggle.y, button: 'left', clickCount: 1 })
  await popup.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: toggle.x, y: toggle.y, button: 'left', clickCount: 1 })
  await retry(async () => (await evaluate(popup, 'document.querySelector("#password-capture-toggle")?.textContent'))?.includes('停止'), 'Site consent was not enabled')
  await popup.close()
  await ensureTargetClosed(browser.debugPort, popupTarget.id)

  // Later, the user opens the site's login page and sends it before the page has finished loading.
  const navigation = await page.send('Page.navigate', { url: `${origin}/slow-login` })
  assert.equal(navigation.errorText, undefined, 'The slow login page could not be opened')
  await retry(() => evaluate(page, "document.title === 'Slow login' && document.querySelector('button[type=\"submit\"]') !== null"), 'The slow login form did not arrive')
  for (const [field, value] of [['#account', `user-${randomUUID()}@example.test`], ['#password', `loading-${randomUUID()}`]]) {
    await evaluate(page, `document.querySelector('${field}').focus()`)
    for (const character of value) {
      await page.send('Input.dispatchKeyEvent', { type: 'keyDown', text: character, unmodifiedText: character, key: character })
      await page.send('Input.dispatchKeyEvent', { type: 'keyUp', key: character })
    }
  }
  assert.equal(await evaluate(page, 'document.readyState'), 'loading', 'The login page finished loading before the submission; this test would not cover the gap')
  const submit = await evaluate(page, `(() => { const r=document.querySelector('button[type="submit"]').getBoundingClientRect(); return {x:r.x+r.width/2,y:r.y+r.height/2} })()`)
  await page.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: submit.x, y: submit.y })
  await page.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: submit.x, y: submit.y, button: 'left', clickCount: 1 })
  await page.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: submit.x, y: submit.y, button: 'left', clickCount: 1 })
  await retry(() => submittedCount === 1, 'The login sent while loading did not reach the test site')
  await retry(() => evaluate(page, "document.title === 'Submitted'"), 'The test site did not complete its normal form navigation')
  await retry(async () => evaluate(options,
    `chrome.storage.session.get(['passwordCaptureQueue','passwordCaptureLockedQueue']).then(stored => [...(stored.passwordCaptureQueue ?? []),...(stored.passwordCaptureLockedQueue ?? [])].filter(item => item.origin === ${JSON.stringify(origin)} && item.expiresAt > Date.now()).length === 1)`),
  'The login sent before the page finished loading did not become a candidate')
})
