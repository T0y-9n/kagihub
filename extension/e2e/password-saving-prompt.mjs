import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer as httpsServer } from 'node:https'
import test from 'node:test'
import { copyFile, cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'
import { attach, evaluate, openTarget, retry } from './harness.mjs'
import { captureTestBrowser, captureTestSite, launchCaptureBrowser, openTestSite } from './capture-test-site.mjs'
import { startLoopbackTestProxy } from './loopback-test-proxy.mjs'

// PR4 acceptance 6: after the user presses "stop" in Key Vault's options, Chrome itself neither offers
// nor keeps a saved login for a normal form submission. The same run without pressing it is the control:
// Chrome must offer to save there, or this test could not tell the two apart.
test('鍵ハブの「保存案内を止める」で Chrome 自身の保存案内と保存が止まる', async t => {
  const siteConfig = await captureTestSite()
  if (!siteConfig) return
  if (siteConfig.protocol !== 'https') {
    t.skip('Chrome の保存案内は HTTPS の試験サイトでだけ確かめる。')
    return
  }
  const executable = captureTestBrowser()
  const cleanup = []
  t.after(async () => { for (const finish of cleanup.reverse()) await finish() })

  let submittedCount = 0
  const site = httpsServer(siteConfig.tls, (request, response) => {
    if (request.method === 'POST' && request.url === '/login') {
      submittedCount += 1
      request.resume() // Consume the generated form body without recording or printing credential values.
      response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' })
      response.end('<!doctype html><title>Submitted</title><h1>送信完了</h1>')
      return
    }
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' })
    response.end('<!doctype html><title>Generated credential test</title><form method="post" action="/login"><input name="account" id="account" autocomplete="username"><input name="password" id="password" type="password" autocomplete="current-password"><button type="submit">ログイン</button></form>')
  })
  await new Promise((resolve, reject) => site.once('error', reject).listen(0, '127.0.0.1', resolve))
  cleanup.push(() => new Promise(resolve => site.close(resolve)))
  const origin = `https://${siteConfig.host}:${site.address().port}`
  const proxy = await startLoopbackTestProxy([site.address().port],
    ['localhost', '127.0.0.1'].includes(siteConfig.host) ? {} : { mappedHost: siteConfig.host })
  cleanup.push(() => proxy.close())

  // Chrome's own permission dialog cannot be answered by the test, so this copy of the extension already
  // holds the optional "privacy" permission. Pressing the product's stop button is still required.
  const extensionPath = await mkdtemp(join(tmpdir(), 'kv-pr4-saving-unpacked-'))
  cleanup.push(() => rm(extensionPath, { recursive: true, force: true }))
  await cp(fileURLToPath(new URL('../', import.meta.url)), extensionPath, { recursive: true })
  const manifestFile = join(extensionPath, 'manifest.json'), manifest = JSON.parse(await readFile(manifestFile, 'utf8'))
  manifest.optional_permissions = (manifest.optional_permissions ?? []).filter(permission => permission !== 'privacy')
  manifest.permissions = [...new Set([...(manifest.permissions ?? []), 'privacy'])]
  await writeFile(manifestFile, JSON.stringify(manifest))

  async function run(stopSaving) {
    const clients = []
    const browser = await launchCaptureBrowser(siteConfig, origin, { executable, clients,
      profilePrefix: 'kv-pr4-saving-profile-', loopbackProxy: proxy, extensionPath, headless: true })
    let closed = false
    cleanup.push(async () => { if (!closed) { for (const client of clients) client.close(); await browser.shutdown() } })
    const options = await attach(await openTarget(browser.debugPort, `chrome-extension://${browser.extensionId}/options.html`), clients)
    await retry(async () => evaluate(options, 'document.querySelector("#password-saving-status")?.textContent?.includes("保存案内は有効")'),
      'Options did not report that the browser save prompt is on')
    if (stopSaving) {
      await retry(async () => evaluate(options, 'document.querySelector("#stop-password-saving")?.disabled === false'), 'The stop button did not become available')
      const box = await evaluate(options, `(() => { const b=document.querySelector('#stop-password-saving'); b.scrollIntoView({block:'center'}); const r=b.getBoundingClientRect(); return {x:r.x+r.width/2,y:r.y+r.height/2} })()`)
      await options.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: box.x, y: box.y })
      await options.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: box.x, y: box.y, button: 'left', clickCount: 1 })
      await options.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: box.x, y: box.y, button: 'left', clickCount: 1 })
      await retry(async () => evaluate(options, 'document.querySelector("#password-saving-status")?.textContent?.includes("鍵ハブが設定を管理しています。保存案内は無効")'),
        'Options did not report that KagiHub turned the browser save prompt off').catch(async error => {
        throw new Error(`${error.message}: ${await evaluate(options, 'document.querySelector("#password-saving-status")?.textContent')}`)
      })
    }

    const { page: form } = await openTestSite(browser, `${origin}/login`, clients, 'ログインフォーム')
    await retry(() => evaluate(form, "document.title === 'Generated credential test'"), 'HTTPS login form did not open')
    const before = submittedCount
    for (const [field, value] of [['#account', `user-${randomUUID()}@example.test`], ['#password', `saving-${randomUUID()}`]]) {
      await evaluate(form, `document.querySelector('${field}').focus()`)
      for (const character of value) {
        await form.send('Input.dispatchKeyEvent', { type: 'keyDown', text: character, unmodifiedText: character, key: character })
        await form.send('Input.dispatchKeyEvent', { type: 'keyUp', key: character })
      }
    }
    const submitBox = await evaluate(form, `(() => { const r=document.querySelector('button[type="submit"]').getBoundingClientRect(); return {x:r.x+r.width/2,y:r.y+r.height/2} })()`)
    await form.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: submitBox.x, y: submitBox.y })
    await form.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: submitBox.x, y: submitBox.y, button: 'left', clickCount: 1 })
    await form.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: submitBox.x, y: submitBox.y, button: 'left', clickCount: 1 })
    await retry(() => submittedCount > before, 'The generated login did not reach the test site')
    await retry(() => evaluate(form, "document.title === 'Submitted'"), 'The test site did not complete its normal form navigation')
    // Chrome decides on its save prompt after the navigation commits; give it the same moment a person would.
    await new Promise(resolve => setTimeout(resolve, 1500))

    for (const client of clients) client.close()
    const copy = join(await mkdtemp(join(tmpdir(), 'kv-pr4-login-data-')), 'Login Data')
    cleanup.push(() => rm(join(copy, '..'), { recursive: true, force: true }))
    await browser.shutdown({ beforeRemove: profileDirectory => copyFile(join(profileDirectory, 'Default', 'Login Data'), copy) })
    closed = true
    const database = new DatabaseSync(copy, { readOnly: true })
    try {
      return {
        offered: database.prepare('SELECT count(*) AS count FROM stats').get().count,
        saved: database.prepare('SELECT count(*) AS count FROM logins').get().count,
      }
    } finally { database.close() }
  }

  const control = await run(false)
  assert.equal(control.saved, 0, 'Nobody accepted the prompt, so Chrome must not have saved the control login')
  assert.ok(control.offered > 0, 'Without KagiHub stopping it, Chrome must offer to save; otherwise this test proves nothing')
  const stopped = await run(true)
  t.diagnostic(`Chrome save prompt offers / saved logins: control ${control.offered}/${control.saved}, after stop ${stopped.offered}/${stopped.saved}`)
  assert.deepEqual(stopped, { offered: 0, saved: 0 }, 'Chrome still offered or kept the login after KagiHub stopped its save prompt')
})
