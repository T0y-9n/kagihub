import assert from 'node:assert/strict'
import { createServer } from 'node:https'
import { randomUUID } from 'node:crypto'
import test from 'node:test'
import { attach, evaluate, freePort, openActionPopup, retry } from '../extension/e2e/harness.mjs'
import { captureTestBrowser, captureTestSite, launchCaptureBrowser, openTestSite } from '../extension/e2e/capture-test-site.mjs'
import { startLoopbackTestProxy } from '../extension/e2e/loopback-test-proxy.mjs'
import { connectVault, credentials, listen, prepareVault, waitFor } from './password-capture-pwa.environment.mjs'
import { extensionWithTestHostAccess } from './password-capture-pwa.https.mjs'
import { fromB64url, sealUseOnlyCapsuleWeb } from '../src/core/useOnlyCapsule.ts'

process.env.KV_E2E_TARGET_TIMEOUT_MS ??= '120000'

// §25.10.14 on the browser: the extension is the recipient device. Its fill key never leaves it; the PWA only
// carries the capsule sealed to that key. Pressing the fill-only candidate in the popup types the value into
// the page, and the value is never shown in the popup nor kept in the extension's storage. Lock clears the rows.
// The XServer endpoints are PHP only and not run here: the vault page hands the extension the catalog the
// PWA would have fetched.
test('自動入力専用で共有された項目を、拡張のポップアップから値を見せずに入力し、施錠で消す', { timeout: 300_000 }, async t => {
  const tls = await captureTestSite()
  if (tls.protocol !== 'https') {
    t.skip('ChromeまたはEdgeが信頼する試験サイトの証明書と秘密鍵を KV_E2E_TLS_CERT と KV_E2E_TLS_KEY に設定してください。')
    return
  }
  const extensionPath = await extensionWithTestHostAccess(t, tls)
  const appPort = await freePort(), formPort = await freePort()
  const proxy = await startLoopbackTestProxy([appPort, formPort],
    ['localhost', '127.0.0.1'].includes(tls.host) ? {} : { mappedHost: tls.host })
  t.after(() => proxy.close())
  const formServer = createServer(tls.tls, (req, res) => {
    res.setHeader('Cache-Control', 'no-store')
    res.setHeader('Content-Type', 'text/html; charset=utf-8')
    if (req.method === 'GET' && req.url === '/login') {
      res.end('<!doctype html><title>勤怠ログイン</title><form action="/login" method="post"><label>ID<input name="account" autocomplete="username"></label><label>パスワード<input name="password" type="password" autocomplete="current-password"></label><button>ログイン</button></form>')
    } else res.writeHead(404).end()
  })
  await listen(formServer, formPort)
  t.after(() => new Promise(resolve => formServer.close(resolve)))
  const origin = `https://${tls.host}:${formServer.address().port}`
  const loginUrl = origin + '/login'

  const clients = []
  const browser = await launchCaptureBrowser(tls, loginUrl, { executable: captureTestBrowser(), clients, headless: true,
    profilePrefix: 'kv-use-only-fill-', loopbackProxy: proxy, extensionPath })
  t.after(async () => { for (const client of clients) client.close(); await browser.shutdown() })
  const vault = await prepareVault(t, browser, clients, origin, credentials(), { port: appPort })
  const options = await connectVault(browser, vault, clients)
  const extensionId = JSON.stringify(browser.extensionId)
  const toExtension = (message) => evaluate(vault.page, `new Promise(resolve => chrome.runtime.sendMessage(${extensionId}, ${JSON.stringify(message)}, resolve))`)

  // The extension makes its key on first request and keeps the same one afterwards.
  const key = await toExtension({ type: 'KV_USE_ONLY_FILL_KEY_PUBLIC' })
  assert.equal(key.ok, true)
  assert.deepEqual(await toExtension({ type: 'KV_USE_ONLY_FILL_KEY_PUBLIC' }), key, '鍵が呼ぶたびに変わりました')

  // The app's own sync sends the (here empty) list after connecting; send ours after that one.
  await retry(() => evaluate(options, "chrome.storage.session.get('useOnlyItems').then(s => Array.isArray(s.useOnlyItems))"), 'アプリからの目録の初回の受け渡し')
  await new Promise(resolve => setTimeout(resolve, 2000))

  const secret = { username: `staff-${randomUUID()}`, password: `Pw-${randomUUID()}` }
  const share = randomUUID(), entryRef = randomUUID()
  const capsule = await sealUseOnlyCapsuleWeb({
    share_id: share, entry_ref: entryRef, recipient_device_id: randomUUID(), device_fill_key_id: key.device_fill_key_id,
    capsule_revision: 2, allowed_origins: [origin], recipientPublicKey: fromB64url(key.public_key_base64url),
    plaintext: { fields: [{ purpose: 'username', value: secret.username }, { purpose: 'password', value: secret.password }], macro_id: null },
  })
  const catalog = { share_id: share, entry_ref: entryRef, display_title: '共有の勤怠', category_path: '共有/勤怠', allowed_origins: [origin], usable: true }
  const sent = await toExtension({ type: 'KV_USE_ONLY_CATALOG', catalog: [{ catalog, revision: 2, capsule }] })
  assert.deepEqual(sent, { ok: true, count: 1 })
  const stored = await evaluate(options, "chrome.storage.session.get(null).then(s => JSON.stringify(s))")
  assert.equal(stored.includes(secret.password) || stored.includes(secret.username), false, '拡張の保管に値が平文で残っています')

  const { page: form } = await openTestSite(browser, loginUrl, clients, '自動入力専用のログイン', tls.tls.spkiPin)
  await waitFor(form, "document.title === '勤怠ログイン'", 'ログインページ')
  await form.send('Page.bringToFront')
  const popup = await attach(await openActionPopup(browser.worker, browser.debugPort, browser.extensionId), clients)
  const candidate = "document.querySelector('.candidate.use-only')"
  await waitFor(popup, `Boolean(${candidate})`, '自動入力専用の候補').catch(async error => {
    throw new Error(`${error.message}: ${await evaluate(popup, "document.querySelector('#status')?.textContent")}`)
  })
  assert.equal(await evaluate(popup, `${candidate}.querySelector('strong').textContent`), '共有の勤怠')
  assert.equal(await evaluate(popup, `${candidate}.querySelector('.hint').textContent`), '自動入力専用 · 値は表示されません')
  const shown = await evaluate(popup, 'document.documentElement.outerHTML')
  assert.equal(shown.includes(secret.password) || shown.includes(secret.username), false, 'ポップアップに値が出ています')

  await evaluate(popup, `${candidate}.click()`)
  await waitFor(form, `document.querySelector('[name=password]').value === ${JSON.stringify(secret.password)}`, 'パスワード欄への入力')
  assert.equal(await evaluate(form, "document.querySelector('[name=account]').value"), secret.username)

  // A capsule for another revision is not opened: the popup says why instead of filling.
  assert.equal((await toExtension({ type: 'KV_USE_ONLY_CATALOG', catalog: [{ catalog, revision: 3, capsule }] })).ok, true)
  await evaluate(form, "document.querySelector('[name=password]').value = ''")
  await form.send('Page.bringToFront')
  // The first popup closed itself after filling; Chrome can refuse a new one for a moment after that.
  const again = await attach(await retry(() => openActionPopup(browser.worker, browser.debugPort, browser.extensionId), '2回目のポップアップ'), clients)
  await waitFor(again, `Boolean(${candidate})`, '版の合わない候補')
  await evaluate(again, `${candidate}.click()`)
  await waitFor(again, "document.querySelector('#status')?.textContent.startsWith('この端末向けの自動入力の準備がまだです')", '版の合わない封を開かない理由の表示')
  assert.equal(await evaluate(form, "document.querySelector('[name=password]').value"), '', '版の合わない封で入力しました')

  await vault.lock()
  await retry(() => evaluate(options, "chrome.storage.session.get('useOnlyItems').then(s => s.useOnlyItems === undefined)"), '施錠で自動入力専用の項目が消えること')
})
