import assert from 'node:assert/strict'
import { createServer } from 'node:https'
import test from 'node:test'
import { attach, evaluate, freePort, openActionPopup, pressEnter, retry, typeText } from '../extension/e2e/harness.mjs'
import { captureTestBrowser, captureTestSite, launchCaptureBrowser, openTestSite } from '../extension/e2e/capture-test-site.mjs'
import { startLoopbackTestProxy } from '../extension/e2e/loopback-test-proxy.mjs'
import { click, connectVault, credentials, listen, prepareVault, waitFor } from './password-capture-pwa.environment.mjs'
import { extensionWithTestHostAccess } from './password-capture-pwa.https.mjs'

process.env.KV_E2E_TARGET_TIMEOUT_MS ??= '120000'

async function startUnpermitted(t, tls, extensionPath) {
  const appPort = await freePort(), formPort = await freePort()
  const proxy = await startLoopbackTestProxy([appPort, formPort],
    ['localhost', '127.0.0.1'].includes(tls.host) ? {} : { mappedHost: tls.host })
  t.after(() => proxy.close())

  const login = credentials()
  let submitted = 0
  const formServer = createServer(tls.tls, async (req, res) => {
    res.setHeader('Cache-Control', 'no-store')
    res.setHeader('Content-Type', 'text/html; charset=utf-8')
    if (req.method === 'GET' && req.url === '/login') {
      res.end('<!doctype html><title>未許可のログイン</title><form action="/login" method="post"><label>ID<input name="account" autocomplete="username"></label><label>パスワード<input name="password" type="password" autocomplete="current-password"></label><button>ログイン</button></form>')
    } else if (req.method === 'POST' && req.url === '/login') {
      req.resume() // The generated values are not recorded or printed.
      submitted++
      res.end('<!doctype html><title>送信完了</title><p>送信しました</p>')
    } else res.writeHead(404).end()
  })
  await listen(formServer, formPort)
  t.after(() => new Promise(resolve => formServer.close(resolve)))
  const origin = `https://${tls.host}:${formServer.address().port}`
  const loginUrl = origin + '/login'

  const clients = []
  const browser = await launchCaptureBrowser(tls, loginUrl, { executable: captureTestBrowser(), clients, headless: true,
    profilePrefix: 'kv-pr4-unpermitted-', loopbackProxy: proxy, extensionPath })
  t.after(async () => { for (const client of clients) client.close(); await browser.shutdown() })
  const vault = await prepareVault(t, browser, clients, origin, login, { port: appPort })
  const options = await connectVault(browser, vault, clients)

  return { browser, clients, vault, options, origin, loginUrl, login, submitted: () => submitted }
}

// PR4 acceptance 2: on a site the user has not allowed, Key Vault runs no code there and the normal form
// submission still works.
test('未許可のHTTPSサイトでは送信を妨げず、候補も保存候補のscriptも作らない', { timeout: 240_000 }, async t => {
  const tls = await captureTestSite()
  if (tls.protocol !== 'https') {
    t.skip('ChromeまたはEdgeが信頼する試験サイトの証明書と秘密鍵を KV_E2E_TLS_CERT と KV_E2E_TLS_KEY に設定してください。')
    return
  }
  const { browser, clients, options, origin, loginUrl, login, submitted } = await startUnpermitted(t, tls)
  const { page: form } = await openTestSite(browser, loginUrl, clients, '未許可のHTTPSログイン', tls.tls.spkiPin)
  assert.equal(await evaluate(options, `chrome.permissions.contains({origins:[${JSON.stringify(origin + '/*')}]})`), false)
  assert.equal(await evaluate(options, `chrome.scripting.getRegisteredContentScripts().then(scripts =>
    scripts.some(script => (script.matches ?? []).some(match => match.startsWith(${JSON.stringify(origin)}))))`), false,
  '許可していないサイトに保存候補の script が登録されています')

  await evaluate(form, "document.querySelector('[name=account]').focus()")
  await typeText(form, login.username)
  await evaluate(form, "document.querySelector('[name=password]').focus()")
  await typeText(form, login.password)
  await pressEnter(form)
  await waitFor(form, "document.title === '送信完了'", '未許可のサイトでの通常の送信')
  assert.equal(submitted(), 1)
  // Give a capture, if any code ran, the moment it would need to reach the extension.
  await new Promise(resolve => setTimeout(resolve, 3000))
  assert.equal(await evaluate(options, `chrome.storage.session.get(['passwordCaptureQueue','passwordCaptureLockedQueue']).then(s =>
    [...(s.passwordCaptureQueue ?? []), ...(s.passwordCaptureLockedQueue ?? [])].length)`), 0, '未許可のサイトの送信が候補になりました')

})

// With nothing saved for the site, the popup says so and opens Key Vault for a manual registration in one
// press instead of leaving the person with only a sentence. A real toolbar press grants activeTab, which lets
// the popup read the page's address; a popup opened over CDP does not get it, so this run gives the test host
// to a copy of the extension instead. Capture stays off for the site.
test('保存済みの項目が無いサイトでは、ポップアップが一致なしを読み上げ、金庫を開いて手動で登録へ進める', { timeout: 240_000 }, async t => {
  const tls = await captureTestSite()
  if (tls.protocol !== 'https') {
    t.skip('ChromeまたはEdgeが信頼する試験サイトの証明書と秘密鍵を KV_E2E_TLS_CERT と KV_E2E_TLS_KEY に設定してください。')
    return
  }
  const { browser, clients, vault, options, origin, loginUrl } = await startUnpermitted(t, tls, await extensionWithTestHostAccess(t, tls))
  assert.equal(await evaluate(options, `chrome.storage.local.get('passwordCaptureOrigins').then(s => (s.passwordCaptureOrigins ?? []).includes(${JSON.stringify(origin)}))`), false)
  const { page: form } = await openTestSite(browser, loginUrl, clients, '一致なしのHTTPSログイン', tls.tls.spkiPin)
  await waitFor(form, "document.title === '未許可のログイン'", 'ログインページ')
  await form.send('Page.bringToFront')
  const popup = await attach(await openActionPopup(browser.worker, browser.debugPort, browser.extensionId), clients)
  await waitFor(popup, "document.querySelector('#status')?.textContent === 'このURLに一致する資格情報はありません。'", '一致する項目が無いことの表示').catch(async error => {
    throw new Error(`${error.message}: ${await evaluate(popup, "document.querySelector('#status')?.textContent")}`)
  })
  assert.equal(await evaluate(popup, "document.querySelector('#status').getAttribute('role')"), 'status', '状態の文が読み上げの対象になっていません')
  const register = "document.querySelector('#open-vault-register')"
  await waitFor(popup, `Boolean(${register}) && !${register}.hidden && ${register}.textContent.trim() === '鍵ハブを開いて登録'`, '手動登録へ進むボタン')
  // PR4 acceptance 2: when the site permission is not granted, nothing is captured and the manual route stays.
  // Chrome refuses a permission request that does not come from a person's press, which runs the same branch
  // as pressing "deny" in the permission window.
  await click(popup, "document.querySelector('#password-capture-toggle')", 'このサイトを許可')
  await waitFor(popup, "document.querySelector('#password-capture-status')?.textContent === 'サイトの閲覧許可がないため捕捉しません。鍵ハブを開き、項目を手動で登録してください。'",
    '許可が得られなかったときの案内')
  assert.equal(await evaluate(options, `chrome.storage.local.get('passwordCaptureOrigins').then(s => (s.passwordCaptureOrigins ?? []).includes(${JSON.stringify(origin)}))`), false,
    '許可が得られなかったのに、サイトが保存候補の対象に入りました')
  assert.equal(await evaluate(popup, `!${register}.hidden`), true, '許可が得られなかった後に手動登録のボタンが消えました')
  const frontIsVault = () => evaluate(options, `chrome.windows.getLastFocused({populate:true}).then(win => {
    const tab = win.tabs.find(item => item.active)
    try { return new URL(tab.url).origin === ${JSON.stringify(vault.appOrigin)} } catch { return false }
  })`)
  assert.equal(await frontIsVault(), false, '押す前から金庫が前面にあり、この試験では確かめられません')
  await click(popup, register, '金庫を開くボタン')
  await retry(frontIsVault, '金庫のタブが前面に出ること')
})
