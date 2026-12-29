import assert from 'node:assert/strict'
import { createServer } from 'node:https'
import { cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { assertDefaultBrokerBlocked, attach, ensureTargetClosed, evaluate, freePort, openActionPopup, popupUrl, pressEnter, retry, targets, typeText } from '../extension/e2e/harness.mjs'
import { captureTestBrowser, captureTestSite, launchCaptureBrowser, openTestSite } from '../extension/e2e/capture-test-site.mjs'
import { startLoopbackTestProxy } from '../extension/e2e/loopback-test-proxy.mjs'
import { button, click, connectVault, credentials, fill, listen, prepareVault, waitFor } from './password-capture-pwa.environment.mjs'

async function toggleSite(browser, form, clients, enabled) {
  await form.send('Page.bringToFront')
  const target = await openActionPopup(browser.worker, browser.debugPort, browser.extensionId)
  const popup = await attach(target, clients)
  const label = enabled ? 'このサイトを許可' : 'このサイトの確認を停止'
  const desired = enabled ? 'このサイトの確認を停止' : 'このサイトを許可'
  const control = "document.querySelector('#password-capture-toggle')"
  try {
    await waitFor(popup, `${control} && !${control}.disabled`, 'サイトの許可ボタン')
  } catch (error) {
    const expectedOrigin = await evaluate(form, 'location.origin')
    const state = await evaluate(popup, `chrome.tabs.query({active:true,currentWindow:true}).then(tabs => ({
      popupLoaded:document.readyState === 'complete',
      extensionPopup:location.protocol === 'chrome-extension:' && location.pathname === '/popup.html',
      activeTabOriginMatches:tabs.some(tab => { try { return new URL(tab.url).origin === ${JSON.stringify(expectedOrigin)} } catch { return false } }),
      hasConsentToggle:Boolean(document.querySelector('#password-capture-toggle')),
      consentToggleEnabled:document.querySelector('#password-capture-toggle')?.disabled === false
    }))`).catch(() => ({diagnosticAvailable:false}))
    throw new Error(`サイト許可ポップアップの実状態を確認できませんでした: ${JSON.stringify(state)}`, { cause: error })
  }
  if (await evaluate(popup, `${control}.textContent === ${JSON.stringify(desired)}`)) {
    await ensureTargetClosed(browser.debugPort, target.id)
    return
  }
  await waitFor(popup, `${control}.textContent === ${JSON.stringify(label)}`, 'サイト許可ボタンの状態')
  const point = await evaluate(popup, `(() => {
    const el = ${control}; el.scrollIntoView()
    const r = el.getBoundingClientRect(); return { x:r.x+r.width/2, y:r.y+r.height/2 }
  })()`)
  for (const type of ['mousePressed', 'mouseReleased']) {
    await popup.send('Input.dispatchMouseEvent', { type, ...point, button: 'left', clickCount: 1 })
  }
  const result = enabled ? 'このサイトの確認を停止' : 'このサイトを許可'
  await waitFor(popup, `${control}?.textContent === ${JSON.stringify(result)}`, '試験サイトの許可変更')
  await ensureTargetClosed(browser.debugPort, target.id)
}

// A test cannot answer Chrome's permission dialog, and a popup opened over CDP gets no activeTab, so
// headless runs load a copy of the extension that already holds site access to the test host. The
// consent itself is still given by pressing the product's popup button.
export async function extensionWithTestHostAccess(t, tls) {
  const extensionPath = await mkdtemp(join(tmpdir(), 'kv-pr4-pwa-unpacked-'))
  t.after(() => rm(extensionPath, { recursive: true, force: true }))
  await cp(fileURLToPath(new URL('../extension/', import.meta.url)), extensionPath, { recursive: true })
  const manifestFile = join(extensionPath, 'manifest.json'), manifest = JSON.parse(await readFile(manifestFile, 'utf8'))
  manifest.host_permissions.push(`https://${tls.host}/*`)
  await writeFile(manifestFile, JSON.stringify(manifest))
  return extensionPath
}

export async function startCaptureAcceptance(t, tls, { secondVault = false, extensionPath } = {}) {
  assert.equal(tls.protocol, 'https')
  const appPort = await freePort()
  const formPort = await freePort()
  const otherPort = secondVault ? await freePort() : undefined
  const proxy = await startLoopbackTestProxy(otherPort ? [appPort, formPort, otherPort] : [appPort, formPort],
    ['localhost', '127.0.0.1'].includes(tls.host) ? {} : { mappedHost: tls.host })
  t.after(() => proxy.close())

  const logins = { discard: credentials(), revoke: credentials(), save: credentials() }
  let submitted = 0, expected
  const formServer = createServer(tls.tls, async (req, res) => {
    res.setHeader('Cache-Control', 'no-store')
    res.setHeader('Content-Type', 'text/html; charset=utf-8')
    if (req.method === 'GET' && req.url === '/login') {
      res.end('<!doctype html><title>試験用ログイン</title><form action="/login" method="post"><label>ID<input name="account" autocomplete="username"></label><label>パスワード<input name="password" type="password" autocomplete="current-password"></label><button>ログイン</button></form>')
    } else if (req.method === 'POST' && req.url === '/login') {
      let body = ''
      for await (const chunk of req) {
        body += chunk.toString()
        if (body.length > 4096) { res.writeHead(413).end(); return }
      }
      const values = new URLSearchParams(body)
      if (!expected || values.get('account') !== expected.username || values.get('password') !== expected.password) {
        res.writeHead(403).end(); return
      }
      submitted++
      expected = undefined
      res.end('<!doctype html><title>試験サイトの認証完了</title><p>認証しました</p>')
    } else {
      res.writeHead(404).end()
    }
  })
  await listen(formServer, formPort)
  t.after(() => new Promise(resolve => formServer.close(resolve)))
  const origin = `https://${tls.host}:${formServer.address().port}`
  const loginUrl = origin + '/login'
  const clients = []
  let browser
  browser = await launchCaptureBrowser(tls, loginUrl, { executable: captureTestBrowser(), clients,
    headless: process.env.KV_E2E_INTERACTIVE !== '1', visible: process.env.KV_E2E_INTERACTIVE === '1',
    profilePrefix: 'kv-real-pwa-capture-', loopbackProxy: proxy, extensionPath })
  t.after(async () => { for (const client of clients) client.close(); await browser.shutdown() })
  await assertDefaultBrokerBlocked(browser.debugPort, proxy)
  const vault = await prepareVault(t, browser, clients, origin, logins.save, { port: appPort })
  const otherVault = otherPort ? await prepareVault(t, browser, clients, origin, credentials(), { port: otherPort }) : null
  assert.notEqual(vault.appOrigin, origin)
  const { page } = vault
  let options
  const { page: form } = await openTestSite(browser, loginUrl, clients, '試験用HTTPSログイン', tls.tls.spkiPin)
  let consented = false, extensionWorld
  form.on('Runtime.executionContextsCleared', () => { extensionWorld = undefined })
  form.on('Runtime.executionContextCreated', ({ context }) => {
    if (context.auxData?.type === 'isolated' && context.origin === `chrome-extension://${browser.extensionId}`) extensionWorld = context.id
  })
  // The page script asks the extension for the consent when a page starts, and a form sent before the answer is
  // not captured. A person types slower than that; CDP does not. Asking again after it shows it was answered.
  async function captureReady() {
    if (!extensionWorld) return false
    const { result } = await form.send('Runtime.evaluate', { contextId: extensionWorld, awaitPromise: true, returnByValue: true,
      expression: "chrome.runtime.sendMessage({type:'KV_PASSWORD_CAPTURE_CONSENT_STATUS'}).then(answer => answer?.ok === true && answer.enabled === true)" })
    return result?.value === true
  }
  const dialog = "document.querySelector('[aria-labelledby=capture-review-heading]')"
  const submit = button('この場所に保存', dialog)
  let reviewed
  return {
    ...vault, origin, extensionId: browser.extensionId, otherVault,
    get options() { return options },
    async connectVault() {
      options = await connectVault(browser, vault, clients)
    },
    async connectOtherVault() {
      options = await connectVault(browser, otherVault, clients)
    },
    async requestSitePermissionInteractively() {
      if (process.env.KV_E2E_INTERACTIVE !== '1') throw new Error('対話式のサイト許可はKV_E2E_INTERACTIVE=1の試験でのみ使用できます。')
      await form.send('Page.bringToFront')
      process.stdout.write(`[利用者操作待ち] Chromeの試験窓で ${origin} を表示しました。拡張機能メニューから鍵ハブを開き、「このサイトを許可」を選んで、Chromeの権限確認で許可してください。IDとパスワードはまだ送信していません。\n`)
      const target = await retry(async () => (await targets(browser.debugPort)).find(item => item.url === popupUrl(browser.extensionId)), '鍵ハブ拡張ポップアップが開くまで待機')
      const popup = await attach(target, clients, ['Page', 'Runtime'])
      await waitFor(popup, `document.querySelector('#password-capture-toggle')?.textContent === 'このサイトの確認を停止' && !document.querySelector('#password-capture-toggle').disabled`, 'サイト許可とChromeの権限確認')
      await popup.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 })
      await popup.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 })
      await retry(async () => !(await targets(browser.debugPort)).some(item => item.id === target.id), '試験用ポップアップを閉じる')
    },
    async setSiteConsent(enabled) {
      if (enabled && process.env.KV_E2E_INTERACTIVE === '1' && options &&
          !await evaluate(options, `chrome.permissions.contains({origins:[${JSON.stringify(`${origin}/*`)}]})`)) {
        await this.requestSitePermissionInteractively()
        consented = true
        return
      }
      await toggleSite(browser, form, clients, enabled)
      consented = enabled
    },
    async submitLogin(action) {
      const login = logins[action]
      expected = login
      const count = submitted
      await form.send('Page.bringToFront')
      const navigation = await form.send('Page.navigate', { url: loginUrl })
      assert.equal(navigation.errorText, undefined)
      await waitFor(form, "Boolean(document.querySelector('form input[name=account]'))", '入力フォーム')
      if (consented) await retry(captureReady, '拡張がこのサイトの許可を読み終える')
      await evaluate(form, "document.querySelector('[name=account]').focus()")
      await typeText(form, login.username)
      await evaluate(form, "document.querySelector('[name=password]').focus()")
      await typeText(form, login.password)
      await pressEnter(form)
      await waitFor(form, "document.title === '試験サイトの認証完了'", '試験サイトでの認証')
      assert.equal(submitted, count + 1)
    },
    async submitAndReview(action) {
      await this.submitLogin(action)
      // The extension drops a candidate whose tab is no longer in front when it arrives, so keep the tab until it is held.
      await this.expectPending(1)
      await this.reviewFirst(action, 1)
    },
    async reviewFirst(action, count) {
      reviewed = logins[action]
      await page.send('Page.bringToFront')
      const siteButton = `[...document.querySelectorAll('[aria-labelledby=capture-sites] button')].find(el => el.textContent.startsWith(${JSON.stringify(origin + '（')}))`
      // After a discard the inbox stays open and lists the next candidate; otherwise it opens from its count.
      await waitFor(page, `Boolean(${siteButton}) || Boolean(${button('保存候補を確認（' + count + '件）')})`, '実PWAの保存候補')
      if (!await evaluate(page, `Boolean(${siteButton})`)) await click(page, button('保存候補を確認（' + count + '件）'), '実PWAの保存候補')
      await click(page, siteButton, '送信元の候補を選択')
      await waitFor(page, `Boolean(${dialog})`, '保存確認画面')
      assert.equal(await evaluate(page, `(() => {
        const el = ${dialog}
        return el.querySelector('strong').textContent === ${JSON.stringify(origin)} && Boolean(el.querySelector('bdi')?.textContent) &&
          !el.innerHTML.includes(${JSON.stringify(reviewed.password)}) && !el.innerHTML.includes(${JSON.stringify(reviewed.username)})
      })()`), true, '確認画面の送信元、IDの確認表示、秘密値の非表示')
    },
    async chooseDestination() {
      await fill(page, '[aria-labelledby=capture-review-heading] input:not([type=checkbox])', reviewed.title)
      await evaluate(page, `(() => {
        const [space] = ${dialog}.querySelectorAll('select')
        space.value = 'personal'; space.dispatchEvent(new Event('change', {bubbles:true}))
      })()`)
      await waitFor(page, `!${dialog}.querySelectorAll('select')[1].disabled`, '保存先の選択')
      await evaluate(page, `(() => {
        const folder = ${dialog}.querySelectorAll('select')[1]
        folder.value = '/'; folder.dispatchEvent(new Event('change', {bubbles:true}))
      })()`)
      assert.equal(await evaluate(page, `(${submit}).disabled`), true)
      await click(page, `${dialog}.querySelector('input[type=checkbox]')`, '試験サイトでの認証を確認')
      await waitFor(page, `!(${submit}).disabled`, '保存の確定操作')
    },
    async discard() {
      await click(page, button('候補を破棄', dialog), '保存候補の破棄')
      await waitFor(page, `!${dialog}`, '候補の破棄完了')
    },
    async expectPending(number) {
      // Only a count leaves the real extension. No test code writes extension state.
      await retry(() => evaluate(options, `chrome.storage.session.get(['passwordCaptureQueue','passwordCaptureLockedQueue']).then(s =>
        [...(s.passwordCaptureQueue ?? []), ...(s.passwordCaptureLockedQueue ?? [])].filter(x => x.origin === ${JSON.stringify(origin)}).length === ${number})`),
      '拡張の一時候補の件数')
    },
    async expectRevokedSaveRejected() {
      // Click while the stale review is still mounted, or observe that the product already withdrew it.
      await evaluate(page, `(() => {
        const el = ${dialog}; if (el) [...el.querySelectorAll('button')].find(x => x.textContent.trim() === 'この場所に保存')?.click()
      })()`)
      await waitFor(page, `!${dialog}`, '許可取消後の保存確認を終了')
      await waitFor(page, "/保存できません|確認できなくなりました|失効|保存していません/.test(document.querySelector('.notice-toast')?.textContent ?? '')", '許可取消後の未保存の案内')
      assert.equal(await evaluate(page, "document.querySelector('.notice-toast')?.textContent.includes('端末内の金庫に保存しました')"), false)
    },
    async save() {
      await click(page, submit, '保存確定')
      await waitFor(page, "document.querySelector('.notice-toast')?.textContent === '端末内の金庫に保存しました。'", '保存完了の案内')
    },
  }
}

// Submit through a consented site after locking the disposable vault. Only a public candidate ID leaves the browser.
export async function startLockedCapture(t, options) {
  const tls = await captureTestSite()
  if (tls.protocol !== 'https') {
    t.skip('通常のHTTPS送信にはブラウザーが信頼する試験専用の証明書と鍵が必要です。')
    return
  }
  // A popup opened over CDP gets no activeTab, so setSiteConsent needs the test host permission
  // (same cause and fix as password-capture-expiry, 2026-12-04).
  const run = await startCaptureAcceptance(t, tls, { ...options, extensionPath: options?.extensionPath ?? await extensionWithTestHostAccess(t, tls) })
  await run.connectVault()
  await run.setSiteConsent(true)
  await run.lock()
  await waitFor(run.options, "chrome.storage.session.get(['unlockedVaultSession','passwordCaptureSession']).then(s => !s.unlockedVaultSession && !s.passwordCaptureSession)", '施錠に伴う拡張の同期')
  await run.submitLogin('save')
  const lockedId = await waitFor(run.options, `chrome.storage.session.get(['passwordCaptureLockedQueue','passwordCaptureQueue']).then(s => {
    const rows = s.passwordCaptureLockedQueue ?? []
    return rows.length === 1 && rows[0].origin === ${JSON.stringify(run.origin)} && !(s.passwordCaptureQueue?.length) && rows[0].id
  })`, '施錠中に送信した候補一件')
  assert.match(lockedId, /^[0-9a-f-]{36}$/u)
  const status = await evaluate(run.options, "chrome.runtime.sendMessage({type:'KV_STATUS'}).then(s => s.unlocked)")
  assert.equal(status, false)
  await run.expectPending(1)
  return { run, lockedId }
}
