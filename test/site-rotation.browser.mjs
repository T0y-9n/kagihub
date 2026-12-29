import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer } from 'node:https'
import { createServer as createHttpServer } from 'node:http'
import { cp, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { build } from 'vite'
import test from 'node:test'
import { captureTestSite, openTestSite } from '../extension/e2e/capture-test-site.mjs'
import { attach, closeTarget, evaluate, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'
import { startLoopbackTestProxy } from '../extension/e2e/loopback-test-proxy.mjs'

test('試験用HTTPSサイトのIDとパスワードを変更し、通常送信と新しい値でのログインを確認する', async t => {
  const site = await captureTestSite()
  assert.equal(site.protocol, 'https', '試験専用の信頼済みHTTPS証明書を指定してください。')
  const account = { username: randomUUID(), password: randomUUID() }
  let changeCount = 0, loginCount = 0
  const server = createServer(site.tls, async (req, res) => {
    res.setHeader('Cache-Control', 'no-store')
    res.setHeader('Content-Type', 'text/html; charset=utf-8')
    const path = new URL(req.url, 'https://fixture.invalid').pathname
    if (req.method === 'POST') {
      let body = ''
      for await (const part of req) body += part
      const data = new URLSearchParams(body)
      const accepted = path === '/login' ? data.get('username') === account.username && data.get('password') === account.password :
        path === '/password' ? data.get('old') === account.password && data.get('next') && data.get('next') === data.get('repeat') :
        path === '/username' && data.get('next')
      if (accepted && path === '/login') loginCount++
      else if (accepted) { account[path.slice(1)] = data.get('next'); changeCount++ }
      res.statusCode = accepted ? 200 : 403
      res.end('<title>' + (accepted ? 'accepted' : 'rejected') + '</title>')
      return
    }
    const fields = path === '/password' ? '<input type=password autocomplete=current-password name=old><input type=password autocomplete=new-password name=next><input type=password autocomplete=new-password name=repeat>' :
      path === '/username' ? '<input autocomplete=username name=next>' :
      '<input autocomplete=username name=username><input type=password autocomplete=current-password name=password>'
    res.end('<title>rotation site</title><form method=post>' + fields + '<button>送信</button></form>')
  })
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve))
  t.after(() => { server.closeAllConnections(); return new Promise(resolve => server.close(resolve)) })
  const origin = 'https://' + site.host + ':' + server.address().port
  const bundle = await build({
    configFile: false,
    logLevel: 'silent',
    define: { 'process.env.NODE_ENV': JSON.stringify('production') },
    build: {
      write: false,
      minify: false,
      lib: { entry: fileURLToPath(new URL('./site-rotation-trial.ts', import.meta.url)), formats: ['es'] },
    },
  })
  const code = (Array.isArray(bundle) ? bundle[0] : bundle).output.find(file => file.type === 'chunk' && file.isEntry).code
  const app = createHttpServer((req, res) => {
    res.setHeader('Cache-Control', 'no-store')
    if (req.url === '/trial.js') { res.setHeader('Content-Type','text/javascript'); res.end(code); return }
    res.setHeader('Content-Type', 'text/html')
    res.end('<script type=module>import { startTrial } from "/trial.js"; globalThis.startTrial = startTrial</script>')
  })
  await new Promise((resolve, reject) => app.once('error', reject).listen(0, '127.0.0.1', resolve))
  t.after(() => { app.closeAllConnections(); return new Promise(resolve => app.close(resolve)) })
  const appOrigin = 'http://127.0.0.1:' + app.address().port
  // Install the unchanged product scripts in a fresh profile with a host permission for this trial site.
  // This test exercises delivery after consent. The product's browser permission prompt is a separate check.
  const extensionPath = await mkdtemp(join(tmpdir(), 'kv-pr9-unpacked-'))
  t.after(() => rm(extensionPath, { recursive: true, force: true }))
  await cp(fileURLToPath(new URL('../extension/', import.meta.url)), extensionPath, { recursive: true })
  const manifestFile = join(extensionPath, 'manifest.json'), manifest = JSON.parse(await readFile(manifestFile, 'utf8'))
  manifest.host_permissions.push('https://' + site.host + '/*')
  await writeFile(manifestFile, JSON.stringify(manifest))
  const proxy = await startLoopbackTestProxy([server.address().port, app.address().port],
    ['localhost', '127.0.0.1'].includes(site.host) ? {} : { mappedHost: site.host })
  t.after(() => proxy.close())
  const clients = []
  const browser = await launchChromium({ clients, profilePrefix: 'kv-pr9-site-', extensionPath, headless: true,
    loopbackProxy: proxy.url, certificateSpkiPins: [site.tls.spkiPin] })
  t.after(async () => { for (const client of clients) client.close(); await browser.shutdown() })
  await retry(() => evaluate(browser.worker, 'Boolean(globalThis.chrome?.storage?.local)'), '拡張機能の初期化')
  await evaluate(browser.worker, 'chrome.storage.local.set({ keyVaultSettings: { appOrigin: ' + JSON.stringify(appOrigin) + ', aiBrokerEnabled: false } })')
  const pwa = await attach(await openTarget(browser.debugPort, appOrigin), clients)
  await retry(() => evaluate(pwa, 'typeof startTrial === "function"'), 'PWA試験モジュールの起動')
  await evaluate(pwa, 'startTrial(...' + JSON.stringify([browser.extensionId, origin, account.username, account.password]) + ').then(result => { window.trial = result; return true })')
  for (const [purpose, other] of [['username', 'password'], ['password', 'username']]) {
    await evaluate(pwa, 'trial.stage(' + JSON.stringify(purpose) + ')')
    const { page, target } = await openTestSite(browser, origin + '/' + purpose, clients, '試験サイトの変更画面', site.tls.spkiPin)
    const prepare = mode => evaluate(pwa, 'trial.prepare(' + JSON.stringify(mode) + ')')
    const fill = mode => evaluate(pwa, 'trial.fill(' + JSON.stringify(mode) + ')')
    await prepare('change')
    assert.equal(await evaluate(pwa, 'trial.reopen()'), true)
    assert.equal(await fill('change'), false, '施錠前の一回券')
    await prepare('change')
    await page.send('Page.navigate', { url: origin + '/' + purpose + '?review=again' })
    await retry(() => evaluate(page, 'location.search === "?review=again" && document.readyState === "complete"'), '新しい文書の読み込み')
    assert.equal(await fill('change'), false, '再読込前の文書の一回券')
    await prepare('login')
    assert.equal(await fill('login'), false, '変更フォームをログイン確認に数えない')
    await prepare('change')
    const changesBefore = changeCount
    assert.equal(await fill('change'), true)
    assert.equal(await fill('change'), false, '配送済みの一回券')
    assert.equal(changeCount, changesBefore)
    const submit = page => evaluate(page, 'document.querySelector("button").click(); true')
    if (purpose === 'password') {
      // The vault's current password goes into the site's "current password" box with the new one.
      assert.equal(await evaluate(page, 'document.querySelector("[name=old]").value === ' + JSON.stringify(account.password)), true, '今のパスワードの欄に金庫の値')
      // Cleared by hand, the site refuses the change and the app must restore the candidate.
      await evaluate(page, 'document.querySelector("[name=old]").value = ""; true')
      await submit(page)
      await retry(() => evaluate(page, 'document.title === "rejected"'), '旧パスワードのない変更を拒否')
      assert.equal(changeCount, changesBefore)
      assert.equal(await evaluate(pwa, 'trial.reopen()'), true, '拒否後も候補と現在値を復元')
      await page.send('Page.navigate', { url: origin + '/password' })
      await retry(() => evaluate(page, 'document.title === "rotation site"'), '変更フォームを開き直す')
      await prepare('change')
      assert.equal(await fill('change'), true)
      assert.equal(await evaluate(page, 'document.querySelector("[name=old]").value === ' + JSON.stringify(account.password)), true, '開き直しても今の欄に金庫の値')
    }
    await submit(page)
    await retry(() => evaluate(page, 'document.title === "accepted"'), '変更が受理されませんでした')
    await closeTarget(browser.debugPort, target.id)
    const { page: login, target: loginTarget } = await openTestSite(browser, origin + '/login', clients, '試験サイトのログイン画面', site.tls.spkiPin)
    await evaluate(login, 'document.querySelector("[name=' + other + ']").value = ' + JSON.stringify(account[other]) + '; true')
    await prepare('login')
    assert.equal(await fill('login'), true)
    const loginsBefore = loginCount
    await submit(login)
    await retry(() => evaluate(login, 'document.title === "accepted"'), '新しい値でログインできませんでした')
    assert.equal(loginCount, loginsBefore + 1)
    assert.equal(await evaluate(pwa, 'trial.promote()'), true)
    await closeTarget(browser.debugPort, loginTarget.id)
  }
  assert.equal(changeCount, 2)
  assert.equal(loginCount, 2)
})
