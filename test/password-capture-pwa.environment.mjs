import { randomUUID } from 'node:crypto'
import { resolve } from 'node:path'
import { createServer as tcpServer } from 'node:net'
import { DEFAULT_BROKER_URL } from '../extension/security.js'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openActionPopup, openTarget, retry, workspaceDirectory } from '../extension/e2e/harness.mjs'
import { captureTestBrowser } from '../extension/e2e/capture-test-site.mjs'
import { startLoopbackTestProxy } from '../extension/e2e/loopback-test-proxy.mjs'

export function waitFor(page, predicate, label) {
  return retry(() => evaluate(page, predicate), label, 90_000)
}
export function button(label, scope = 'document') {
  return `[...${scope}.querySelectorAll('button')].find(el => el.textContent.trim() === ${JSON.stringify(label)})`
}

export async function click(page, expression, label) {
  await waitFor(page, `Boolean((${expression}) && !(${expression}).disabled)`, label)
  await evaluate(page, `(${expression}).click()`)
}

export async function fill(page, selector, value) {
  const input = `document.querySelector(${JSON.stringify(selector)})`
  await waitFor(page, `Boolean(${input})`, '入力欄の表示')
  await evaluate(page, `(() => { const el = ${input}; el.focus(); el.select() })()`)
  await page.send('Input.insertText', { text: value })
}

export function credentials() {
  return { username: `user-${randomUUID()}@example.test`, password: randomUUID(), title: `試験項目-${randomUUID()}` }
}

export async function prepareVault(t, browser, clients, loginOrigin, saved, options = {}) {
  const port = options.port ?? await freePort()
  const appOrigin = `http://127.0.0.1:${port}`
  const viteOptions = {
    root: workspaceDirectory, logLevel: 'error',
    server: { host: '127.0.0.1', port, strictPort: true },
    optimizeDeps: { noDiscovery: true, include: [
      '@tauri-apps/api/core', '@tauri-apps/api/event', '@tauri-apps/plugin-process', '@tauri-apps/plugin-updater',
      'hash-wasm', 'kdbxweb', 'lucide-react', 'react', 'react-dom', 'react-dom/client',
    ] },
  }
  if (process.env.KV_E2E_VITE_CACHE_DIR) viteOptions.cacheDir = resolve(process.env.KV_E2E_VITE_CACHE_DIR)
  const server = await createServer(viteOptions)
  t.after(() => server.close())
  await server.listen()
  const optimizer = server.environments.client.depsOptimizer
  await optimizer?.scanProcessing
  await Promise.all(Object.values(optimizer?.metadata.optimized ?? {}).map(dependency => dependency.processing))

  const setup = await attach(await openTarget(browser.debugPort, appOrigin + '/'), clients)
  await waitFor(setup, `location.origin === ${JSON.stringify(appOrigin)} && document.readyState === 'complete'`, '準備ページの起動')
  await waitFor(setup, "document.contentType === 'text/html'", '準備ページがHTMLであること')
  // The disposable vault and its two keys are generated only for this isolated profile.
  // Transfer the synthetic file through the normal two-key form without writing a plaintext file to disk.
  const state = await evaluate(setup, `(async () => {
    const { generateKeyFile } = await import('/src/core/key-file.ts')
    const api = await import('/src/storage/vaultPersistence.ts')
    const pass = crypto.randomUUID(), key = await generateKeyFile()
    const vault = await api.createLocalVault(pass, key)
    vault.shared.dek.fill(0); vault.personal.dek.fill(0)
    return { pass, key }
  })()`)
  const page = await attach(await openTarget(browser.debugPort, appOrigin + '/'), clients, ['Page', 'Runtime'])
  async function unlock() {
    await fill(page, '.unlock-card input[type=password]', state.pass)
    await evaluate(page, `(() => {
      const input = document.querySelector('.unlock-card input[type=file]')
      const transfer = new DataTransfer()
      transfer.items.add(new File([${JSON.stringify(JSON.stringify(state.key))}], 'generated.kvkey', {type:'application/json'}))
      input.files = transfer.files
      input.dispatchEvent(new Event('change', { bubbles:true }))
    })()`)
    // The button is disabled while the app looks for a remembered key file, and a click then does nothing.
    await click(page, "document.querySelector('.unlock-card .keyfile-drop.has-file') && document.querySelector('.unlock-card button[type=submit]')", '鍵の選択と解錠ボタン')
    await waitFor(page, "Boolean(document.querySelector('.topbar'))", '二つの鍵での解錠')
  }
  await unlock()
  async function lock() {
    await click(page, button('ロック'), '金庫の施錠')
    await waitFor(page, "Boolean(document.querySelector('.unlock-card')) && !document.querySelector('.topbar')", '施錠画面')
  }
  return {
    page, appOrigin, lock, unlock,
    async saveGeneratedPersonalEntry() {
      return evaluate(setup, `(async () => {
        const api = await import('/src/storage/vaultPersistence.ts')
        const { entries, session } = await api.unlockLocalVault(${JSON.stringify(state.pass)}, ${JSON.stringify(state.key)})
        const entry = { id:'pr4-scoped-' + crypto.randomUUID(), parentId:null, kind:'login', title:'PR4 scoped write',
          description:'', environment:'cloud', ownerLabel:'', url:'https://example.test/login', fields:[
            { id:'user', label:'ID', purpose:'username', value:crypto.randomUUID(), sensitive:false, autofill:true },
            { id:'password', label:'パスワード', purpose:'password', value:crypto.randomUUID(), sensitive:true, autofill:true },
          ], tags:[], favorite:false, updatedAt:new Date().toISOString(), space:'personal' }
        const before = { personal:session.personal.revision, shared:session.shared.revision }
        try {
          const saved = await api.saveLocalVault([...entries, entry], session, undefined, undefined,
            { space:'personal', signal:new AbortController().signal, expectedRevision:session.personal.revision })
          const check = await api.unlockLocalVault(${JSON.stringify(state.pass)}, ${JSON.stringify(state.key)})
          try {
            const persisted = check.entries.find(item => item.id === entry.id)
            return { before, after:{personal:check.session.personal.revision, shared:check.session.shared.revision},
              verifiedAfterReunlock:Boolean(persisted && persisted.title === entry.title &&
                persisted.space === 'personal' &&
                persisted.fields.some(field => field.purpose === 'username' && field.value === entry.fields[0].value) &&
                persisted.fields.some(field => field.purpose === 'password' && field.value === entry.fields[1].value)) }
          } finally { check.session.shared.dek.fill(0); check.session.personal.dek.fill(0) }
        } finally { session.shared.dek.fill(0); session.personal.dek.fill(0) }
      })()`)
    },
    async abortAfterGeneratedPersonalEntry() {
      return evaluate(setup, `(async () => {
        const api = await import('/src/storage/vaultPersistence.ts')
        const { entries, session } = await api.unlockLocalVault(${JSON.stringify(state.pass)}, ${JSON.stringify(state.key)})
        const entry = { id:'pr4-committed-' + crypto.randomUUID(), parentId:null, kind:'login', title:'PR4 committed write',
          description:'', environment:'cloud', ownerLabel:'', url:'https://example.test/committed', fields:[],
          tags:[], favorite:false, updatedAt:new Date().toISOString(), space:'personal' }
        const controller = new AbortController()
        let outcome = 'resolved'
        try {
          await api.saveLocalVault([...entries, entry], session, undefined, undefined,
            { space:'personal', signal:controller.signal, expectedRevision:session.personal.revision })
          controller.abort()
        } catch (error) { outcome = error.name }
        finally { session.shared.dek.fill(0); session.personal.dek.fill(0) }
        const check = await api.unlockLocalVault(${JSON.stringify(state.pass)}, ${JSON.stringify(state.key)})
        try {
          return { outcome, abortAfterCommit:controller.signal.aborted,
            verifiedAfterReunlock:check.entries.some(item => item.id === entry.id && item.title === entry.title) }
        } finally { check.session.shared.dek.fill(0); check.session.personal.dek.fill(0) }
      })()`)
    },
    async abortGeneratedPersonalEntry() {
      return evaluate(setup, `(async () => {
        const api = await import('/src/storage/vaultPersistence.ts')
        const { entries, session } = await api.unlockLocalVault(${JSON.stringify(state.pass)}, ${JSON.stringify(state.key)})
        const entry = { id:'pr4-aborted-' + crypto.randomUUID(), parentId:null, kind:'login', title:'PR4 aborted write',
          description:'', environment:'cloud', ownerLabel:'', url:'https://example.test/aborted', fields:[],
          tags:[], favorite:false, updatedAt:new Date().toISOString(), space:'personal' }
        const controller = new AbortController()
        const originalGet = IDBObjectStore.prototype.get
        let injected = false
        IDBObjectStore.prototype.get = function(...args) {
          const request = Reflect.apply(originalGet, this, args)
          if (!injected && this.name === 'envelopes' && this.transaction.mode === 'readwrite') {
            injected = true
            request.addEventListener('success', () => queueMicrotask(() => controller.abort()), { once:true })
          }
          return request
        }
        let outcome = 'resolved'
        const before = { personal:session.personal.revision, shared:session.shared.revision }
        try {
          await api.saveLocalVault([...entries, entry], session, undefined, undefined,
            { space:'personal', signal:controller.signal, expectedRevision:session.personal.revision })
        } catch (error) { outcome = error.name }
        finally { IDBObjectStore.prototype.get = originalGet; session.shared.dek.fill(0); session.personal.dek.fill(0) }
        const check = await api.unlockLocalVault(${JSON.stringify(state.pass)}, ${JSON.stringify(state.key)})
        try {
          return { outcome, injected, before, after:{personal:check.session.personal.revision, shared:check.session.shared.revision},
            present:check.entries.some(item => item.title === 'PR4 aborted write') }
        } finally { check.session.shared.dek.fill(0); check.session.personal.dek.fill(0) }
      })()`)
    },
    async lockAndUnlock() {
      await lock()
      await unlock()
    },
    async manualSave() {
      await click(page, button('個人の金庫', "document.querySelector('.space-switch')"), '個人スペース')
      await click(page, button('最初の項目を登録', "document.querySelector('.list-pane')"), '手動登録画面')
      await fill(page, '.entry-dialog input[required]', saved.title)
      await fill(page, '.entry-dialog input[type=url]', loginOrigin)
      await fill(page, '.entry-dialog .form-grid input[autocomplete=off]', saved.username)
      await fill(page, '.entry-dialog input[type=password]', saved.password)
      await click(page, button('登録する'), '登録の確定')
      await waitFor(page, `!document.querySelector('.entry-dialog') && [...document.querySelectorAll('.entry-name')].some(el => el.textContent === ${JSON.stringify(saved.title)})`, '登録項目の表示')
    },
    async disk() {
      return evaluate(setup, `(async () => {
        const {unlockLocalVault} = await import('/src/storage/vaultPersistence.ts')
        const {entries, session} = await unlockLocalVault(${JSON.stringify(state.pass)}, ${JSON.stringify(state.key)})
        const logins = entries.filter(row => row.kind === 'login' && new URL(row.url).origin === ${JSON.stringify(loginOrigin)})
        const correct = logins.some(row => row.title === ${JSON.stringify(saved.title)} && row.space === 'personal' &&
          row.fields.some(field => field.purpose === 'username' && field.value === ${JSON.stringify(saved.username)}) &&
          row.fields.some(field => field.purpose === 'password' && field.value === ${JSON.stringify(saved.password)}))
        session.shared.dek.fill(0); session.personal.dek.fill(0)
        // The personal revision also moves when the app writes its activity log (about 1.5 s after an
        // unlock or other noted action), so item counts and an id/updatedAt list say what changed.
        const items = entries.map(row => row.space + ':' + row.id + ':' + row.updatedAt).sort().join('|')
        const personalItems = entries.filter(row => row.space === 'personal').length
        const sharedItems = entries.filter(row => row.space === 'shared').length
        return {shared:session.shared.revision, personal:session.personal.revision, personalItems, sharedItems, items,
          atOrigin:logins.length, matchesSavedLogin:correct}
      })()`)
    },
  }
}

// What the vault holds, without the personal revision: the app writes its activity log into the personal
// document about 1.5 s after an unlock or another noted action (src/App.tsx), which moves that revision
// whenever the write lands between two reads. password-capture-pwa.node-test.mjs keeps its own copy because
// it must set environment variables before this module loads.
export const vaultContents = disk => ({ items: disk.items, shared: disk.shared, atOrigin: disk.atOrigin, matchesSavedLogin: disk.matchesSavedLogin })

export async function startLocalVault(t) {
  const clients = []
  const browser = await launchChromium({ executable: captureTestBrowser(), clients, headless: true,
    withExtension: false, profilePrefix: 'kv-local-pwa-' })
  t.after(async () => { for (const client of clients) client.close(); await browser.shutdown() })
  return prepareVault(t, browser, clients, 'https://example.test', credentials())
}

export async function listen(server, port = 0) {
  await new Promise((resolve, reject) => server.once('error', reject).listen(port, '127.0.0.1', resolve))
}

export async function reserveBrokerPort(t) {
  const guard = tcpServer(socket => socket.destroy())
  try {
    await listen(guard, Number(new URL(DEFAULT_BROKER_URL).port))
  } catch (err) {
    if (err.code !== 'EADDRINUSE') throw err
    t.skip('既存のbrokerが7341番を使用しています。実拡張を起動するにはこのポートが空いた隔離環境が必要です。')
    return null
  }
  t.after(() => new Promise(resolve => guard.close(resolve)))
  return true
}

/** Everything before the connect button is pressed: the app origin is saved and the dialog holds the extension ID. */
export async function openExtensionDialog(browser, vault, clients) {
  const { page } = vault
  const options = await attach(await openTarget(browser.debugPort, `chrome-extension://${browser.extensionId}/options.html`), clients)
  await waitFor(options, "Boolean(document.querySelector('#desktop-status')?.textContent)", '拡張の設定読込')
  await fill(options, '#app-origin', vault.appOrigin)
  await click(options, "document.querySelector('#save')", '接続元の登録')
  await waitFor(options, "document.querySelector('#message').textContent.startsWith('保存しました')", '設定の保存')
  await click(page, button('自動入力と鍵'), '自動入力と鍵の一覧')
  await click(page, button('ブラウザ自動入力'), '拡張連携画面')
  await fill(page, '.extension-dialog input', browser.extensionId)
  return options
}

export async function connectVault(browser, vault, clients) {
  const { page } = vault
  const options = await openExtensionDialog(browser, vault, clients)
  await click(page, button('接続する'), '拡張への接続')
  await waitFor(page, "Boolean(document.querySelector('.extension-dialog .form-success'))", '拡張への接続確認')
  await click(page, button('閉じる', "document.querySelector('.extension-dialog')"), '接続画面を閉じる')
  await waitFor(options, "chrome.storage.session.get('passwordCaptureSession').then(s => s.passwordCaptureSession?.expiresAt > Date.now())", '実PWAの候補鍵を拡張へ登録')
  return options
}

export async function checkLocalExtension(t, { connect = connectVault } = {}) {
  const port = await freePort()
  const proxy = await startLoopbackTestProxy([port])
  t.after(() => proxy.close())
  const clients = []
  const browser = await launchChromium({ executable: captureTestBrowser(), clients, headless: true,
    profilePrefix: 'kv-local-pwa-extension-', loopbackProxy: proxy.url })
  t.after(async () => { for (const client of clients) client.close(); await browser.shutdown() })
  const vault = await prepareVault(t, browser, clients, 'https://example.test', credentials(), { port })
  const options = await connect(browser, vault, clients)
  if (connect !== connectVault) return { options, page: vault.page }
  await vault.page.send('Page.bringToFront')
  const popup = await attach(await openActionPopup(browser.worker, browser.debugPort, browser.extensionId), clients)
  await waitFor(popup, "document.querySelector('#password-capture-toggle')?.disabled === true && document.querySelector('#password-capture-status')?.textContent.includes('HTTPSのサイトを開いてください')", 'HTTPページでの捕捉の拒否')
  return { options, page: vault.page, extensionId: browser.extensionId,
    openSibling: async () => attach(await openTarget(browser.debugPort, vault.appOrigin + '/'), clients) }
}
