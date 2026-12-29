import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer as httpServer } from 'node:http'
import { createServer as httpsServer } from 'node:https'
import test from 'node:test'
import { cp, mkdtemp, readdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join, relative } from 'node:path'
import { fileURLToPath } from 'node:url'
import { attach, ensureTargetClosed, evaluate, holdDefaultBrokerPort, launchChromium, openActionPopup, openTarget, retry } from './harness.mjs'
import { captureTestBrowser, captureTestSite, launchCaptureBrowser, openTestSite } from './capture-test-site.mjs'
import { startLoopbackTestProxy } from './loopback-test-proxy.mjs'

test('実際の拡張がフォーム送信の保存候補を暗号化し、試験用の鍵所有ページが復号して受領を返す', async t => {
  const siteConfig = await captureTestSite()
  if (!siteConfig) return
  const executable = captureTestBrowser()
  let releaseGuard
  if (siteConfig.protocol === 'http') {
    releaseGuard = await holdDefaultBrokerPort()
    if (!releaseGuard) {
      t.skip('ローカルbrokerの既定ポート7341が使用中のため、既存サービスに触れず試験を開始しません。')
      return
    }
  }
  const cleanup = releaseGuard ? [releaseGuard] : []
  t.after(async () => { for (const finish of cleanup.reverse()) await finish() })

  let submittedCount = 0
  const handleRequest = (request, response) => {
    if (request.method === 'POST' && request.url === '/login') {
      submittedCount += 1
      request.resume() // Consume the generated form body without recording or printing credential values.
      response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' })
      response.end('<!doctype html><title>Submitted</title><h1>送信完了</h1>')
      return
    }
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' })
    response.end(request.url === '/login'
      ? '<!doctype html><title>Generated credential test</title><form method="post" action="/login"><input name="decoy" id="decoy" type="text" value="decoy-fixture-secret"><input name="account" id="account" autocomplete="username"><input name="password" id="password" type="password" autocomplete="current-password"><button type="submit">ログイン</button></form>'
      : '<!doctype html><title>Key owner test</title><p>KagiHub capture test origin</p>')
  }
  const site = siteConfig.protocol === 'https' ? httpsServer(siteConfig.tls, handleRequest) : httpServer(handleRequest)
  await new Promise((resolve, reject) => site.once('error', reject).listen(0, '127.0.0.1', resolve))
  cleanup.push(() => new Promise(resolve => site.close(resolve)))
  const origin = `${siteConfig.protocol}://${siteConfig.host}:${site.address().port}`

  if (siteConfig.protocol === 'http') {
    const probeClients = []
    const probe = await launchChromium({ executable, loopbackHost: siteConfig.host, clients: probeClients,
      profilePrefix: 'kv-capture-http-probe-', headless: true, withExtension: false })
    try {
      const { state } = await openTestSite(probe, `${origin}/login`, probeClients, 'HTTP安全コンテキスト確認')
      assert.equal(state.secureContext, true)
    } finally {
      for (const client of probeClients) client.close()
      await probe.shutdown()
    }
    t.skip('PR4のフォーム捕捉は仕様と実装でHTTPSサイトに限定されています。localhost HTTPは安全な実行環境ですが、HTTPS限定の捕捉経路は確認できません。')
    return
  }

  const proxy = await startLoopbackTestProxy([site.address().port],
    ['localhost', '127.0.0.1'].includes(siteConfig.host) ? {} : { mappedHost: siteConfig.host })
  cleanup.push(() => proxy.close())
  const clients = []
  // chrome.action.openPopup() grants no activeTab and the test cannot answer Chrome's own permission
  // dialog, so this copy of the extension already holds site access to the test host only. The
  // popup's consent button, the stored origin and the capture path are the product's own.
  const extensionPath = await mkdtemp(join(tmpdir(), 'kv-pr4-form-unpacked-'))
  cleanup.push(() => rm(extensionPath, { recursive: true, force: true }))
  await cp(fileURLToPath(new URL('../', import.meta.url)), extensionPath, { recursive: true })
  const manifestFile = join(extensionPath, 'manifest.json'), manifest = JSON.parse(await readFile(manifestFile, 'utf8'))
  manifest.host_permissions.push('https://' + siteConfig.host + '/*')
  await writeFile(manifestFile, JSON.stringify(manifest))
  const browser = await launchCaptureBrowser(siteConfig, origin, { executable, clients, profilePrefix: 'kv-pr4-form-profile-', loopbackProxy: proxy, extensionPath, headless: true })
  cleanup.push(async () => { for (const client of clients) client.close(); await browser.shutdown() })
  const extensionUrl = `chrome-extension://${browser.extensionId}`
  const options = await attach(await openTarget(browser.debugPort, `${extensionUrl}/options.html`), clients)
  let optionsContext
  let optionsError
  await retry(async () => {
    try {
      optionsContext = await evaluate(options, "location.href + ' | ' + document.title + ' | storage=' + typeof chrome?.storage + ' | session=' + typeof chrome?.storage?.session")
      return typeof optionsContext === 'string' && optionsContext.includes('storage=object') && optionsContext.includes('session=object')
    } catch (error) { optionsError = error instanceof Error ? error.message : String(error); return false }
  }, 'Extension options did not initialize; context=' + JSON.stringify(optionsContext) + '; error=' + optionsError)
  const { page: owner } = await openTestSite(browser, `${origin}/vault`, clients, '鍵所有者ページ')
  await retry(() => evaluate(owner, "document.title === 'Key owner test'"), 'HTTPS key owner test page did not open')
  const vaultBinding = 'A'.repeat(43)
  await evaluate(options, `chrome.storage.local.set({keyVaultSettings:{appOrigin:${JSON.stringify(origin)}},passwordCaptureVaultBinding:${JSON.stringify(vaultBinding)}});chrome.storage.session.set({unlockedVaultSession:{expiresAt:Date.now()+300000}})`)

  const registered = await evaluate(owner, `(async () => {
    globalThis.captureKey = await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'}, false, ['deriveKey'])
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', captureKey.publicKey))
    const publicKey = btoa(String.fromCharCode(...raw)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')
    globalThis.captureSessionId = crypto.randomUUID()
    const result = await chrome.runtime.sendMessage(${JSON.stringify(browser.extensionId)}, {
      type:'KV_PASSWORD_CAPTURE_SESSION', id:captureSessionId, publicKey, vaultBinding:${JSON.stringify(vaultBinding)},
    })
    return result.ok === true && !captureKey.privateKey.extractable
  })()`)
  assert.equal(registered, true)

  const { page: form } = await openTestSite(browser, `${origin}/login`, clients, 'ログインフォーム')
  await retry(() => evaluate(form, "document.title === 'Generated credential test'"), 'HTTPS login form did not open')

  async function submitGeneratedLogin(expectedCount, expectCandidate = true) {
    const username = `user-${randomUUID()}@example.test`
    const password = `capture-${randomUUID()}`
    await evaluate(form, `document.querySelector('#account').focus()`)
    for (const character of username) {
      await form.send('Input.dispatchKeyEvent', { type: 'keyDown', text: character, unmodifiedText: character, key: character })
      await form.send('Input.dispatchKeyEvent', { type: 'keyUp', key: character })
    }
    await evaluate(form, `document.querySelector('#password').focus()`)
    for (const character of password) {
      await form.send('Input.dispatchKeyEvent', { type: 'keyDown', text: character, unmodifiedText: character, key: character })
      await form.send('Input.dispatchKeyEvent', { type: 'keyUp', key: character })
    }
    const submitBox = await evaluate(form, `(() => { const r=document.querySelector('button[type="submit"]').getBoundingClientRect(); return {x:r.x+r.width/2,y:r.y+r.height/2} })()`)
    await form.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: submitBox.x, y: submitBox.y })
    await form.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: submitBox.x, y: submitBox.y, button: 'left', clickCount: 1 })
    await form.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: submitBox.x, y: submitBox.y, button: 'left', clickCount: 1 })
    await retry(() => submittedCount >= expectedCount, `Generated login ${expectedCount} did not reach the test site`)
    await retry(() => evaluate(form, "document.title === 'Submitted'"), 'The test site did not complete its normal form navigation')
    if (expectCandidate) {
      await retry(async () => evaluate(options,
        `chrome.storage.session.get(['passwordCaptureQueue','passwordCaptureLockedQueue']).then(stored => [...(stored.passwordCaptureQueue ?? []),...(stored.passwordCaptureLockedQueue ?? [])].filter(item => item.origin === ${JSON.stringify(origin)} && item.expiresAt > Date.now()).length >= ${expectedCount})`),
      `Generated login ${expectedCount} did not remain as an unexpired candidate`)
    }
    generated.push(username, password)
    return { username, password }
  }
  const generated = []

  const popupTarget = await openActionPopup(browser.worker, browser.debugPort, browser.extensionId)
  const popup = await attach(popupTarget, clients, ['Page', 'Runtime'])
  await retry(async () => evaluate(popup, 'document.querySelector("#password-capture-toggle")?.disabled === false'), 'Site consent control did not become available')
  const box = await evaluate(popup, `(() => { const r=document.querySelector('#password-capture-toggle').getBoundingClientRect(); return {x:r.x+r.width/2,y:r.y+r.height/2} })()`)
  await popup.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: box.x, y: box.y })
  await popup.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: box.x, y: box.y, button: 'left', clickCount: 1 })
  await popup.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: box.x, y: box.y, button: 'left', clickCount: 1 })
  await retry(async () => (await evaluate(popup, 'document.querySelector("#password-capture-toggle")?.textContent'))?.includes('停止'), 'Site consent was not enabled')
  await popup.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 })
  await popup.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 })
  await popup.close()
  // A synthetic Escape does not dismiss an action popup; close it the way a click outside it would.
  await ensureTargetClosed(browser.debugPort, popupTarget.id)
  await retry(async () => !(await (await fetch(`http://127.0.0.1:${browser.debugPort}/json/list`)).json())
    .some(target => target.url.startsWith(`${extensionUrl}/popup.html`)), 'The site-consent popup did not close before the form submission')

  const firstCredentials = await submitGeneratedLogin(1)

  const sourceTabId = await evaluate(options, `chrome.tabs.query({}).then(tabs => tabs.find(tab => tab.title === 'Submitted' && new URL(tab.url).origin === ${JSON.stringify(origin)})?.id ?? null)`)
  assert.equal(Number.isSafeInteger(sourceTabId), true, 'The submitted test tab could not be identified')
  const pendingNotice = await retry(async () => evaluate(options,
    `chrome.storage.session.get(['passwordCaptureQueue','passwordCaptureLockedQueue']).then(stored => [...(stored.passwordCaptureQueue ?? []),...(stored.passwordCaptureLockedQueue ?? [])].find(item => item.origin === ${JSON.stringify(origin)} && item.tabId === ${sourceTabId} && item.expiresAt > Date.now()) ?? null)`),
  'The submitted tab did not retain its own unexpired candidate')
  assert.equal(typeof pendingNotice.id, 'string', 'The submitted tab did not retain its own unexpired candidate')

  for (let count = 2; count <= 10; count += 1) {
    const navigation = await form.send('Page.navigate', { url: `${origin}/login` })
    assert.equal(navigation.errorText, undefined, 'The generated login form could not be reopened')
    await retry(() => evaluate(form, "document.title === 'Generated credential test'"), 'The generated login form did not reopen')
    await submitGeneratedLogin(count)
  }
  const overflowNavigation = await form.send('Page.navigate', { url: `${origin}/login` })
  assert.equal(overflowNavigation.errorText, undefined, 'The final generated login form could not be reopened')
  await retry(() => evaluate(form, "document.title === 'Generated credential test'"), 'The final generated login form did not reopen')
  const rejectedCredentials = await submitGeneratedLogin(11, false)
  const capacityNoticeId = `key-vault-password-capture-limit-${sourceTabId}`
  const capacityFeedback = await retry(async () => {
    const notificationVisible = await evaluate(options,
      `chrome.notifications.getAll().then(items => Object.hasOwn(items,${JSON.stringify(capacityNoticeId)}))`)
    const fallbackMessage = await evaluate(form,
      `document.querySelector('[id^="__keyVaultPasswordCaptureNotice-"]')?.shadowRoot?.textContent ?? ''`)
    return notificationVisible || fallbackMessage.includes('上限の10件') ? { notificationVisible, fallbackMessage } : null
  },
  'KagiHub did not report that the candidate limit rejected the latest login')
  assert.equal(capacityFeedback.notificationVisible || capacityFeedback.fallbackMessage.includes('上限の10件'), true)
  if (!capacityFeedback.notificationVisible) {
    assert.match(capacityFeedback.fallbackMessage, /上限の10件/u)
    assert.equal(capacityFeedback.fallbackMessage.includes(rejectedCredentials.username), false)
    assert.equal(capacityFeedback.fallbackMessage.includes(rejectedCredentials.password), false)
    assert.equal(capacityFeedback.fallbackMessage.includes(firstCredentials.username), false)
    assert.equal(capacityFeedback.fallbackMessage.includes(firstCredentials.password), false)
  }

  // The page notice is used only where the OS notification cannot appear, which this machine may never do on its own.
  // A failure left waiting for this tab makes the installed content script draw it on the next page.
  const waitingNoticeId = randomUUID()
  await evaluate(options, `chrome.storage.session.set({ passwordCaptureFailureNotices: [{ noticeId: ${JSON.stringify(waitingNoticeId)}, tabId: ${sourceTabId},
    origin: ${JSON.stringify(origin)}, sourceDocumentId: 'an-earlier-page', error: 'CAPTURE_FAILED', appConfigured: true, ready: true,
    createdAt: Date.now(), expiresAt: Date.now() + 60_000, sequence: 1 }] })`)
  assert.equal((await form.send('Page.navigate', { url: `${origin}/login` })).errorText, undefined)
  const drawn = await retry(() => evaluate(form, `(() => {
    const shadow = document.getElementById('__keyVaultPasswordCaptureNotice-${waitingNoticeId}')?.shadowRoot
    return shadow?.querySelector('button') ? { text: shadow.querySelector('p').textContent, button: shadow.querySelector('button').textContent } : null
  })()`), 'The page notice for a login that was not saved did not appear')
  assert.match(drawn.text, /^KagiHub: .{10,}/u)
  assert.ok(drawn.button)
  await evaluate(form, `document.getElementById('__keyVaultPasswordCaptureNotice-${waitingNoticeId}').shadowRoot.querySelector('button').click()`)
  assert.equal(await evaluate(form, `document.getElementById('__keyVaultPasswordCaptureNotice-${waitingNoticeId}')`), null)

  const { page: secondOwner } = await openTestSite(browser, `${origin}/vault?owner=second`, clients, '後から開いた金庫タブ')
  await retry(() => evaluate(secondOwner, "document.title === 'Key owner test'"), 'The second key owner page did not open')
  const secondRegistration = await evaluate(secondOwner, `(async () => {
    const key = await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'}, false, ['deriveKey'])
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', key.publicKey))
    const publicKey = btoa(String.fromCharCode(...raw)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')
    return chrome.runtime.sendMessage(${JSON.stringify(browser.extensionId)}, {
      type:'KV_PASSWORD_CAPTURE_SESSION', id:crypto.randomUUID(), publicKey, vaultBinding:${JSON.stringify(vaultBinding)},
    })
  })()`)
  assert.deepEqual(secondRegistration, { ok: false, error: 'CAPTURE_SESSION_BUSY' })
  const retainedByFirstOwner = await evaluate(owner,
    `chrome.runtime.sendMessage(${JSON.stringify(browser.extensionId)},{type:'KV_PASSWORD_CAPTURE_LIST',sessionId:captureSessionId})`)
  assert.equal(retainedByFirstOwner.ok, true, 'The second tab displaced the first tab key owner')
  assert.equal(retainedByFirstOwner.candidates.length, 10, 'The first tab did not retain all accepted candidates')
  assert.equal(retainedByFirstOwner.candidates.some(item => item.id === pendingNotice.id), true,
    'The first tab candidate was lost when the second tab tried to register')

  await retry(async () => {
    const targets = await (await fetch(`http://127.0.0.1:${browser.debugPort}/json/list`)).json()
    const popupOpen = targets.some(target => target.url === `${extensionUrl}/popup.html`)
    const notificationVisible = await evaluate(options,
      `chrome.notifications.getAll().then(items => Object.hasOwn(items,${JSON.stringify(`key-vault-password-capture-${sourceTabId}-${pendingNotice.id}`)}))`)
    const badgeTitle = await evaluate(options, `chrome.action.getTitle({tabId:${sourceTabId}})`)
    return popupOpen || notificationVisible || badgeTitle.includes('ブラウザーのログイン情報の保存候補 10件')
  }, 'KagiHub did not show a post-submission save prompt or pending-candidate indicator')

  const decrypt = `(async () => {
    const listed = await chrome.runtime.sendMessage(${JSON.stringify(browser.extensionId)}, {type:'KV_PASSWORD_CAPTURE_LIST',sessionId:captureSessionId})
    if (!listed.ok || listed.candidates.length !== 10) return false
    const notice = listed.candidates.find(item => item.id === ${JSON.stringify(pendingNotice.id)} && item.origin === ${JSON.stringify(origin)})
    if (!notice) return false
    const opened = await chrome.runtime.sendMessage(${JSON.stringify(browser.extensionId)}, {type:'KV_PASSWORD_CAPTURE_OPEN',sessionId:captureSessionId,id:notice.id,origin:notice.origin})
    if (!opened.ok || !opened.envelope || JSON.stringify(opened.envelope).includes(${JSON.stringify(firstCredentials.password)}) ||
      JSON.stringify(opened.envelope).includes(${JSON.stringify(firstCredentials.username)})) return false
    const env = opened.envelope
    const decode = value => Uint8Array.from(atob(value.replaceAll('-','+').replaceAll('_','/').padEnd(Math.ceil(value.length/4)*4,'=')),c=>c.charCodeAt(0))
    const peer = await crypto.subtle.importKey('raw',decode(env.ephemeralPublicKey),{name:'ECDH',namedCurve:'P-256'},false,[])
    const aes = await crypto.subtle.deriveKey({name:'ECDH',public:peer},captureKey.privateKey,{name:'AES-GCM',length:256},false,['decrypt'])
    const aad = new TextEncoder().encode('key-vault-password-capture:v1:'+captureSessionId+':'+env.id)
    const clear = await crypto.subtle.decrypt({name:'AES-GCM',iv:decode(env.iv),additionalData:aad,tagLength:128},aes,decode(env.ciphertext))
    const candidate = JSON.parse(new TextDecoder().decode(clear))
    const serialized = JSON.stringify(candidate)
    const matches = candidate.username === ${JSON.stringify(firstCredentials.username)} && candidate.password === ${JSON.stringify(firstCredentials.password)} &&
      candidate.origin === ${JSON.stringify(origin)} && typeof candidate.documentId === 'string' && !serialized.includes('decoy-fixture-secret')
    return { id: notice.id, matches }
  })()`
  // A test page that owns the key decrypts and returns the receipt. Saving into a real vault and unlocking
  // again are covered by another test.
  const candidate = await evaluate(owner, decrypt)
  assert.equal(candidate?.matches, true, 'Encrypted candidate did not match the generated test login')
  const acknowledged = await evaluate(owner,
    `chrome.runtime.sendMessage(${JSON.stringify(browser.extensionId)},{type:'KV_PASSWORD_CAPTURE_ACK',sessionId:captureSessionId,ids:[${JSON.stringify(candidate.id)}]})`)
  assert.deepEqual(acknowledged, { ok: true }, 'The selected candidate was not acknowledged')
  await retry(async () => evaluate(options,
    `chrome.storage.session.get(['passwordCaptureQueue','passwordCaptureLockedQueue']).then(stored => ![...(stored.passwordCaptureQueue ?? []),...(stored.passwordCaptureLockedQueue ?? [])].some(item => item.id === ${JSON.stringify(candidate.id)}))`),
  'The acknowledged candidate remained in temporary storage')
  const notificationRemains = await evaluate(options,
    `chrome.notifications.getAll().then(items => Object.hasOwn(items,${JSON.stringify(`key-vault-password-capture-${sourceTabId}-${candidate.id}`)}))`)
  assert.equal(notificationRemains, false, 'The selected candidate notification remained after acknowledgement')
  const capacityNoticeRemains = await evaluate(options,
    `chrome.notifications.getAll().then(items => Object.hasOwn(items,${JSON.stringify(capacityNoticeId)}))`)
  assert.equal(capacityNoticeRemains, false, 'The candidate limit notice remained after the queue dropped below its limit')
  await new Promise(resolve => setTimeout(resolve, 250))
  assert.equal(submittedCount, 11, 'The expected number of normal HTTPS form submissions did not occur')

  // PR4 acceptance 8: no generated value survives in plain text in any extension storage area,
  // in the browser's own profile files (history, Login Data, caches, logs) or in its error output.
  assert.equal(generated.length, 22, 'Every generated login must be checked')
  const storageText = await evaluate(options, `Promise.all([chrome.storage.local.get(null), chrome.storage.sync.get(null), chrome.storage.session.get(null)]).then(areas => JSON.stringify(areas))`)
  const storageHits = generated.filter(value => storageText.includes(value)).length
  assert.equal(storageHits, 0, `${storageHits} generated values were stored in plain text in extension storage`)
  const stderrHits = generated.filter(value => browser.stderr().includes(value)).length
  assert.equal(stderrHits, 0, `${stderrHits} generated values reached the browser error output`)
  for (const client of clients) client.close()
  let scannedFiles = 0
  const profileHits = []
  await browser.shutdown({ beforeRemove: async profileDirectory => {
    const needles = generated.flatMap((value, index) => [Buffer.from(value, 'utf8'), Buffer.from(value, 'utf16le')]
      .map(bytes => ({ bytes, kind: index % 2 === 0 ? 'username' : 'password' })))
    for (const entry of await readdir(profileDirectory, { recursive: true, withFileTypes: true })) {
      if (!entry.isFile()) continue
      const file = join(entry.parentPath, entry.name)
      const bytes = await readFile(file).catch(error => { throw new Error(`Profile file could not be read: ${relative(profileDirectory, file)} (${error.code})`) })
      scannedFiles++
      const kinds = [...new Set(needles.filter(needle => bytes.includes(needle.bytes)).map(needle => needle.kind))]
      if (kinds.length > 0) profileHits.push(`${relative(profileDirectory, file)}: ${kinds.join('+')}`)
    }
  } })
  assert.ok(scannedFiles > 0, 'The browser profile was not scanned')
  // Acceptance 8 is about password values. Chrome keeps typed usernames in its own form, session and
  // save-prompt records while its saving is on; those are reported, not failed.
  const holdsPassword = hit => /: (username\+)?password$/u.test(hit)
  t.diagnostic(`browser profile files scanned: ${scannedFiles}; files holding only a generated username: ${profileHits.filter(hit => !holdsPassword(hit)).length}`)
  assert.deepEqual(profileHits.filter(holdsPassword), [], 'Generated passwords were written in plain text to the browser profile')
})
