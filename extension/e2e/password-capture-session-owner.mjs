import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import test from 'node:test'
import { attach, evaluate, holdDefaultBrokerPort, launchChromium, openActionPopup, openTarget, retry, targets } from './harness.mjs'
import { openTestSite } from './capture-test-site.mjs'
import { captureTestBrowser } from './capture-test-site.mjs'

test('a second real localhost vault tab cannot replace a live capture-session owner', async t => {
  const releaseGuard = await holdDefaultBrokerPort()
  if (!releaseGuard) {
    t.skip('ローカルbrokerの既定ポート7341が使用中のため、既存サービスに触れず試験を開始しません。')
    return
  }
  let origin = ''
  let extensionId = ''
  let releaseHeldImage = () => {}
  let markHeldImageRequested = () => {}
  let heldImageRequested = new Promise(resolve => { markHeldImageRequested = resolve })
  const server = createServer((request, response) => {
    if (request.url === '/hold.gif') {
      markHeldImageRequested()
      releaseHeldImage = () => {
        if (response.writableEnded) return
        response.writeHead(200, { 'Content-Type': 'image/gif', 'Cache-Control': 'no-store' })
        response.end(Buffer.from('R0lGODlhAQABAAD/ACwAAAAAAQABAAACADs=', 'base64'))
      }
      return
    }
    if (request.url === '/rebind') {
      response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' })
      response.end(`<!doctype html><title>KagiHub owner reload</title><script>
        (async () => {
          const extensionId = ${JSON.stringify(extensionId)};
          const unlocked = await chrome.runtime.sendMessage(extensionId, {
            type:'KV_SYNC_SESSION', credentials:[], expiresAt:Date.now()+300000, appGrants:[],
          });
          if (unlocked.ok !== true) throw new Error('real extension rejected the unlocked page');
          const key = await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'}, false, ['deriveKey']);
          const raw = new Uint8Array(await crypto.subtle.exportKey('raw', key.publicKey));
          const publicKey = btoa(String.fromCharCode(...raw)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');
          const id = crypto.randomUUID();
          const result = await chrome.runtime.sendMessage(extensionId, {
            type:'KV_PASSWORD_CAPTURE_SESSION', id, publicKey,
            vaultBinding:${JSON.stringify('A'.repeat(43))},
          });
          document.documentElement.dataset.ownerSessionId = id;
          document.documentElement.dataset.ownerResult = result.ok === true ? 'ok' : result.error;
        })().catch(error => { document.documentElement.dataset.ownerResult = String(error); });
      </script><img src="/hold.gif" alt="">
      `)
      return
    }
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' })
    response.end('<!doctype html><title>鍵ハブ owner test</title><h1>鍵所有者の試験</h1>')
  })
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve))
  origin = `http://localhost:${server.address().port}`
  const clients = []
  let browser
  t.after(async () => {
    releaseHeldImage()
    for (const client of clients) client.close()
    if (browser) await browser.shutdown()
    await new Promise(resolve => server.close(resolve))
    await releaseGuard()
  })

  browser = await launchChromium({ executable: captureTestBrowser(), profilePrefix: 'kv-pr4-session-owner-',
    clients, headless: true, extensionPath: process.env.KV_E2E_EXTENSION_PATH, loopbackHost: 'localhost' })
  extensionId = browser.extensionId
  const extensionUrl = `chrome-extension://${browser.extensionId}`
  const options = await attach(await openTarget(browser.debugPort, `${extensionUrl}/options.html`), clients)
  await retry(async () => {
    const state = await evaluate(options, "location.href + ' | storage=' + typeof chrome?.storage + ' | session=' + typeof chrome?.storage?.session")
    return typeof state === 'string' && state.includes(`${extensionUrl}/options.html`) && state.includes('storage=object') && state.includes('session=object')
  }, 'Extension settings page did not initialize')
  await evaluate(options, `chrome.storage.local.set({keyVaultSettings:{appOrigin:${JSON.stringify(origin)}}})`)

  const first = await openTestSite(browser, `${origin}/first`, clients, '先に解錠した金庫タブ')
  const second = await openTestSite(browser, `${origin}/second`, clients, '後から解錠した金庫タブ')
  const firstSession = await evaluate(first.page, `(async () => {
    const unlocked = await chrome.runtime.sendMessage(${JSON.stringify(browser.extensionId)}, {
      type:'KV_SYNC_SESSION', credentials:[], expiresAt:Date.now()+300000, appGrants:[],
    })
    if (unlocked.ok !== true) throw new Error('The real extension rejected the unlocked test session')
    const key = await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'}, false, ['deriveKey'])
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', key.publicKey))
    const publicKey = btoa(String.fromCharCode(...raw)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')
    const id = crypto.randomUUID()
    const result = await chrome.runtime.sendMessage(${JSON.stringify(browser.extensionId)}, {
      type:'KV_PASSWORD_CAPTURE_SESSION', id, publicKey, vaultBinding:${JSON.stringify('A'.repeat(43))},
    })
    return { id, result }
  })()`)
  assert.equal(firstSession.result.ok, true)

  const rotatedSession = await evaluate(first.page, `(async () => {
    const key = await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'}, false, ['deriveKey'])
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', key.publicKey))
    const publicKey = btoa(String.fromCharCode(...raw)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')
    const id = crypto.randomUUID()
    const result = await chrome.runtime.sendMessage(${JSON.stringify(browser.extensionId)}, {
      type:'KV_PASSWORD_CAPTURE_SESSION', id, publicKey, vaultBinding:${JSON.stringify('A'.repeat(43))},
    })
    return { id, result }
  })()`)
  assert.equal(rotatedSession.result.ok, true, 'The same owner could not renew its session with a fresh key')

  const secondResult = await evaluate(second.page, `(async () => {
    const key = await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'}, false, ['deriveKey'])
    const raw = new Uint8Array(await crypto.subtle.exportKey('raw', key.publicKey))
    const publicKey = btoa(String.fromCharCode(...raw)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')
    return chrome.runtime.sendMessage(${JSON.stringify(browser.extensionId)}, {
      type:'KV_PASSWORD_CAPTURE_SESSION', id:crypto.randomUUID(), publicKey,
      vaultBinding:${JSON.stringify('B'.repeat(43))},
    })
  })()`)
  assert.deepEqual(secondResult, { ok: false, error: 'CAPTURE_SESSION_BUSY' },
    'a different vault must not replace a live capture-session owner in another tab')

  const rebindingUrl = origin + '/rebind'
  assert.equal((await first.page.send('Page.navigate', { url: rebindingUrl })).errorText, undefined)
  await retry(async () => {
    const state = await evaluate(first.page, 'document.documentElement.dataset.ownerResult || null')
    return state === 'ok' ? state : null
  }, 'localhost vault owner re-registration before load completion')
  await retry(() => heldImageRequested.then(() => true), 'load completion hold')
  const ownerBeforeComplete = await evaluate(options,
    "chrome.storage.session.get('passwordCaptureLastOwner').then(s => s.passwordCaptureLastOwner)")
  assert.equal(ownerBeforeComplete.ownerOrigin, origin)
  releaseHeldImage()
  await retry(() => evaluate(first.page, "document.readyState === 'complete'"), 'localhost vault load completion')
  await new Promise(resolve => setTimeout(resolve, 250))
  const ownerAfterComplete = await evaluate(options,
    "chrome.storage.session.get('passwordCaptureLastOwner').then(s => s.passwordCaptureLastOwner)")
  assert.equal(ownerAfterComplete.ownerTabId, ownerBeforeComplete.ownerTabId,
    'localhost load completion must not make the still-live vault tab undiscoverable')
  const appTargetsBeforeResume = (await targets(browser.debugPort))
    .filter(target => target.type === 'page' && target.url.startsWith(origin + '/'))
  const appTabsBeforeResume = appTargetsBeforeResume.length
  assert.equal(appTabsBeforeResume, 2, 'The two known localhost vault tabs must still exist')
  const stateBeforeResume = await evaluate(options, `(async () => ({
    appOrigin:(await chrome.storage.local.get('keyVaultSettings')).keyVaultSettings?.appOrigin,
    owner:(await chrome.storage.session.get('passwordCaptureLastOwner')).passwordCaptureLastOwner,
  }))()`)
  assert.equal(stateBeforeResume.appOrigin, origin)
  assert.equal(stateBeforeResume.owner.ownerTabId, ownerBeforeComplete.ownerTabId)
  // Press "open Key Vault" in a real action popup. Bringing a tab forward closes the popup (it loses focus),
  // so the reply may never come back: judge by what happened to the tabs, not by the reply.
  const pressOpenVault = async () => {
    const popup = await attach(await openActionPopup(browser.worker, browser.debugPort, browser.extensionId), clients)
    await evaluate(popup, "void chrome.runtime.sendMessage({type:'KV_PASSWORD_CAPTURE_OPEN_VAULT'}); true")
  }
  const activeTabId = () => evaluate(browser.worker,
    'chrome.tabs.query({active:true, lastFocusedWindow:true}).then(([tab]) => tab?.id ?? null)')
  assert.notEqual(await activeTabId(), ownerBeforeComplete.ownerTabId, 'The owner tab was already in front, so focusing it proves nothing')
  await pressOpenVault()
  await retry(async () => (await activeTabId()) === ownerBeforeComplete.ownerTabId, 'Reopening the vault did not bring its owner tab forward')
  const appTargetsAfterResume = (await targets(browser.debugPort))
    .filter(target => target.type === 'page' && target.url.startsWith(origin + '/'))
  assert.equal(appTargetsAfterResume.length, appTabsBeforeResume,
    'reopening the vault must focus its owner tab instead of creating another one')
  assert.equal(appTargetsAfterResume.some(target => target.id === first.target.id), true,
    'reopening the vault must retain the first owner tab')

  const currentSessionId = await evaluate(first.page, 'document.documentElement.dataset.ownerSessionId')
  const firstList = await evaluate(first.page, `chrome.runtime.sendMessage(${JSON.stringify(browser.extensionId)}, {
    type:'KV_PASSWORD_CAPTURE_LIST', sessionId:${JSON.stringify(currentSessionId)},
  })`)
  assert.equal(firstList.ok, true)

  // Once the owner tab moves to another site the extension cannot read (no host permission, so no URL),
  // reopening must not bring that tab forward: it opens the vault in a new tab instead.
  const elsewhere = createServer((request, response) => {
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' })
    response.end('<!doctype html><title>Another site</title><h1>別のサイト</h1>')
  })
  await new Promise((resolve, reject) => elsewhere.once('error', reject).listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise(resolve => elsewhere.close(resolve)))
  const elsewhereUrl = `http://localhost:${elsewhere.address().port}/away`
  await first.page.send('Page.navigate', { url: elsewhereUrl })
  await retry(async () => (await evaluate(first.page, 'location.href')) === elsewhereUrl, 'The owner tab did not move to another site')
  await retry(() => evaluate(options, "chrome.storage.session.get('passwordCaptureLastOwner').then(s => !s.passwordCaptureLastOwner)"),
    'The owner record outlived the owner page')
  const appTabsBeforeMovedReopen = (await targets(browser.debugPort))
    .filter(target => target.type === 'page' && target.url.startsWith(origin + '/')).length
  await pressOpenVault()
  await retry(async () => (await targets(browser.debugPort))
    .filter(target => target.type === 'page' && target.url.startsWith(origin + '/')).length === appTabsBeforeMovedReopen + 1,
  'After the owner tab left the vault, reopening did not open the vault in a new tab')
  assert.equal(await evaluate(first.page, 'location.href'), elsewhereUrl, 'The tab that left the vault was sent back to it')
})
