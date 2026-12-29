import assert from 'node:assert/strict'
import { createServer as httpServer } from 'node:http'
import { createServer as httpsServer } from 'node:https'
import test from 'node:test'
import { attach, closeTarget, evaluate, holdDefaultBrokerPort, openTarget, retry, targets } from './harness.mjs'
import { captureTestBrowser, captureTestSite, launchCaptureBrowser, openTestSite } from './capture-test-site.mjs'
import { startLoopbackTestProxy } from './loopback-test-proxy.mjs'

test('the actual worker restarts while the vault page is live and clears its pending state when that page closes', async t => {
  const siteConfig = await captureTestSite()
  if (!siteConfig) return
  const executable = captureTestBrowser()
  const cleanup = []
  if (siteConfig.protocol === 'http') {
    const releaseGuard = await holdDefaultBrokerPort()
    if (!releaseGuard) throw new Error('ローカルbrokerの既定ポート7341が使用中のため、既存サービスに触れず試験を開始しません。')
    cleanup.push(releaseGuard)
  }
  t.after(async () => { for (const finish of cleanup.reverse()) await finish() })
  const handleRequest = (_, res) => {
    res.writeHead(200, { 'Content-Type': 'text/html', 'Cache-Control': 'no-store' })
    res.end('<!doctype html><title>Key owner test</title>')
  }
  const server = siteConfig.protocol === 'https' ? httpsServer(siteConfig.tls, handleRequest) : httpServer(handleRequest)
  await new Promise((resolve, reject) => server.once('error', reject).listen(0, '127.0.0.1', resolve))
  cleanup.push(() => new Promise(resolve => server.close(resolve)))
  const origin = `${siteConfig.protocol}://${siteConfig.host}:${server.address().port}`
  const clients = []
  const loopbackProxy = siteConfig.protocol === 'https'
    ? await startLoopbackTestProxy([server.address().port], ['localhost', '127.0.0.1'].includes(siteConfig.host)
      ? {} : { mappedHost: siteConfig.host })
    : undefined
  if (loopbackProxy) cleanup.push(() => loopbackProxy.close())
  const browser = await launchCaptureBrowser(siteConfig, origin, { executable, clients,
    profilePrefix: 'kv-pr4-owner-profile-', headless: true, ...(loopbackProxy ? { loopbackProxy } : {}) })
  cleanup.push(async () => { for (const client of clients) client.close(); await browser.shutdown() })
  const extensionUrl = 'chrome-extension://' + browser.extensionId
  const options = await attach(await openTarget(browser.debugPort, extensionUrl + '/options.html'), clients)
  await retry(() => evaluate(options, 'Boolean(chrome.storage?.session)'), 'Extension did not initialize')
  const { target: tab, page } = await openTestSite(browser, origin, clients, '鍵所有者ページ')
  await retry(() => evaluate(page, "document.title === 'Key owner test'"), 'Local HTTPS page did not open')
  const vaultBinding = 'A'.repeat(43)
  await evaluate(options, 'chrome.storage.local.set({keyVaultSettings:{appOrigin:' + JSON.stringify(origin) + '},passwordCaptureVaultBinding:' + JSON.stringify(vaultBinding) + '})')
  await evaluate(options, 'chrome.storage.session.set({unlockedVaultSession:{expiresAt:Date.now()+300000}})')
  const register = `(async () => {
    if (!globalThis.ownerKey) {
      globalThis.ownerKey = await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'}, false, ['deriveKey'])
      const raw = new Uint8Array(await crypto.subtle.exportKey('raw', ownerKey.publicKey))
      globalThis.keyMessage = {type:'KV_PASSWORD_CAPTURE_SESSION',id:crypto.randomUUID(),
        publicKey:btoa(String.fromCharCode(...raw)).replaceAll('+','-').replaceAll('/','_').replaceAll('=',''),
        vaultBinding:${JSON.stringify(vaultBinding)}}
    }
    return (await chrome.runtime.sendMessage(${JSON.stringify(browser.extensionId)},keyMessage)).ok === true && !ownerKey.privateKey.extractable
  })()`
  assert.equal(await evaluate(page, register), true)
  let versionId
  options.on('ServiceWorker.workerVersionUpdated', event => {
    const worker = event.versions.find(item => item.scriptURL === extensionUrl + '/background.js' && item.runningStatus === 'running')
    if (worker) versionId = worker.versionId
  })
  await options.send('ServiceWorker.enable')
  await retry(() => versionId, 'Worker version was unavailable')
  const previous = (await targets(browser.debugPort)).find(item => item.type === 'service_worker' && item.url === extensionUrl + '/background.js')
  assert.ok(previous)
  browser.worker.close()
  await options.send('ServiceWorker.stopWorker', { versionId })
  await retry(async () => !(await targets(browser.debugPort)).some(item => item.id === previous.id), 'Worker did not stop')
  assert.equal(await evaluate(page, register), true)
  await retry(async () => (await targets(browser.debugPort)).some(item => item.type === 'service_worker' &&
    item.url === extensionUrl + '/background.js' && item.id !== previous.id), 'A new worker did not start')
  // Seed only an opaque marker. This test does not read a form or claim an end-to-end login.
  await evaluate(options, "chrome.storage.session.set({passwordCaptureQueue:[{id:'opaque-marker'}]})")
  assert.equal(await evaluate(options, "chrome.storage.session.get('passwordCaptureQueue').then(x=>x.passwordCaptureQueue?.length)"), 1)
  await closeTarget(browser.debugPort, tab.id)
  // Since #296/#301 the worker empties the queue and nulls the session (it records loss notices in the same write) instead of removing the keys.
  await retry(() => evaluate(options, "chrome.storage.session.get(['passwordCaptureQueue','passwordCaptureSession']).then(x=>Array.isArray(x.passwordCaptureQueue)&&x.passwordCaptureQueue.length===0&&x.passwordCaptureSession==null)"), 'The lost key still has recoverable state')
})
