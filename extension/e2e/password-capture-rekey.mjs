import assert from 'node:assert/strict'
import { createServer as httpServer } from 'node:http'
import { createServer as httpsServer } from 'node:https'
import test from 'node:test'
import { attach, evaluate, freePort, holdDefaultBrokerPort, openTarget, retry } from './harness.mjs'
import { captureTestBrowser, captureTestSite, launchCaptureBrowser, openTestSite } from './capture-test-site.mjs'
import { startLoopbackTestProxy } from './loopback-test-proxy.mjs'

test('replacing an unlock key keeps its loss notice until the matching vault acknowledges it', { timeout: 600_000 }, async t => {
  const stage = name => process.stdout.write(`[rekey] ${new Date().toISOString()} ${name}\n`)
  stage('試験サイト設定')
  const siteConfig = await captureTestSite()
  if (!siteConfig) return
  stage(`${siteConfig.protocol}試験サイト設定済み`)
  stage('Edgeの製品名確認')
  const executable = captureTestBrowser()
  stage('Edgeの製品名確認済み')
  const cleanup = []
  t.after(async () => {
    const errors = []
    for (const finish of cleanup.reverse()) {
      try { await finish() } catch (error) { errors.push(error) }
    }
    if (errors.length) throw new AggregateError(errors, 'Could not close the isolated test resources')
  })
  // Reserve the product's broker address so that this disposable extension cannot contact a real vault.
  stage('ブローカー保護ポート待受開始')
  const releaseGuard = await holdDefaultBrokerPort()
  if (!releaseGuard) throw new Error('ローカルbrokerの既定ポート7341が使用中のため、既存サービスに触れず試験を開始しません。')
  stage('ブローカー保護ポート待受済み')
  cleanup.push(releaseGuard)
  const port = await freePort()
  const origin = `${siteConfig.protocol}://${siteConfig.host}:${port}`
  const respond = (_request, response) => {
    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' })
    response.end('<!doctype html><title>Key registration</title>')
  }
  const server = siteConfig.protocol === 'https' ? httpsServer(siteConfig.tls, respond) : httpServer(respond)
  stage('試験サイト待受開始')
  await new Promise((resolve, reject) => server.once('error', reject).listen(port, '127.0.0.1', resolve))
  stage('試験サイト待受済み')
  cleanup.push(() => server.close())
  const clients = []
  stage('事前確認と拡張入りEdgeの起動')
  // HTTPS runs (the default since #639) only reach the test site through a proxy that allows
  // exactly its port, so the browser can never reach the real broker on 7341.
  const loopbackProxy = siteConfig.protocol === 'https'
    ? await startLoopbackTestProxy([port], ['localhost', '127.0.0.1'].includes(siteConfig.host) ? {} : { mappedHost: siteConfig.host })
    : undefined
  if (loopbackProxy) cleanup.push(() => loopbackProxy.close())
  const browser = await launchCaptureBrowser(siteConfig, origin + '/check', { executable, profilePrefix: 'kv-rekey-profile-', clients, headless: true, loopbackProxy })
  stage('拡張入りEdge起動済み')
  cleanup.push(async () => { for (const client of clients) client.close(); await browser.shutdown() })
  const options = await attach(await openTarget(browser.debugPort, `chrome-extension://${browser.extensionId}/options.html`), clients)
  await retry(() => evaluate(options, 'Boolean(globalThis.chrome?.storage?.session)'), 'Trusted extension storage did not start')
  const { page } = await openTestSite(browser, origin + '/check', clients, '本試験')

  const vaultBinding = 'A'.repeat(43)
  await evaluate(options, `chrome.storage.local.set({keyVaultSettings:{appOrigin:${JSON.stringify(origin)}},passwordCaptureVaultBinding:${JSON.stringify(vaultBinding)}})`)
  const expiresAt = Date.now() + 300_000
  await evaluate(options, `chrome.storage.session.set({unlockedVaultSession:{expiresAt:${expiresAt}}})`)
  const privateKeyExtractable = await evaluate(page, `(async () => {
    const extensionId = ${JSON.stringify(browser.extensionId)}
    const create = async () => {
      const pair = await crypto.subtle.generateKey({name:'ECDH',namedCurve:'P-256'}, false, ['deriveKey'])
      const publicRaw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))
      const publicKey = btoa(String.fromCharCode(...publicRaw)).replaceAll('+','-').replaceAll('/','_').replaceAll('=','')
      return {id:crypto.randomUUID(),publicKey,privateKeyExtractable:pair.privateKey.extractable}
    }
    globalThis.first = await create()
    globalThis.second = await create()
    globalThis.third = await create()
    const register = key => chrome.runtime.sendMessage(extensionId, {
      type:'KV_PASSWORD_CAPTURE_SESSION', id:key.id, publicKey:key.publicKey, vaultBinding:${JSON.stringify(vaultBinding)},
    })
    globalThis.registerFirst = () => register(first)
    globalThis.registerSecond = () => register(second)
    globalThis.registerThird = () => register(third)
    globalThis.replaceKey = () => register(second)
    globalThis.readLossNotice = (key, binding = ${JSON.stringify(vaultBinding)}) => chrome.runtime.sendMessage(extensionId, {
      type:'KV_PASSWORD_CAPTURE_LOSS_NOTICE', sessionId:key.id, vaultBinding:binding,
    })
    globalThis.ackLossNotice = (key, noticeId, binding = ${JSON.stringify(vaultBinding)}) => chrome.runtime.sendMessage(extensionId, {
      type:'KV_PASSWORD_CAPTURE_LOSS_ACK', sessionId:key.id, vaultBinding:binding, noticeId,
    })
    return first.privateKeyExtractable
  })()`)
  assert.equal(privateKeyExtractable, false)
  const first = await evaluate(page, 'registerFirst()')
  assert.equal(first.ok, true)
  await evaluate(options, `(async () => {
    const {passwordCaptureSession: session} = await chrome.storage.session.get('passwordCaptureSession')
    const make = (id, expiresAt, sessionId = session.id) => ({id, expiresAt, sessionId, origin:'https://example.test'})
    await chrome.storage.session.set({passwordCaptureQueue:[
      make('a', session.expiresAt), make('b', session.expiresAt), make('expired', Date.now()-1),
      make('unrelated', session.expiresAt, 'different-session')]})
  })()`)
  assert.deepEqual(await evaluate(page, 'registerFirst()'), { ok: true, expiresAt })
  assert.deepEqual(await evaluate(options,
    "chrome.storage.session.get('passwordCaptureQueue').then(x => x.passwordCaptureQueue.map(item => item.id).sort())"), ['a', 'b'])
  const rotated = await evaluate(page, 'Promise.all([replaceKey(), replaceKey()])')
  assert.deepEqual(rotated, [{ ok: true, expiresAt }, { ok: true, expiresAt }])
  const notice = await evaluate(page, 'readLossNotice(second)')
  assert.equal(notice.ok, true)
  // a and b go with the old key, and the expired row counts too: since #301 a candidate that expired unsaved is a lost value.
  assert.equal(notice.notice.discardedCount, 3)
  assert.equal(notice.notice.lostLockedCount, 0)
  assert.equal((await evaluate(page, 'readLossNotice(second, "B".repeat(43))')).notice, null)
  assert.deepEqual(await evaluate(page, 'ackLossNotice(second, "stale-notice-id")'), { ok: true, acknowledged: false })
  assert.equal((await evaluate(page, 'readLossNotice(second)')).notice.id, notice.notice.id)
  assert.deepEqual(await evaluate(page, 'registerThird()'), { ok: true, expiresAt })
  const reconnectedNotice = await evaluate(page, 'readLossNotice(third)')
  assert.equal(reconnectedNotice.notice.id, notice.notice.id)
  assert.deepEqual(await evaluate(page, `ackLossNotice(third, ${JSON.stringify(notice.notice.id)})`), { ok: true, acknowledged: true })
  assert.deepEqual(await evaluate(page, 'readLossNotice(third)'), { ok: true, notice: null })
  assert.deepEqual(await evaluate(page, 'registerSecond()'), { ok: true, expiresAt })
  assert.deepEqual(await evaluate(page, 'replaceKey()'), { ok: true, expiresAt })
  assert.equal(await evaluate(options, "chrome.storage.session.get('passwordCaptureQueue').then(x => x.passwordCaptureQueue?.length || 0)"), 0)
})
