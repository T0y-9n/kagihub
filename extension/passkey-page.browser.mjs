import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { createServer } from 'node:http'
import test from 'node:test'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from './e2e/harness.mjs'

// A user signed in to Amazon with Key-Vault and was asked twice whether to use the account
// (2026-12-04 10:20). A sign-in page asks the browser for passkeys with mediation 'conditional' as
// soon as it opens (to offer them in the username field's autofill), and asks again when the user
// presses the passkey button. Only the second is the user choosing to sign in.
// This runs extension/passkey-page.js in a real headless browser page and counts the requests it
// hands to Key-Vault.
const script = await readFile(new URL('./passkey-page.js', import.meta.url), 'utf8')

test('passkey-page.js hands KagiHub only the sign-in the user asked for, not the page-load autofill query', { timeout: 120_000 }, async () => {
  const port = await freePort()
  const server = createServer((_, response) => { response.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }); response.end('<!doctype html><title>passkey</title>') })
  await new Promise(resolve => server.listen(port, '127.0.0.1', resolve))
  const clients = []
  let browser
  try {
    browser = await launchChromium({ profilePrefix: 'kv-passkey-page-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/`), clients)
    const run = expression => evaluate(page, expression)
    await retry(() => run("document.readyState === 'complete' && document.title === 'passkey'"), '試験の頁')
    await run(`window.kvRequests = []; window.addEventListener('key-vault-passkey-request', event => window.kvRequests.push(event.detail.request)); ${script}`)
    const ask = mediation => `(() => {
      const controller = new AbortController()
      const options = { publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), rpId: '127.0.0.1', allowCredentials: [] }, signal: controller.signal }
      ${mediation ? `options.mediation = '${mediation}'` : ''}
      void navigator.credentials.get(options).catch(() => undefined)
      setTimeout(() => controller.abort(), 1500)
      return true
    })()`

    await run(ask('conditional'))
    await new Promise(resolve => setTimeout(resolve, 2000))
    assert.equal(await run('window.kvRequests.length'), 0, '頁を開いた時の控えめな問い合わせ（conditional）では鍵ハブに聞かない')

    await run(ask(null))
    await retry(() => run('window.kvRequests.length === 1'), 'ボタンを押した時のサインインは鍵ハブに渡る')
    assert.equal(await run("window.kvRequests[0].type"), 'passkey.get')

    const create = `(() => {
      void navigator.credentials.create({ publicKey: {
        rp: { name: 'KagiHub test' },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: 'alice', displayName: 'Alice' },
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        authenticatorSelection: { userVerification: 'required' },
      } }).catch(() => undefined)
      return true
    })()`
    await run(create)
    await retry(() => run('window.kvRequests.length === 2'), '登録時の依頼')
    assert.equal(await run("window.kvRequests[1].type"), 'passkey.create')
    assert.equal(await run('window.kvRequests[1].user_verification'), true)
  } finally {
    for (const client of clients) client.close?.()
    await browser?.shutdown?.()
    await new Promise(resolve => server.close(resolve))
  }
})
