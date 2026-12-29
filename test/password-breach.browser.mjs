import assert from 'node:assert/strict'
import { createHash, randomUUID } from 'node:crypto'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

// Generated entries only. "password" is the public textbook leaked password; the other value is fresh.
function entry(space, id, title, password) {
  return { space, id, title, kind: 'login', parentId: null, description: '', environment: 'local', ownerLabel: '',
    url: '', tags: [], favorite: false, updatedAt: '', fields: [
      { id: 'pw', label: 'パスワード', purpose: 'password', value: password, sensitive: true, autofill: true }] }
}

test('セキュリティ画面の漏えい照合は先頭 5 文字だけを送り、漏えいの件数を一目で出し、二度押しでも一度だけ問い合わせる', { timeout: 180_000 }, async () => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    const fresh = `${randomUUID()}Aa!`
    const entries = [entry('personal', 'a', '漏えいA', 'password'), entry('shared', 'b', '漏えいB', 'password'),
      entry('personal', 'c', '新しい値', fresh)]
    const hashes = ['password', fresh].map(value => createHash('sha1').update(value).digest('hex').toUpperCase())
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-breach-browser-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/`), clients, ['Runtime', 'Network'])
    const sent = []
    page.on('Network.requestWillBeSent', ({ request }) => { if (request.url.includes('pwnedpasswords')) sent.push(request) })
    const run = expression => evaluate(page, expression)
    const wait = (expression, message) => retry(() => run(expression), message, 60_000)
    await wait("document.readyState === 'complete' && !!document.querySelector('#root')?.childElementCount", 'アプリの起動')
    await run(`import('/test/security-dialog-host.tsx').then(({ mountSecurityDialog }) => {
      const host = document.createElement('div'); document.body.append(host); window.breachHost = host
      mountSecurityDialog(host, ${JSON.stringify(entries)}) })`)
    const button = "[...breachHost.querySelectorAll('button')].find(el => el.textContent.trim() === '漏えいを照合する')"
    await wait(`!!${button}`, 'セキュリティ画面')
    const before = await run('breachHost.textContent')
    assert.equal(before.includes('先頭5文字'), true, '押す前に何を送るかを書く')

    await run(`(() => { const b = ${button}; b.click(); b.click(); return true })()`)
    await wait("breachHost.textContent.includes('2件のパスワードが漏えいしている可能性があります')", '照合の結果')
    const text = await run('breachHost.textContent')
    assert.equal(text.includes('漏えいA') && text.includes('漏えいB'), true, '漏えいした項目を名指しする')
    assert.equal(text.includes('新しい値'), false, '漏えいしていない項目は並べない')
    assert.match(text, /3件を照合/, '照合した件数を出す')
    assert.equal(text.includes(fresh) || text.includes('password'), false, '画面にパスワードの値を出さない')

    // The Add-Padding header makes the browser send a CORS preflight (OPTIONS) first; it carries the same URL.
    const gets = sent.filter(request => request.method === 'GET')
    assert.equal(gets.length, 2, '先頭 5 文字ごとに 1 回だけ問い合わせる（同じ値の 2 件と二度押しで増やさない）')
    for (const request of sent) {
      assert.match(request.url, /^https:\/\/api\.pwnedpasswords\.com\/range\/[0-9A-F]{5}$/, '送るのは先頭 5 文字だけ')
      for (const hash of hashes) assert.equal(request.url.includes(hash.slice(5)), false, 'ハッシュの残りを送らない')
      assert.equal(JSON.stringify(request).includes(fresh), false, '通信にパスワードを載せない')
    }
    assert.deepEqual(gets.map(request => request.url.slice(-5)).sort(), hashes.map(hash => hash.slice(0, 5)).sort())
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})
