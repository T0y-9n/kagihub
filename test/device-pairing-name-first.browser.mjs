import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

// Choosing the pairing JSON in the web vault used to register the device as "this device" at once: choosing
// the file started the connection with the default name, and the name and type fields only appeared after a
// failure. The person must see and set the name before anything is sent.

async function prepare(basics) {
  const { generatePairingKeyPair } = await import('/src/core/pairing.ts')
  const { base32Encode } = await import('/src/core/totp.ts')
  const { publicKey: senderPublicKey } = await generatePairingKeyPair()
  const invitation = { ...basics, senderPublicKey }
  // The invitation file carries no secret; the inviting device shows this code beside it.
  const inviteCode = base32Encode(crypto.getRandomValues(new Uint8Array(16)))
  const frame = document.createElement('iframe')
  frame.src = '/'
  document.body.append(frame)
  const doc = () => frame.contentDocument
  const button = text => [...(doc()?.querySelectorAll('button') ?? [])].find(el => el.textContent.trim().includes(text))
  // The page's own fetch is wrapped to note each URL and then called as is; failed requests do not reach
  // resource timing in Chromium, so this is the reliable count of what the screen tried to send.
  const sent = []
  const pairingRequests = () => sent.filter(name => name.includes('/devices/pair'))
  const recordFetches = () => {
    const win = frame.contentWindow
    if (win.__kvRecorded) return
    const real = win.fetch.bind(win)
    win.fetch = (input, init) => { sent.push(String(input instanceof win.Request ? input.url : input)); return real(input, init) }
    win.__kvRecorded = true
  }
  window.flow = { doc, button, pairingRequests,
    chooseInvitation() {
      recordFetches()
      const input = doc().querySelector('.keyfile-drop input[type=file]')
      const transfer = new DataTransfer()
      transfer.items.add(new File([JSON.stringify(invitation)], 'key-vault-device-pairing.json', { type: 'application/json' }))
      input.files = transfer.files
      input.dispatchEvent(new Event('change', { bubbles: true }))
    },
    setName: name => flow.fill('この端末の名前', name),
    enterCode: () => flow.fill('接続用の26文字コード', inviteCode),
    fill(text, name) {
      const label = [...doc().querySelectorAll('label')].find(el => el.textContent.includes(text))
      const input = label.querySelector('input')
      Object.getOwnPropertyDescriptor(frame.contentWindow.HTMLInputElement.prototype, 'value').set.call(input, name)
      input.dispatchEvent(new Event('input', { bubbles: true }))
    },
  }
}

test('接続用のJSONを選んでも、名前と種類を見て「既存端末へ接続」を押すまで何も送らない', { timeout: 120_000 }, async () => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    await server.listen()
    // A well-formed invitation whose sync URL is this test server: any join request shows up in the browser's own
    // resource timing, so the test needs no stand-in pairing server.
    const invitation = { format: 'key-vault-device-pairing', version: 3, role: 'member', syncBaseUrl: `http://127.0.0.1:${port}`,
      pairingId: randomUUID(), pairingCode: randomBytes(32).toString('base64url'), organizationId: randomUUID(),
      userId: randomUUID(), mode: 'new-device', targetDeviceId: null, expiresAt: new Date(Date.now() + 600_000).toISOString() }
    browser = await launchChromium({ profilePrefix: 'kv-pairing-name-', clients, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
    const run = expression => evaluate(page, expression)
    const wait = (expression, message) => retry(() => run(expression), message, 45_000)
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページの起動')
    await run(`(${prepare.toString()})(${JSON.stringify(invitation)})`)
    await wait("!!flow.button('会社の金庫に入る')", '最初の画面')
    await run("flow.button('会社の金庫に入る').click()")
    await wait("!!flow.button('信頼済み端末の接続用JSON・QRで接続')", '会社の金庫に入る方法の画面')
    await run("flow.button('信頼済み端末の接続用JSON・QRで接続').click()")
    await wait("!!flow.doc().querySelector('.keyfile-drop input[type=file]')", '接続の画面')
    await run('flow.chooseInvitation()')
    await wait("flow.doc().body.textContent.includes('接続用JSONを確認しました')", 'JSON を読んだ')
    await new Promise(resolve => setTimeout(resolve, 1500))
    assert.deepEqual(await run('flow.pairingRequests()'), [], 'JSON を選んだだけで接続を送った')
    assert.equal(await run("flow.doc().body.textContent.includes('既存端末の承認待ち')"), false)
    assert.equal(await run("[...flow.doc().querySelectorAll('label')].some(el => el.textContent.includes('この端末の名前'))"), true,
      '名前の欄が出ていない')
    assert.equal(await run("[...flow.doc().querySelectorAll('label')].some(el => el.textContent.includes('端末の種類'))"), true,
      '種類の欄が出ていない')

    await run("flow.setName('仕事用のChrome')")
    assert.equal(await run("flow.button('既存端末へ接続').disabled"), true, '26 文字コードを入れる前は接続できない')
    await run('flow.enterCode()')
    await wait("flow.button('既存端末へ接続').disabled === false", 'コードを入れると接続できる')
    assert.deepEqual(await run('flow.pairingRequests()'), [], '名前とコードを入れただけで接続を送った')
    await run("flow.button('既存端末へ接続').click()")
    await wait("flow.pairingRequests().length > 0", '押した後に接続を送る')
    const sent = await run('flow.pairingRequests()')
    assert.ok(sent.every(name => name.startsWith(`http://127.0.0.1:${port}/api/v1/devices/pair/`)), JSON.stringify(sent))
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})
