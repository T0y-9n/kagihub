import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto'
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

const executable = process.env.KV_CARD_DESKTOP_EXE
test('Windows の実行ファイルがカード署名と端末保護を照合する', { skip: !executable }, () => {
  const native = request => JSON.parse(execFileSync(executable, ['--my-number-card'], {
    input: JSON.stringify({ type: 'device', request }), encoding: 'utf8', windowsHide: true,
  }))
  const nativeHost = fileURLToPath(new URL('../broker/dist/fill-host.js', import.meta.url))
  const throughHost = request => {
    const body = Buffer.from(JSON.stringify({ type: 'my_number_card.device', request }))
    const header = Buffer.alloc(4)
    header.writeUInt32LE(body.length)
    const reply = execFileSync(process.execPath, [nativeHost], {
      input: Buffer.concat([header, body]), windowsHide: true,
      env: { ...process.env, KEY_VAULT_DESKTOP_EXE: executable },
    })
    assert.equal(reply.readUInt32LE(0), reply.length - 4)
    return JSON.parse(reply.subarray(4).toString('utf8'))
  }
  const pair = generateKeyPairSync('rsa', { modulusLength: 2048 })
  const vaultId = randomUUID()
  const userId = 'local-owner'
  const challenge = randomBytes(32)
  const message = Buffer.concat([Buffer.from(`key-vault-my-number-card-challenge-v1\0${vaultId}\0${userId}\0`), challenge])
  const proof = {
    vaultId, userId, createdAt: new Date().toISOString(), challenge: challenge.toString('base64url'),
    rsaPublicKey: pair.publicKey.export({ type: 'pkcs1', format: 'der' }).toString('base64url'),
    signature: sign('sha256', message, pair.privateKey).toString('base64url'),
  }
  const userKey = randomBytes(32).toString('base64url')
  assert.equal(throughHost({ op: 'status' }).available, true)
  const { ok, wrapped } = throughHost({ op: 'wrap', proof, userKey })
  assert.equal(ok, true)
  assert.deepEqual(Object.keys(wrapped).sort(), ['deviceSecret', 'iv', 'wrappedKey'])
  const recovered = throughHost({ op: 'unwrap', proof, wrapped })
  assert.equal(recovered.ok && recovered.userKey === userKey, true)
  assert.equal(native({ op: 'unwrap', proof: { ...proof, userId: 'another-user' }, wrapped }).ok, false)
  assert.equal(native({ op: 'unwrap', proof: { ...proof, createdAt: '2000-01-01T00:00:00.000Z' }, wrapped }).ok, false)
  assert.equal(native({ op: 'unwrap', proof, wrapped: { ...wrapped, deviceSecret: 'AAAA' } }).ok, false)
})

async function registerLegacyFixture() {
  const core = await import('/src/core/index.ts')
  const store = await import('/src/storage/vaultPersistence.ts')
  const cards = await import('/src/features/security/myNumberCardUnlock.ts')
  const phrase = crypto.randomUUID()
  const keyFile = await core.generateKeyFile()
  await store.createLocalVault(phrase, keyFile)
  const { target, userKek } = await store.deriveVerifiedLocalUserKek(phrase, keyFile)
  const pair = await crypto.subtle.generateKey(
    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true, ['sign', 'verify'],
  )
  const challenge = core.randomBytes(32)
  const publicKey = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey))
  const signature = new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', pair.privateKey, cards.myNumberCardMessage(target, challenge)))
  try {
    const entry = await cards.sealMyNumberCard({
      ...target, label: '試験用カード', createdAt: new Date().toISOString(), challenge, publicKey, signature, userKek,
    })
    cards.saveMyNumberCardRecord(cards.withMyNumberCard(null, target, entry))
  } finally { userKek.fill(0); signature.fill(0) }
  const frame = document.createElement('iframe')
  frame.src = '/'
  frame.style.cssText = 'display:block;border:0;width:100%;height:100vh'
  document.body.style.margin = '0'
  document.body.replaceChildren(frame)
  window.flow = {
    doc: () => frame.contentDocument,
    unlock() {
      const form = frame.contentDocument.querySelector('.unlock-card')
      const input = form.querySelector('input[type=password]')
      Object.getOwnPropertyDescriptor(frame.contentWindow.HTMLInputElement.prototype, 'value').set.call(input, phrase)
      input.dispatchEvent(new frame.contentWindow.Event('input', { bubbles: true }))
      const transfer = new DataTransfer()
      transfer.items.add(new File([JSON.stringify(keyFile)], 'generated.kvkey'))
      const fileInput = form.querySelector('input[type=file]')
      fileInput.files = transfer.files
      fileInput.dispatchEvent(new frame.contentWindow.Event('change', { bubbles: true }))
      form.requestSubmit()
    },
  }
}

test('端末保護のないブラウザーではカードの暗証番号を表示せず、基本解錠が使える', { timeout: 90_000 }, async () => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-card-device-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
    const run = expression => evaluate(page, expression)
    const wait = (expression, message) => retry(() => run(expression), message, 30000)
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページの起動')
    await run(`(${registerLegacyFixture.toString()})()`)
    const explanation = 'この端末では Windows の端末保護が使えないため、カードでは解錠できません'
    const card = "flow.doc().querySelector('.my-number-card-unlock')"
    await wait(`${card}?.textContent.includes(${JSON.stringify(explanation)})`, '端末保護の案内')
    assert.equal(await run(`${card}.querySelector('button').disabled && !${card}.querySelector('input')`), true)
    assert.equal(await run(`${card}.querySelector('.breach-result.warning').textContent.includes('パスフレーズと key ファイルで開けます')`), true)
    const directory = process.env.KV_CARD_SCREENSHOTS
    const capture = async (name, selector) => {
      if (!directory) return
      await mkdir(directory, { recursive: true })
      for (const width of [1366, 1180, 1000, 390]) {
        await page.send('Emulation.setDeviceMetricsOverride', { width, height: 900, deviceScaleFactor: 1, mobile: false })
        await wait(`flow.doc().defaultView.innerWidth === ${width}`, `${width} 幅`)
        await run(`${selector}.scrollIntoView({ block: 'center', behavior: 'instant' })`)
        await wait(`(() => {
          const doc = flow.doc()
          const section = ${selector}
          const heading = section.querySelector('h3, button')
          const warning = section.querySelector('.breach-result.warning')
          return [heading, warning].every(element => {
            const { x, y, width, height } = element.getBoundingClientRect()
            return height > 0 && element.contains(doc.elementFromPoint(x + width / 2, y + height / 2))
          })
        })()`, `${width} 幅で見出しと注意が見える`)
        assert.equal(await run(`${selector}.scrollWidth <= ${selector}.clientWidth + 1`), true)
        const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
        await writeFile(join(directory, `${name}-${width}.png`), Buffer.from(data, 'base64'))
      }
    }
    await capture('lock', card)
    await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 900, deviceScaleFactor: 1, mobile: false })
    await wait("flow.doc().querySelector('.unlock-card [type=submit]')?.disabled === false", '基本解錠の準備')
    await run('flow.unlock()')
    const settingsButton = "flow.doc().querySelector('button[aria-label=設定]')"
    await wait(`!!${settingsButton}`, '基本解錠')
    await run(`${settingsButton}.click()`)
    const settings = "flow.doc().querySelector('.my-number-card-setting')"
    await wait(`!!${settings}?.querySelector('.settings-availability')?.textContent.includes('デスクトップアプリか、鍵ハブ拡張')`, 'カード設定の案内')
    assert.equal(await run(`!${settings}.querySelector('input[type=password]')`), true)
    assert.equal(await run(`!${settings}.textContent.includes(${JSON.stringify(explanation)})`), true, '読む物が無いだけの時に、端末保護のせいにしない')
    await wait("flow.doc().defaultView.getComputedStyle(flow.doc().querySelector('.security-settings-dialog')).opacity === '1'", '設定画面の表示')
    await capture('settings', settings)
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})
