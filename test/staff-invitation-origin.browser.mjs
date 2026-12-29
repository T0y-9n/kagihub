import assert from 'node:assert/strict'
import { randomBytes, randomUUID, webcrypto } from 'node:crypto'
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'

const WARNING = '鍵ハブ: この同期先は暗号化された通信（https）ではありません'
const SCREENSHOTS = process.env.KV_STAFF_INVITATION_SCREENSHOTS

test('スタッフ招待の同期先を接続前に表示し、接続先を変えると招待コードの確認をやり直す', { timeout: 120_000 }, async t => {
  assert.equal(await xserverPhpAvailable(), true, 'WSL の PHP と MariaDB が必要です')
  const port = await freePort()
  const origin = `http://127.0.0.1:${port}`
  const php = await startXServerPhp(t, { allowedOrigins: [origin] })
  const organizationId = randomUUID()
  const ownerUserId = randomUUID()
  const ownerToken = randomBytes(32).toString('base64url')
  await php.install({ format: 'key-vault-xserver-bootstrap', version: 1, bootstrap: {
    organizationId, organizationName: 'スタッフ招待試験', ownerUserId, ownerDeviceId: randomUUID(),
    ownerEmail: 'owner@example.test', ownerDisplayName: 'Owner', ownerDeviceName: 'Owner device', ownerDeviceToken: ownerToken,
    encryptedManagementKey: { recipientType: 'user', recipientId: ownerUserId, algorithm: 'AES-GCM',
      iv: randomBytes(12).toString('base64url'), ciphertext: randomBytes(48).toString('base64url') },
  } })
  const issue = await fetch(`${php.baseUrl}/v1/owner/invitations`, {
    method: 'POST', headers: { Authorization: `Bearer ${ownerToken}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'staff@example.test', displayName: 'Staff', role: 'member', protocolVersion: 2 }),
  })
  assert.equal(issue.status, 201)
  const issued = await issue.json()
  const keyPair = await webcrypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits'])
  const invitation = {
    format: 'key-vault-staff-invitation', version: 2, syncBaseUrl: php.baseUrl, organizationId, ownerUserId,
    ownerPublicKey: Buffer.from(await webcrypto.subtle.exportKey('raw', keyPair.publicKey)).toString('base64url'),
    userId: issued.userId, role: 'member', invitationId: issued.id, invitationCode: issued.code, expiresAt: issued.expiresAt,
  }
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  await server.listen()
  t.after(() => server.close())
  const clients = []
  const browser = await launchChromium({ profilePrefix: 'kv-staff-invitation-', clients, headless: true, withExtension: false })
  t.after(async () => { for (const client of clients) client.close(); await browser.shutdown() })
  const page = await attach(await openTarget(browser.debugPort, 'about:blank'), clients, ['Page', 'Runtime', 'Network'])
  let claimRequests = 0
  page.on('Network.requestWillBeSent', ({ request }) => {
    if (new URL(request.url).pathname.endsWith('/claim') && request.method === 'POST') claimRequests += 1
  })
  await page.send('Page.navigate', { url: origin })
  const run = expression => evaluate(page, expression)
  const wait = (expression, label) => retry(() => run(expression), label)
  const start = 'findButton("本人用の初回設定を開始")'
  const codeInput = '.pairing-join-fields input[autocomplete=off]'
  const load = packet => run(`(() => {
    const input = document.querySelector('.staff-onboarding-card input[type=file]')
    const data = new DataTransfer()
    data.items.add(new File([${JSON.stringify(JSON.stringify(packet))}], 'staff.json', { type: 'application/json' }))
    input.files = data.files
    input.dispatchEvent(new Event('change', { bubbles: true }))
  })()`)
  const enterCode = () => run(`(async () => {
    const { toCrockfordBase32 } = await import('/src/core/encoding.ts')
    const input = document.querySelector(${JSON.stringify(codeInput)})
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, toCrockfordBase32(crypto.getRandomValues(new Uint8Array(16))))
    input.dispatchEvent(new Event('input', { bubbles: true }))
  })()`)
  const show = url => wait(`document.querySelector('.staff-invitation-destination bdi')?.textContent === ${JSON.stringify(url)}`, '同期先を表示する')
  const resize = (width, height = width === 390 ? 844 : 840) => page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
  const capture = async name => {
    if (!SCREENSHOTS) return
    await page.send('Runtime.evaluate', { expression: 'new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))', awaitPromise: true })
    const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
    await writeFile(join(SCREENSHOTS, `${name}.png`), Buffer.from(data, 'base64'))
  }
  if (SCREENSHOTS) await mkdir(SCREENSHOTS, { recursive: true })
  await wait('location.origin === ' + JSON.stringify(origin) + ' && document.readyState === "complete"', '鍵ハブを起動する')
  await run('window.findButton = text => [...document.querySelectorAll("button")].find(button => button.textContent.includes(text))')
  await wait('!!findButton("会社の金庫に入る")', '初期設定を開く')
  await run('findButton("会社の金庫に入る").click()')
  await wait('!!findButton("スタッフとして初めて登録")', 'スタッフ登録を開く')
  await run('findButton("スタッフとして初めて登録").click()')
  await wait(`!!${start}`, '招待の読み込みを表示する')

  const tlsPreview = 'https://vault.example.test:8443/company/api'
  await load({ ...invitation, syncBaseUrl: tlsPreview })
  await show(tlsPreview)
  assert.equal(await run('!!document.querySelector(".staff-invitation-warning")'), false)
  for (const width of [1366, 1180, 1000, 390]) {
    await resize(width)
    assert.equal(await run('document.querySelector(".staff-invitation-destination").scrollWidth <= document.querySelector(".staff-invitation-destination").clientWidth'), true)
    await capture(`staff-invitation-https-${width}`)
  }
  await enterCode()
  await wait(`!${start}.disabled`, '既存の開始ボタンを有効にする')
  assert.equal(claimRequests, 0)

  const httpPreview = 'http://vault.example.test:8080/company/api'
  await load({ ...invitation, syncBaseUrl: httpPreview })
  await show(httpPreview)
  assert.equal(await run('document.querySelector(".staff-invitation-warning").textContent'), WARNING)
  assert.equal(await run(`document.querySelector(${JSON.stringify(codeInput)}).value`), '')
  await resize(1180)
  await capture('staff-invitation-http-1180')
  await enterCode()
  assert.equal(await run(`${start}.disabled`), true)
  assert.equal(claimRequests, 0)

  await load(invitation)
  await show(php.baseUrl)
  assert.equal(await run('!!document.querySelector(".staff-invitation-warning")'), false)
  await enterCode()
  await wait(`!${start}.disabled`, '実際の招待で開始ボタンを有効にする')
  await run(`${start}.click()`)
  await wait('!!document.querySelector(".staff-onboarding-stage .fingerprint strong")', '実サーバーから招待を受理する')
  assert.match(await run('document.querySelector(".staff-onboarding-stage .fingerprint strong").textContent'), /^\d{6}$/u)
  assert.equal(claimRequests, 1)
})
