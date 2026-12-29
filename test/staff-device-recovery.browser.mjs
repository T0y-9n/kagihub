import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'
import { startXServerPhp, xserverPhpAvailable } from './xserver-php.environment.mjs'

async function verifyRecoveredVault() {
  const {
    decryptConfirmedDeviceTransfer, decryptVaultEnvelope, deriveUserKek, encryptConfirmedDeviceTransfer,
    encryptVaultDocument, generateDeviceToken, generateKeyFile, generatePairingKeyPair,
    generateSpaceDek, readKeyFileSecret, wrapSpaceKey, toBase64Url,
  } = await import('/src/core/index.ts')
  const { signTransferConfirmation } = await import('/src/core/transferAuthentication.ts')
  const { recoverySharedDestination } = await import('/src/core/staffDeviceRecovery.ts')
  const { sealVaultRotationEnvelope } = await import('/src/core/vaultRotationEnvelope.ts')
  const { verifySyncRevision, withSyncRevision } = await import('/src/core/syncRevision.ts')
  const { unlockPairedDeviceTransfer } = await import('/src/storage/vaultPersistence.ts')
  const passphrase = 'staff recovery test passphrase'
  const keyFile = await generateKeyFile()
  const { key: originalKek, kdf } = await deriveUserKek(passphrase, await readKeyFileSecret(keyFile))
  const { key: ownerKek, kdf: ownerKdf } = await deriveUserKek('different owner passphrase', await readKeyFileSecret(await generateKeyFile()))
  const [organizationId, userId, ownerUserId, deviceId, transferId] = Array.from({ length: 5 }, () => crypto.randomUUID())
  const [sender, recipient, otherDevice] = await Promise.all([generatePairingKeyPair(), generatePairingKeyPair(), generatePairingKeyPair()])
  const deviceSigner = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])
  const publicKey = toBase64Url(new Uint8Array(await crypto.subtle.exportKey('raw', deviceSigner.publicKey)))
  const sharedDek = generateSpaceDek()
  const personalDek = generateSpaceDek()
  const issuedAt = new Date().toISOString()
  const expiresAt = Date.now() + 600_000
  const personal = { userId, role: 'member' }
  const transcript = {
    version: 2, purpose: 'device-pairing', pairingMode: 'new-device', staffRecovery: true,
    organizationId, transferId, syncBaseUrl: 'http://127.0.0.1', expiresAt,
    sender: { ...personal, publicKey: sender.publicKey },
    recipient: { ...personal, deviceId, publicKey: recipient.publicKey },
    recipientDeviceName: 'Recovery test device', recipientSigningKey: { publicKey, generation: 1 },
  }
  async function makeSpace(name, dek, kek, recipientId, params, revision) {
    const spaceId = crypto.randomUUID()
    const document = { schemaVersion: 1, vaultId: spaceId, spaceId, name, createdAt: issuedAt, updatedAt: issuedAt,
      entries: [], tombstones: [], changes: [], settings: {} }
    const wrap = await wrapSpaceKey(dek, kek, 'user', recipientId, spaceId)
    const envelope = await withSyncRevision(dek, await encryptVaultDocument(document, dek, [wrap], params, 2), revision)
    return { spaceId, revision, envelope }
  }
  // The current shared envelope contains only the Owner's user wrap after rotation.
  const shared = await makeSpace('Current shared vault', sharedDek, ownerKek, ownerUserId, ownerKdf, 2)
  const personalSpace = await makeSpace('Original personal vault', personalDek, originalKek, userId, kdf, 1)
  const transfer = { format: 'key-vault-device-transfer-plaintext', version: 1, organizationId, userId, ownerUserId,
    role: 'member', deviceId, deviceToken: generateDeviceToken(), syncBaseUrl: transcript.syncBaseUrl,
    issuedAt, expiresAt: new Date(expiresAt).toISOString(), spaces: { shared, personal: personalSpace } }
  transfer.recoverySharedKey = await sealVaultRotationEnvelope(sharedDek, recoverySharedDestination(transfer), recipient.publicKey)
  const secret = crypto.getRandomValues(new Uint8Array(16))
  const recipientConfirmation = await signTransferConfirmation(secret, 'recipient', transcript)
  const senderConfirmation = await signTransferConfirmation(secret, 'sender', transcript)
  const encrypted = await encryptConfirmedDeviceTransfer(transfer, sender, transcript, secret, recipientConfirmation)
  const received = await decryptConfirmedDeviceTransfer(encrypted, recipient, transcript, secret, senderConfirmation)
  const rejectsWrongCredentials = await unlockPairedDeviceTransfer(received, 'wrong passphrase here', keyFile, recipient)
    .then(() => false, () => true)
  const rejectsWrongDevice = await unlockPairedDeviceTransfer(received, passphrase, keyFile, otherDevice)
    .then(() => false, () => true)
  const { session } = await unlockPairedDeviceTransfer(received, passphrase, keyFile, recipient)
  const sharedDocument = await decryptVaultEnvelope(session.shared.envelope, session.shared.dek)
  const proofValid = await verifySyncRevision(session.shared.dek, session.shared.envelope, 2)
  const originalProofValid = await verifySyncRevision(session.shared.dek, shared.envelope, 2)
  return {
    rejectsWrongCredentials, rejectsWrongDevice, proofValid, originalProofValid, name: sharedDocument.name,
    userWrap: session.shared.envelope.wrappedKeys.find(wrap => wrap.recipientId === userId)?.kdf?.salt === kdf.salt,
  }
}

test('Chromium opens a recovered shared vault with the original staff credentials', { timeout: 60_000 }, async t => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  await server.listen()
  t.after(() => server.close())
  const clients = []
  const browser = await launchChromium({ profilePrefix: 'kv-staff-recovery-', clients, headless: true, withExtension: false })
  t.after(async () => {
    for (const client of clients) client.close()
    await browser.shutdown()
  })
  const page = await attach(await openTarget(browser.debugPort, 'about:blank'), clients, ['Runtime', 'Page'])
  const url = `http://127.0.0.1:${port}/robots.txt`
  const navigate = await page.send('Page.navigate', { url })
  assert.equal(navigate.errorText, undefined)
  await retry(() => evaluate(page, `location.href === ${JSON.stringify(url)} && document.readyState === 'complete'`),
    '復旧試験のページを読み込む', 15_000)
  assert.deepEqual(await evaluate(page, `(${verifyRecoveredVault.toString()})()`),
    { rejectsWrongCredentials: true, rejectsWrongDevice: true, proofValid: true, originalProofValid: true,
      name: 'Current shared vault', userWrap: true })
})

test('the new device displays the six-digit check from a real PHP recovery invitation', { timeout: 120_000 }, async t => {
  assert.equal(await xserverPhpAvailable(), true, 'WSL の PHP / MariaDB が必要です')
  const port = await freePort()
  const origin = `http://127.0.0.1:${port}`
  const php = await startXServerPhp(t, { allowedOrigins: [origin] })
  const [organizationId, ownerUserId, ownerDeviceId, staffId] = Array.from({ length: 4 }, () => randomUUID())
  const ownerToken = randomBytes(32).toString('base64url')
  await php.install({ format: 'key-vault-xserver-bootstrap', version: 1, bootstrap: {
    organizationId, organizationName: 'Staff recovery UI test', ownerUserId, ownerDeviceId,
    ownerEmail: 'owner@example.test', ownerDisplayName: 'Owner', ownerDeviceName: 'Owner device', ownerDeviceToken: ownerToken,
    encryptedManagementKey: { recipientType: 'user', recipientId: ownerUserId, algorithm: 'AES-GCM',
      iv: randomBytes(12).toString('base64url'), ciphertext: randomBytes(48).toString('base64url') },
  } })
  await php.execute(`INSERT INTO users (user_id, organization_id, email, display_name, role, status, created_at)
    VALUES ('${staffId}', '${organizationId}', 'staff@example.test', 'Staff', 'member', 'active', '${new Date().toISOString()}')`)
  const ownerHeaders = { Authorization: `Bearer ${ownerToken}`, 'Content-Type': 'application/json' }
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  await server.listen()
  const clients = []
  let browser
  try {
    browser = await launchChromium({ profilePrefix: 'kv-staff-recovery-ui-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, 'about:blank'), clients, ['Runtime', 'Page'])
    const navigate = await page.send('Page.navigate', { url: `${origin}/` })
    assert.equal(navigate.errorText, undefined)
    const run = expression => evaluate(page, expression)
    const wait = (expression, message) => retry(() => run(expression), message, 20_000)
    const button = text => [...document.querySelectorAll('button')].find(element => element.textContent.includes(text))
    await wait(`location.origin === ${JSON.stringify(origin)} && document.readyState === 'complete'`, '鍵ハブの画面を読み込む')
    await run(`window.findRecoveryButton = ${button.toString()}`)
    await wait("!!findRecoveryButton('会社の金庫に入る')", '初期設定の画面')
    await run("findRecoveryButton('会社の金庫に入る').click()")
    await wait("!!findRecoveryButton('信頼済み端末の接続用JSON・QRで接続')", '端末追加の開始画面')
    await run("findRecoveryButton('信頼済み端末の接続用JSON・QRで接続').click()")
    await wait("!!document.querySelector('.keyfile-drop input[type=file]')", '招待ファイルの入力')
    const ownerPage = await attach(await openTarget(browser.debugPort, 'about:blank'), clients, ['Runtime', 'Page'])
    const ownerUrl = origin + '/'
    await ownerPage.send('Page.navigate', { url: ownerUrl })
    const ownerRun = expression => evaluate(ownerPage, expression)
    await retry(() => ownerRun(`location.href === ${JSON.stringify(ownerUrl)} && document.readyState === 'complete'`),
      '管理者の試験ページを読み込む', 15_000)
    await ownerRun(`(async () => {
      const dependencies = performance.getEntriesByType('resource').map(entry => entry.name)
      const react = await import(dependencies.find(url => new URL(url).pathname.endsWith('/react.js')))
      const reactDom = await import(dependencies.find(url => new URL(url).pathname.endsWith('/react-dom_client.js')))
      const { createElement } = react.default ?? react
      const { createRoot } = reactDom.default ?? reactDom
      await import('/src/App.css')
      const { generateKeyFile } = await import('/src/core/index.ts')
      const { createLocalVault, readLocalVaultUnlockTarget } = await import('/src/storage/vaultPersistence.ts')
      const { storePairedVaultSyncConfig } = await import('/src/sync/vaultSync.ts')
      const { confirmWithWindowsHello } = await import('/src/features/security/windowsHello.ts')
      const { DevicePairingDialog } = await import('/src/components/DevicePairingDialog.tsx')
      const session = await createLocalVault('isolated owner test passphrase', await generateKeyFile())
      const target = await readLocalVaultUnlockTarget()
      Object.assign(session.identity = { ...session.identity }, ${JSON.stringify({ organizationId, userId: ownerUserId, ownerUserId })})
      await storePairedVaultSyncConfig(${JSON.stringify(php.baseUrl)}, ${JSON.stringify(ownerToken)}, session)
      const mount = document.createElement('div')
      document.body.replaceChildren(mount)
      createRoot(mount).render(createElement(DevicePairingDialog, { session,
        recoveryStaff: ${JSON.stringify({ id: staffId, role: 'member', displayName: '復旧を依頼したスタッフ' })},
        confirmRecoveryWithHello: check => confirmWithWindowsHello(target, check),
      }))
    })()`)
    await retry(() => ownerRun("!!document.querySelector('.pairing-intro .primary')"), '管理者の復旧ダイアログ', 15_000)
    await ownerRun("document.querySelector('.pairing-intro .primary').click()")
    await retry(() => ownerRun("!!document.querySelector('.pairing-qr svg')"), '管理者の復旧用QR', 15_000)
    const { invitation, inviteCode } = await ownerRun(`(async () => {
      const { readQrFromFile } = await import('/src/features/qr/qrScanner.ts')
      const svg = document.querySelector('.pairing-qr svg')
      const image = new Image()
      image.src = 'data:image/svg+xml,' + encodeURIComponent(svg.outerHTML)
      await image.decode()
      const canvas = document.createElement('canvas')
      canvas.width = canvas.height = 1200
      canvas.getContext('2d').drawImage(image, 0, 0, 1200, 1200)
      const blob = await new Promise(resolve => canvas.toBlob(resolve))
      return JSON.parse(await readQrFromFile(new File([blob], 'invitation.png', { type: blob.type })))
    })()`)
    await run(`(() => {
      const input = document.querySelector('.keyfile-drop input[type=file]')
      const transfer = new DataTransfer()
      transfer.items.add(new File([JSON.stringify(${JSON.stringify(invitation)})], 'pairing.json', { type: 'application/json' }))
      input.files = transfer.files
      input.dispatchEvent(new Event('change', { bubbles: true }))
    })()`)
    await wait("[...document.querySelectorAll('input')].some(element => element.maxLength === 26)", '復旧招待の認識')
    await run(`(async () => {
      const input = [...document.querySelectorAll('input')].find(element => element.maxLength === 26)
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, ${JSON.stringify(inviteCode)})
      input.dispatchEvent(new Event('input', { bubbles: true }))
    })()`)
    assert.equal(await run("findRecoveryButton('復旧の承認を依頼')?.disabled"), true)
    const recoveryDeviceName = '復旧用の検証端末'
    await run(`(() => {
      const input = document.querySelector('.pairing-join-fields input')
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, ${JSON.stringify(recoveryDeviceName)})
      input.dispatchEvent(new Event('input', { bubbles: true }))
    })()`)
    await wait("findRecoveryButton('復旧の承認を依頼')?.disabled === false", '復旧招待の準備')
    await run("findRecoveryButton('復旧の承認を依頼').click()")
    await wait("document.body.innerText.includes('管理者の承認待ち')", '復旧照合の画面')
    const status = await fetch(`${php.baseUrl}/v1/devices/pair/${invitation.pairingId}`, { headers: ownerHeaders })
    assert.equal(status.status, 200)
    const { newDevice } = await status.json()
    assert.equal(newDevice.deviceName, recoveryDeviceName)
    assert.equal(await run("document.querySelector('.device-recovery-comparison dd')?.textContent"), newDevice.deviceName)
    const shownCode = await run("document.querySelector('.device-recovery-comparison strong')?.textContent")
    assert.match(shownCode, /^\d{3} \d{3}$/u)
    const code = await run(`(async () => {
      const { recoveryDeviceKey } = await import('/src/core/staffDeviceRecovery.ts')
      return (await recoveryDeviceKey(${JSON.stringify(newDevice.signingPublicKey)})).comparisonCode
    })()`)
    assert.equal(shownCode.replace(' ', ''), code)
    await retry(() => ownerRun("!!document.querySelector('.device-recovery-comparison strong')"), '管理者の照合番号', 15_000)
    assert.equal(await ownerRun("document.querySelector('.device-recovery-comparison strong').textContent"), shownCode)
    assert.equal(await ownerRun("document.querySelector('.device-recovery-comparison dd').textContent"), recoveryDeviceName)
    assert.match(await ownerRun("document.querySelector('.pairing-stage .primary').textContent"), /Windows Hello/u)

    const output = process.env.KV_RECOVERY_SCREENSHOTS
    if (output) {
      await mkdir(output, { recursive: true })
      for (const width of [390, 830, 1024, 1366]) {
        await page.send('Emulation.setDeviceMetricsOverride', { width, height: 820, deviceScaleFactor: 1, mobile: false })
        assert.equal(await run('document.documentElement.scrollWidth <= window.innerWidth'), true)
        const screenshot = await page.send('Page.captureScreenshot', { format: 'png' })
        await writeFile(join(output, `recipient-waiting-${width}.png`), Buffer.from(screenshot.data, 'base64'))
      }
      for (const width of [390, 1366]) {
        await ownerPage.send('Emulation.setDeviceMetricsOverride', { width, height: 820, deviceScaleFactor: 1, mobile: false })
        assert.equal(await ownerRun(`(() => {
          const panel = document.querySelector('.pairing-dialog')
          return panel.scrollWidth <= panel.clientWidth
        })()`), true)
        const screenshot = await ownerPage.send('Page.captureScreenshot', { format: 'png' })
        await writeFile(join(output, `owner-approval-${width}.png`), Buffer.from(screenshot.data, 'base64'))
      }
    }
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})
