import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

async function prepareUnlockKeyDialog() {
  const core = await import('/src/core/index.ts')
  const storage = await import('/src/storage/vaultPersistence.ts')
  const currentPhrase = `${crypto.randomUUID()}-${crypto.randomUUID()}`
  const nextPhrase = `${crypto.randomUUID()}-${crypto.randomUUID()}`
  const key = await core.generateKeyFile()
  const created = await storage.createLocalVault(currentPhrase, key)
  storage.clearVaultSession(created)
  const frame = document.createElement('iframe')
  frame.src = '/'
  frame.style.cssText = 'display:block;border:0;width:1180px;height:820px'
  document.body.style.margin = '0'
  document.body.append(frame)
  const doc = () => frame.contentDocument
  const button = text => [...doc().querySelectorAll('button')].find(node => node.textContent.trim() === text)
  const fill = (node, value) => {
    const view = frame.contentWindow
    Object.getOwnPropertyDescriptor(view.HTMLInputElement.prototype, 'value').set.call(node, value)
    node.dispatchEvent(new view.Event('input', { bubbles: true }))
  }
  const chooseFile = (input, value, name = 'saved.kvkey') => {
    const transfer = new DataTransfer()
    transfer.items.add(new File([JSON.stringify(value)], name, { type: 'application/json' }))
    input.files = transfer.files
    input.dispatchEvent(new frame.contentWindow.Event('change', { bubbles: true }))
  }
  const opened = async (phrase, keyFile) => {
    try {
      const value = await storage.unlockLocalVault(phrase, keyFile)
      storage.clearVaultSession(value.session)
      return true
    } catch { return false }
  }
  window.unlockChangeUi = {
    doc, button, currentPhrase, nextPhrase, key, fill, chooseFile, opened,
    captureDownload() {
      const view = frame.contentWindow
      const original = view.URL.createObjectURL.bind(view.URL)
      view.URL.createObjectURL = blob => {
        void blob.text().then(text => { window.unlockChangeUi.downloadedKey = JSON.parse(text) })
        return original(blob)
      }
    },
    async differentKeyWithSameId(keyFile) {
      const keyData = crypto.getRandomValues(new Uint8Array(32))
      const context = core.utf8('Key Vault Key File checksum v1\0')
      const checksum = core.toBase64Url(await core.sha256(core.concatBytes(context, core.utf8(keyFile.keyId), keyData)))
      return { ...keyFile, keyData: core.toBase64Url(keyData), checksum }
    },
    fillUnlock() {
      const form = doc().querySelector('.unlock-card')
      fill(form.querySelector('[type=password]'), currentPhrase)
      chooseFile(form.querySelector('[type=file]'), key)
    },
    fillCurrent() {
      const dialog = doc().querySelector('.change-unlock-key-dialog')
      fill(dialog.querySelector('input[autocomplete=current-password]'), currentPhrase)
      chooseFile(dialog.querySelector('input[type=file]'), key)
    },
    fillNext() {
      const dialog = doc().querySelector('.change-unlock-key-dialog')
      const inputs = dialog.querySelectorAll('input[autocomplete=new-password]')
      fill(inputs[0], nextPhrase)
      fill(inputs[1], nextPhrase)
    },
    dialogInsideWindow() {
      const box = doc().querySelector('.change-unlock-key-dialog')?.getBoundingClientRect()
      return Boolean(box && box.left >= 0 && box.top >= 0 && box.right <= 1180 && box.bottom <= 820)
    },
  }
}

test('設定から三段の窓で主鍵を替え、1180x820の中に収め、ほかの端末への注意を示す', { timeout: 180_000 }, async () => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-change-unlock-ui-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
    const run = expression => evaluate(page, expression)
    const wait = (expression, reason, timeout = 60_000) => retry(() => run(expression), reason, timeout)
    await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページ')
    await run(`void (${prepareUnlockKeyDialog.toString()})().catch(error => { window.unlockChangeUiFailure = String(error?.stack || error) })`)
    await wait("window.unlockChangeUiFailure || !!window.unlockChangeUi?.doc()?.querySelector('.unlock-card')", '試験金庫')
    assert.equal(await run('window.unlockChangeUiFailure || null'), null)
    await run('unlockChangeUi.fillUnlock()')
    await wait("unlockChangeUi.doc().querySelector('.unlock-card .keyfile-drop')?.textContent.includes('saved.kvkey')", '解錠の key ファイルの読み込み')
    await run("unlockChangeUi.button('二つの鍵で開く').click()")
    await wait("!!unlockChangeUi.button('設定')", '解錠')
    await run("unlockChangeUi.button('設定').click()")
    await wait("!!unlockChangeUi.button('金庫パスフレーズと key ファイルを変える')", '主鍵変更の入口')
    assert.deepEqual(await run("[...unlockChangeUi.doc().querySelectorAll('.security-settings-dialog > .modal-actions button')].map(node => node.textContent.trim())"), ['閉じる'])
    await run("unlockChangeUi.button('金庫パスフレーズと key ファイルを変える').click()")
    await wait("!!unlockChangeUi.doc().querySelector('.change-unlock-key-dialog')", '一段目')
    assert.equal(await run('unlockChangeUi.dialogInsideWindow()'), true)
    assert.equal(await run("unlockChangeUi.doc().querySelector('.change-unlock-key-dialog').textContent.includes('1. 今の鍵を入れる')"), true)
    assert.equal(await run("unlockChangeUi.doc().activeElement?.getAttribute('autocomplete')"), 'current-password')
    await run('unlockChangeUi.fillCurrent()')
    await wait("unlockChangeUi.button('今の鍵を確かめる')?.disabled === false", '今の key ファイルの読み込み')
    await run("unlockChangeUi.button('今の鍵を確かめる').click()")
    await wait("unlockChangeUi.doc().querySelector('.change-unlock-key-dialog').textContent.includes('2. 新しい鍵を決める')", '二段目')
    assert.equal(await run('unlockChangeUi.dialogInsideWindow()'), true)
    assert.equal(await run("unlockChangeUi.doc().activeElement?.getAttribute('autocomplete')"), 'new-password')
    await run('unlockChangeUi.fillNext()')
    await run(`(() => {
      unlockChangeUi.captureDownload()
      const replace = [...unlockChangeUi.doc().querySelectorAll('.unlock-key-choice label')]
        .find(node => node.textContent.includes('新しい key ファイルを作る'))
      replace.querySelector('input').click()
    })()`)
    await wait("!!unlockChangeUi.doc().querySelector('.change-key-entropy canvas')", 'key ファイルを作る欄')
    await run("unlockChangeUi.doc().querySelector('.change-key-entropy canvas').focus()")
    await page.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 })
    await page.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 })
    await wait("!!unlockChangeUi.button('key ファイルを作成して保存') && !unlockChangeUi.button('key ファイルを作成して保存').disabled", 'key ファイル用の乱数')
    await run("unlockChangeUi.button('key ファイルを作成して保存').click()")
    await wait('!!unlockChangeUi.downloadedKey', '保存した key ファイル')
    await run(`void (async () => {
      const wrong = await unlockChangeUi.differentKeyWithSameId(unlockChangeUi.downloadedKey)
      const input = unlockChangeUi.doc().querySelector('.unlock-key-file-create input[type=file]')
      unlockChangeUi.chooseFile(input, wrong, 'same-id-different-data.kvkey')
    })()`)
    await wait("unlockChangeUi.doc().querySelector('.change-unlock-key-dialog').textContent.includes('今作成して保存した key ファイルを選んでください')", '同じIDで異なる鍵データの拒否')
    await run(`(() => {
      const input = unlockChangeUi.doc().querySelector('.unlock-key-file-create input[type=file]')
      unlockChangeUi.chooseFile(input, unlockChangeUi.downloadedKey)
    })()`)
    await wait("unlockChangeUi.doc().querySelector('.unlock-key-file-create').textContent.includes('再読込を確認しました')", '保存した key ファイルの再読込')
    await run("unlockChangeUi.button('保存の確認へ').click()")
    await wait("unlockChangeUi.doc().querySelector('.change-unlock-key-dialog').textContent.includes('3. 保存して確かめる')", '三段目')
    assert.equal(await run('unlockChangeUi.dialogInsideWindow()'), true)
    await wait("unlockChangeUi.doc().activeElement?.type === 'checkbox'", '三段目の焦点')
    assert.equal(await run("unlockChangeUi.doc().activeElement?.type"), 'checkbox')
    assert.equal(await run("unlockChangeUi.doc().querySelector('.change-unlock-key-dialog').textContent.includes('金庫鍵を作り直して中身を暗号化し直します')"), true)
    assert.equal(await run("unlockChangeUi.doc().querySelector('.change-unlock-key-dialog').textContent.includes('今の金庫鍵を新しい二重鍵で包み直します')"), true)
    assert.equal(await run("unlockChangeUi.doc().querySelector('.change-unlock-key-dialog').textContent.includes('前の解錠鍵が漏れた疑いがある場合は、金庫鍵の作り直しが必要です。')"), true)
    await run("unlockChangeUi.doc().querySelector('.change-unlock-key-dialog input[type=checkbox]').click()")
    await run("unlockChangeUi.button('解錠の鍵を変える').click()")
    await wait("unlockChangeUi.doc().querySelector('.change-unlock-key-dialog').textContent.includes('次に開く時は新しい金庫パスフレーズ')", '変更後の案内', 120_000)
    assert.equal(await run("unlockChangeUi.doc().querySelector('.unlock-key-result').textContent.includes('この端末のPIN・Windows Hello')"), true)
    assert.equal(await run('unlockChangeUi.opened(unlockChangeUi.nextPhrase, unlockChangeUi.downloadedKey)'), true)
    assert.equal(await run('unlockChangeUi.opened(unlockChangeUi.currentPhrase, unlockChangeUi.key)'), false)
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})

test('鍵の変更が失敗したら、今の鍵と新しい鍵の入力を窓から消して一段目へ戻す', { timeout: 180_000 }, async () => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-change-unlock-fail-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
    const run = expression => evaluate(page, expression)
    const wait = (expression, reason, timeout = 60_000) => retry(() => run(expression), reason, timeout)
    await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページ')
    await run(`void (${prepareUnlockKeyDialog.toString()})().catch(error => { window.unlockChangeUiFailure = String(error?.stack || error) })`)
    await wait("window.unlockChangeUiFailure || !!window.unlockChangeUi?.doc()?.querySelector('.unlock-card')", '試験金庫')
    assert.equal(await run('window.unlockChangeUiFailure || null'), null)
    await run('unlockChangeUi.fillUnlock()')
    await wait("unlockChangeUi.doc().querySelector('.unlock-card .keyfile-drop')?.textContent.includes('saved.kvkey')", '解錠の key ファイルの読み込み')
    await run("unlockChangeUi.button('二つの鍵で開く').click()")
    await wait("!!unlockChangeUi.button('設定')", '解錠')
    await run("unlockChangeUi.button('設定').click()")
    await wait("!!unlockChangeUi.button('金庫パスフレーズと key ファイルを変える')", '主鍵変更の入口')
    await run("unlockChangeUi.button('金庫パスフレーズと key ファイルを変える').click()")
    await wait("!!unlockChangeUi.doc().querySelector('.change-unlock-key-dialog')", '一段目')
    await run('unlockChangeUi.fillCurrent()')
    await wait("unlockChangeUi.button('今の鍵を確かめる')?.disabled === false", '今の key ファイルの読み込み')
    await run("unlockChangeUi.button('今の鍵を確かめる').click()")
    await wait("unlockChangeUi.doc().querySelector('.change-unlock-key-dialog').textContent.includes('2. 新しい鍵を決める')", '二段目')
    await run('unlockChangeUi.fillNext()')
    await run("unlockChangeUi.button('保存の確認へ').click()")
    await wait("unlockChangeUi.doc().querySelector('.change-unlock-key-dialog').textContent.includes('3. 保存して確かめる')", '三段目')
    // The key is changed elsewhere first, so the dialog's current key no longer opens the vault and the change fails.
    await run(`void import('/src/features/security/changeUnlockKey.ts').then(security => security.changeUnlockKey({
      currentPassphrase: unlockChangeUi.currentPhrase, currentKeyFile: unlockChangeUi.key,
      newPassphrase: unlockChangeUi.currentPhrase + '-elsewhere', newKeyFile: unlockChangeUi.key,
    })).then(() => { window.changedElsewhere = true }, error => { window.changedElsewhere = String(error) })`)
    await wait('window.changedElsewhere', '別の所での鍵の変更', 120_000)
    assert.equal(await run('window.changedElsewhere'), true)
    await run("unlockChangeUi.doc().querySelector('.change-unlock-key-dialog input[type=checkbox]').click()")
    await run("unlockChangeUi.button('解錠の鍵を変える').click()")
    await wait("!!unlockChangeUi.doc().querySelector('.change-unlock-key-dialog .form-error')", '失敗の知らせ', 120_000)
    const after = await run(`(() => {
      const dialog = unlockChangeUi.doc().querySelector('.change-unlock-key-dialog')
      return {
        stageOne: dialog.textContent.includes('1. 今の鍵を入れる'),
        current: dialog.querySelector('input[autocomplete=current-password]')?.value ?? null,
        keyFileForgotten: dialog.textContent.includes('今の.kvkeyを選ぶ'),
        errorShown: Boolean(dialog.querySelector('.form-error')?.textContent),
      }
    })()`)
    assert.deepEqual(after, { stageOne: true, current: '', keyFileForgotten: true, errorShown: true })
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})
