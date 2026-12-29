import assert from 'node:assert/strict'
import { mkdir, readdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

// Someone with no company server and none of the publisher's other apps installs Key-Vault: a brand-new browser
// profile, driven only through the screen, from the first question to opening the vault a second time.
const IN_HOUSE = /Code:Rei|CodeWorks|XServer|Mail-Thunder|ryuko/i

test('会社のサーバーを持たない人が、金庫を作り、登録し、施錠して開き直す', { timeout: 90_000 }, async () => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  const shots = process.env.KV_FIRST_USE_SCREENSHOTS
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-first-use-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/`), clients)
    const run = expression => evaluate(page, expression)
    const wait = (expression, message) => retry(() => run(expression), message, 20_000)
    const click = async (scope, label) => {
      const target = `[...document.querySelectorAll(${JSON.stringify(scope)})].find(node => node.textContent.trim().includes(${JSON.stringify(label)}) || node.getAttribute('aria-label') === ${JSON.stringify(label)})`
      await wait(`!!(${target}) && !(${target}).disabled`, `「${label}」を押せる`)
      await run(`(${target}).click()`)
    }
    const fill = (selector, value) => run(`(() => {
      for (const input of document.querySelectorAll(${JSON.stringify(selector)})) {
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, ${value})
        input.dispatchEvent(new Event('input', { bubbles: true }))
      }
    })()`)
    const problems = []
    const look = async name => {
      const lines = await run(`(() => {
        const parts = document.body.innerText.split(String.fromCharCode(10))
        for (const node of document.querySelectorAll('[aria-label],[title],[placeholder]'))
          if (node.getClientRects().length) parts.push(node.getAttribute('aria-label') ?? '', node.title ?? '', node.placeholder ?? '')
        return parts
      })()`)
      for (const line of lines) if (IN_HOUSE.test(line)) problems.push(`${name}: ${line.trim()}`)
      if (!shots) return
      await mkdir(shots, { recursive: true })
      const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
      await writeFile(join(shots, `${name}.png`), Buffer.from(data, 'base64'))
    }
    await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })

    await wait("!!document.querySelector('.setup-start-card')", '最初の選択')
    await look('01-start')
    await click('.setup-choice', '新しく金庫を作る')
    await run('void (window.testPassphrase = crypto.randomUUID())')
    await wait("!!document.querySelector('.setup-create-card')", '作成の画面')
    await fill('.setup-create-card [autocomplete=new-password]', 'window.testPassphrase')
    await run("document.querySelector('.setup-create-card canvas').dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }))")
    await look('02-create')
    const downloads = join(browser.profileDirectory, 'first-use-downloads')
    await mkdir(downloads)
    await page.send('Page.setDownloadBehavior', { behavior: 'allow', downloadPath: downloads })
    await click('.setup-key-button', 'key ファイルを作成して保存')
    const keyFile = await retry(async () => (await readdir(downloads)).find(name => name.endsWith('.kvkey')), '保存された key ファイル')
    const choose = async selector => {
      await wait(`!!document.querySelector(${JSON.stringify(selector)})`, 'key ファイルの欄')
      const { result } = await page.send('Runtime.evaluate', { expression: `document.querySelector(${JSON.stringify(selector)})` })
      await page.send('DOM.setFileInputFiles', { objectId: result.objectId, files: [join(downloads, keyFile)] })
    }
    await choose('.setup-verify input')
    await click('.setup-create-card [type=submit]', '二重鍵で金庫を作成')
    await wait("!!document.querySelector('.topbar')", '作った金庫が開く')
    await look('03-empty')

    await click('.space-switch button', '個人の金庫')
    await wait("!!document.querySelector('.list-pane button.primary')", '個人の金庫の入口')
    await look('04-personal')
    await click('.list-pane button.primary', '')
    await wait("!!document.querySelector('.entry-dialog')", '登録の画面')
    await look('05-entry')
    await fill('.entry-dialog input[required]', "'はじめての登録'")
    await run("document.querySelector('.entry-dialog').requestSubmit()")
    await wait("!document.querySelector('.entry-dialog') && document.body.innerText.includes('はじめての登録')", '登録が一覧に出る')
    await look('06-saved')

    await click('.sync-chip', '同期: 未設定')
    await wait("!!document.querySelector('.sync-dialog')", '同期の設定')
    await look('07-sync')
    await fill('.sync-dialog input[type=url]', "'https://vault.example.com/api'")
    await fill('.sync-dialog input[type=email]', "'owner@example.com'")
    await fill('.sync-dialog input[required]:placeholder-shown', "'はじめての会社'")
    await click('.sync-dialog button.primary', '設定ファイルを作る')
    await wait("!!document.querySelector('.bootstrap-ready')", 'サーバーに置く設定ファイルができる')
    await look('07-sync-ready')
    await click('.sync-dialog .modal-header button', '閉じる')

    await click('.topbar button[aria-label="設定"]', '設定')
    await wait("!!document.querySelector('.settings-section-nav')", '設定')
    const sections = await run("[...document.querySelectorAll('.settings-section-nav [aria-controls]')].map(node => node.getAttribute('aria-controls'))")
    assert.ok(sections.length > 3)
    for (const id of sections) {
      await run(`document.querySelector('.settings-section-nav [aria-controls=${id}]').click()`)
      await wait(`!document.getElementById('${id}').hidden`, id)
      await look(`08-${id}`)
    }
    await run("document.querySelector('.settings-section-nav [aria-controls=settings-section-unlock]').click()")
    const card = "document.querySelector('.my-number-card-setting').innerText"
    await wait(`/デスクトップアプリか、鍵ハブ拡張/.test(${card})`, 'ブラウザだけの人に、カードを使うために要る物を伝える')
    assert.doesNotMatch(await run(card), /端末保護が使えない/)
    await click('.security-settings-dialog > .modal-actions button', '閉じる')

    await click('.topbar button[aria-label="ロック"]', 'ロック')
    await wait("!!document.querySelector('.unlock-card')", '施錠の画面')
    await look('09-locked')
    await fill('.unlock-card [type=password]', 'window.testPassphrase')
    if (await run("!document.querySelector('.unlock-card .keyfile-drop.has-file')")) await choose('.unlock-card [type=file]')
    await wait("!document.querySelector('.unlock-card [type=submit]').disabled", '開くボタン')
    await run("document.querySelector('.unlock-card').requestSubmit()")
    await wait("!!document.querySelector('.topbar')", '開き直す')
    await click('.space-switch button', '個人の金庫')
    await wait("document.body.innerText.includes('はじめての登録')", '登録が残っている')
    assert.deepEqual([...new Set(problems)], [], '社外の人の画面に社内の名を出さない')
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})
