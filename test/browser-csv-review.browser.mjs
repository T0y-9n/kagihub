import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

async function seed(username, url) {
  const core = await import('/src/core/index.ts')
  const store = await import('/src/storage/vaultPersistence.ts')
  const { draftToEntry } = await import('/src/features/vault/entryDraft.ts')
  const phrase = crypto.randomUUID()
  const key = await core.generateKeyFile()
  const session = await store.createLocalVault(phrase, key)
  const base = { title: '予定表', url, username, password: crypto.randomUUID(), parentId: null,
    space: 'personal', tags: '', description: '', environment: 'other', ownerLabel: '', favorite: false }
  const folder = draftToEntry({ ...base, kind: 'group', title: '業務' })
  const original = draftToEntry({ ...base, kind: 'login', parentId: folder.id })
  await store.saveLocalVault([folder, original], session)
  const frame = document.createElement('iframe')
  frame.src = '/'
  frame.style.cssText = 'display:block;border:0;width:100%;height:100vh'
  document.body.style.margin = '0'
  document.body.replaceChildren(frame)
  const doc = () => frame.contentDocument
  const dialog = () => doc().querySelector('.import-dialog')
  const rows = () => [...dialog().querySelectorAll('tbody tr')]
  const button = text => [...doc().querySelectorAll('button')].find(el => el.textContent.trim() === text)
  window.flow = { doc, dialog, rows, button,
    fillUnlockForm() {
      const form = doc().querySelector('.unlock-card')
      const input = form.querySelector('input[type=password]')
      Object.getOwnPropertyDescriptor(frame.contentWindow.HTMLInputElement.prototype, 'value').set.call(input, phrase)
      input.dispatchEvent(new frame.contentWindow.Event('input', { bubbles: true }))
      const transfer = new DataTransfer()
      transfer.items.add(new File([JSON.stringify(key)], 'generated.kvkey'))
      const fileInput = form.querySelector('input[type=file]')
      fileInput.files = transfer.files
      fileInput.dispatchEvent(new frame.contentWindow.Event('change', { bubbles: true }))
    },
    async saved(expected, copiedPassword) {
      const { entries } = await store.unlockLocalVault(phrase, key)
      const existing = entries.find(entry => entry.id === original.id)
      const copies = entries.filter(entry => entry.kind === 'login' && entry.id !== original.id)
      return existing?.fields.find(field => field.purpose === 'password')?.value === base.password
        && existing.parentId === folder.id && copies.length === expected && (!expected || copies.every(entry =>
          entry.parentId === folder.id && entry.url === url && entry.fields.some(field => field.purpose === 'password' && field.value === copiedPassword)))
    },
  }
}

test('生成CSVを実金庫と照合し、選んだ重複行だけを指定の保存先に別項目として残す', { timeout: 120_000 }, async () => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const directory = await mkdtemp(join(tmpdir(), 'kv-csv-review-'))
  const clients = []
  let browser
  try {
    const username = randomUUID()
    const password = randomUUID()
    const otherUser = randomUUID()
    const url = 'https://example.test/login?account=' + username
    const csv = ['name,url,username,password', ['予定表', url, username, password].join(','),
      ['新規', 'https://new.test/', otherUser, password].join(','),
      ['同じCSV内の候補', 'https://new.test/', otherUser, password].join(',')].join('\n')
    const file = join(directory, 'generated.csv')
    await writeFile(file, csv)
    const keeperFile = join(directory, 'keeper.csv')
    await writeFile(keeperFile, ['業務', 'Keeper の項目', otherUser, password, 'https://keeper.example.test/', '試験'].join(','))
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-csv-browser-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
    await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })
    const run = expression => evaluate(page, expression)
    const wait = (expression, message) => retry(() => run(expression), message, 45_000)
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページの起動')
    await run(`(${seed.toString()})(${JSON.stringify(username)}, ${JSON.stringify(url)})`)
    await wait("!!flow.doc()?.querySelector('.unlock-card')", '試験金庫を準備')
    await run('flow.fillUnlockForm()')
    await wait("flow.doc().querySelector('.unlock-card button[type=submit]')?.disabled === false", '解錠ボタンが有効になる')
    await run("flow.doc().querySelector('.unlock-card button[type=submit]').click()")
    await wait("!!flow.button('取り込みと書き出し')", '金庫を解錠')
    const openImport = async () => {
      await run("flow.button('取り込みと書き出し').click()")
      await wait("!!flow.doc().querySelector('[role=menu]')", '取り込みの一覧を開く')
      assert.equal(await run("!!flow.button('他のアプリ・ブラウザから取り込む')"), true)
      await run("flow.button('他のアプリ・ブラウザから取り込む').click()")
    }
    const selectFile = async (selector, path) => {
      const { result } = await page.send('Runtime.evaluate', { expression: `flow.dialog().querySelector(${JSON.stringify(selector)})` })
      await page.send('DOM.setFileInputFiles', { objectId: result.objectId, files: [path] })
    }
    const screenshots = process.env.KV_IMPORT_SCREENSHOTS
    const captureImport = async (state) => {
      if (!screenshots) return
      await mkdir(screenshots, { recursive: true })
      for (const [width, height] of [[1366, 768], [1180, 820], [1000, 760], [830, 700]]) {
        await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
        await wait(`flow.doc().defaultView.innerWidth === ${width}`, '取り込みの窓幅を変える')
        await run(`(async () => {
          const backdrop = flow.dialog().parentElement
          const view = backdrop.ownerDocument.defaultView
          await new Promise(resolve => view.requestAnimationFrame(resolve))
          await Promise.allSettled(backdrop.getAnimations({ subtree: true })
            .filter(animation => Number.isFinite(animation.effect.getComputedTiming().endTime))
            .map(animation => animation.finished))
          await new Promise(resolve => view.requestAnimationFrame(resolve))
        })()`)
        assert.equal(await run('flow.dialog().scrollWidth <= flow.dialog().clientWidth'), true)
        const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
        await writeFile(join(screenshots, `${state}-${width}x${height}.png`), Buffer.from(data, 'base64'))
      }
    }
    const load = async () => {
      await openImport()
      assert.equal(await run("!!flow.dialog().querySelector('.keeper-csv-option')"), false, 'Keeper を選ぶまでは見出しの選択を表示しない')
      await selectFile('.csv-drop input[type=file]', file)
      await wait('flow.rows().length === 3', 'CSVを読み込み')
    }
    await openImport()
    assert.equal(await run("flow.dialog().querySelector('.safety-callout').textContent.includes('1Password')"), false)
    assert.equal(await run("flow.dialog().querySelector('.csv-drop').textContent.includes('Keeper')"), false)
    await captureImport('import')
    await selectFile('input[aria-label="Keeper の CSV ファイル"]', keeperFile)
    await wait("!!flow.dialog().querySelector('.keeper-csv-option input')", 'Keeper の CSV だけ見出しの選択を表示する')
    assert.equal(await run("flow.dialog().querySelector('.keeper-csv-filename').textContent"), '選んだファイル：keeper.csv')
    assert.equal(await run("!!flow.dialog().querySelector('.form-error')"), false, '見出しを選ぶ前に取り込みの失敗は表示しない')
    await captureImport('keeper')
    await run("flow.dialog().querySelector('.keeper-csv-option input').click()")
    await run("flow.button('Keeper の CSV の内容を確認').click()")
    await wait("flow.rows().length === 1 && flow.dialog().textContent.includes('Keeper の項目')", 'Keeper の見出しなし CSV を読み込み直す')
    await run("flow.dialog().querySelector('[aria-label=閉じる]').click()")
    await load()
    for (const value of [username, otherUser, password]) {
      assert.equal(await run(`flow.dialog().textContent.includes(${JSON.stringify(value)})`), false, '確認画面に秘密を出さない')
    }
    const copy = "flow.rows()[0].querySelector('input[type=checkbox]')"
    assert.equal(await run(`${copy}?.checked`), false, '登録済み行は既定で除外')
    assert.equal(await run("flow.rows()[2].querySelector('input[type=checkbox]')?.checked"), false, 'CSV内の後続の重複候補も除外')
    await run("flow.dialog().querySelector('[aria-label=閉じる]').click()")
    assert.equal(await run('flow.saved(0)'), true)
    assert.equal((await readFile(file, 'utf8')) === csv, true)
    await load()
    await run(`${copy}.click()`)
    // Exclude any other initially selected new row.
    await run("flow.rows().slice(1).forEach(row => row.querySelector('input[type=checkbox]:checked')?.click())")
    await run("flow.rows()[0].querySelector('button[aria-expanded]').click()")
    const folder = "flow.rows()[0].querySelector('select[aria-label*=フォルダー]')"
    assert.equal(await run(`${folder}.value`), '', '候補は自動採用しない')
    assert.equal(await run(`${folder}.querySelector('optgroup[label=保存先の候補] option')?.textContent`), '業務')
    await run(`{ const select = ${folder}; select.value = select.querySelector('optgroup option').value; select.dispatchEvent(new Event('change', { bubbles: true })) }`)
    assert.equal(await run('flow.saved(0)'), true)
    await run("flow.button('確認して取り込む').click()")
    await wait(`flow.saved(1, ${JSON.stringify(password)})`, '元のログインと指定フォルダーの別項目を再解錠して確認')
    assert.equal((await readFile(file, 'utf8')) === csv, true)
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally {
      await server.close()
      await rm(directory, { recursive: true, force: true })
    }
  }
})
