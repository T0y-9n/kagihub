import assert from 'node:assert/strict'
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

async function prepare() {
  const core = await import('/src/core/index.ts')
  const store = await import('/src/storage/vaultPersistence.ts')
  const { draftToEntry } = await import('/src/features/vault/entryDraft.ts')
  const secret = crypto.randomUUID()
  const key = await core.generateKeyFile()
  const session = await store.createLocalVault(secret, key)
  const login = draftToEntry({ kind: 'login', title: '青空 勤怠', url: 'https://example.test/', username: crypto.randomUUID(),
    password: crypto.randomUUID(), parentId: null, space: 'shared', tags: '', description: '', environment: 'other', ownerLabel: '', favorite: false })
  const folder = (title, space, categoryKey) => ({
    ...login, id: crypto.randomUUID(), kind: 'group', title, space, categoryKey, fields: [], url: '',
  })
  const personalLogin = { ...login, id: crypto.randomUUID(), space: 'personal' }
  await store.saveLocalVault([
    login, personalLogin, folder('経理部', 'personal'),
    folder('青空', 'shared', '青空'), folder('若葉', 'shared', '若葉'),
  ], session)
  const frame = document.createElement('iframe')
  frame.src = '/'
  document.body.style.margin = '0'
  frame.style.cssText = 'display:block;border:0;width:100%;height:100vh'
  document.body.replaceChildren(frame)
  const doc = () => frame.contentDocument
  const button = text => [...doc().querySelectorAll('button')].find(item => item.textContent.trim() === text)
  const select = (label, name) => {
    const node = [...doc().querySelectorAll('.category-row label')].find(el => el.textContent.startsWith(label)).querySelector('select')
    node.value = [...node.options].find(option => option.text === name).value
    node.dispatchEvent(new Event('change', { bubbles: true }))
  }
  window.flow = {
    doc, button, select,
    folderKindButton() {
      return [...doc().querySelectorAll('.entry-dialog button[aria-pressed]')].find(node => node.textContent === 'フォルダー')
    },
    unlock() {
      const form = doc().querySelector('.unlock-card')
      const passwordInput = form.querySelector('input[type=password]')
      Object.getOwnPropertyDescriptor(frame.contentWindow.HTMLInputElement.prototype, 'value').set.call(passwordInput, secret)
      passwordInput.dispatchEvent(new Event('input', { bubbles: true }))
      const transfer = new DataTransfer()
      transfer.items.add(new File([JSON.stringify(key)], 'generated.kvkey', { type: 'application/json' }))
      const fileInput = form.querySelector('input[type=file]')
      fileInput.files = transfer.files
      fileInput.dispatchEvent(new Event('change', { bubbles: true }))
      form.querySelector('[type=submit]').click()
    },
    async saved(classified) {
      const { entries } = await store.unlockLocalVault(secret, key)
      const logins = entries.filter(entry => entry.kind === 'login' && entry.space === 'shared')
      if (!classified) return logins.length === 1 && logins[0].parentId === null
      const primary = entries.find(entry => entry.id === logins[0]?.parentId)
      const secondary = entries.find(entry => entry.id === logins[0]?.referenceCategoryId)
      return logins.length === 1 && logins[0].id === login.id && primary?.categoryKey === '青空/業務のシステム'
        && secondary?.categoryKey === '若葉/業務のシステム'
    },
    folder(companyName, categoryName) {
      const company = [...doc().querySelectorAll('.tree-select')].find(el => el.textContent === companyName)
      if (!categoryName) return company
      return [...company.closest('li').querySelectorAll('.tree-select')].find(el => el.textContent === categoryName)
    },
    fillName(value) {
      const input = doc().querySelector('.entry-dialog input[required]')
      Object.getOwnPropertyDescriptor(frame.contentWindow.HTMLInputElement.prototype, 'value').set.call(input, value)
      input.dispatchEvent(new Event('input', { bubbles: true }))
    },
    moveTo(name) {
      const select = [...doc().querySelectorAll('.entry-dialog label')].find(el => el.textContent.startsWith('どのフォルダー')).querySelector('select')
      select.value = [...select.options].find(option => option.text === name).value
      select.dispatchEvent(new Event('change', { bubbles: true }))
    },
    async hasFolder(owner, title) {
      const { entries } = await store.unlockLocalVault(secret, key)
      const root = entries.find(entry => entry.categoryKey === owner)
      return !!root && entries.some(entry => entry.kind === 'group' && entry.parentId === root.id && entry.title === title)
    },
    chooseCsv() {
      const input = doc().querySelector('.import-dialog input[type=file]')
      const csv = ['name,url,username,password', ['Steam', 'https://store.steampowered.com', crypto.randomUUID(), crypto.randomUUID()].join(',')].join('\n')
      const transfer = new DataTransfer()
      transfer.items.add(new File([csv], 'generated.csv', { type: 'text/csv' }))
      input.files = transfer.files
      input.dispatchEvent(new Event('change', { bubbles: true }))
    },
  }
}

test('分類を取り消した後、両社に一つのログインを保存して参照元を開く', { timeout: 180_000 }, async () => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-category-test-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
    const run = expression => evaluate(page, expression)
    const wait = (expression, message) => retry(() => run(expression), message, 90_000)
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページの起動')
    await run(`void (${prepare.toString()})().catch(() => { window.setupFailed = true })`)
    await wait("window.setupFailed || window.flow?.doc()?.querySelector('.unlock-card [type=submit]')?.disabled === false", '試験金庫を準備')
    assert.equal(await run('!window.setupFailed'), true)
    await run('flow.unlock()')
    const openCategories = async () => {
      await wait("!!flow.button('整理')", '分類画面の入口')
      await run("flow.button('整理').click()")
      await wait("!!flow.button('持ち主と種類で分類する')", '整理の一覧を開く')
      await run("flow.button('持ち主と種類で分類する').click()")
    }
    await wait("!!flow.button('個人の金庫')", '個人の金庫への切り替え')
    await run("flow.button('個人の金庫').click()")
    await openCategories()
    await wait("!!flow.doc().querySelector('.category-row select')", '登録済みの持ち主候補')
    assert.deepEqual(await run("[...flow.doc().querySelector('.category-row select').options].map(option => option.text)"),
      ['今回は変更しない', '個人', '未分類', '経理部'])
    await run("flow.select('持ち主', '経理部')")
    assert.equal(await run("flow.doc().querySelector('.category-row label:nth-of-type(2) select').selectedOptions[0].text"),
      '種類を決めず持ち主の直下に置く')
    assert.match(await run("flow.doc().querySelector('.category-row').textContent"), /現在地：フォルダーなし/)
    assert.ok(await run("[...flow.doc().querySelectorAll('.category-row select')].every(field => field.getBoundingClientRect().height >= 40)"))
    const screenshotDir = process.env.KV_CATEGORY_OWNER_SCREENSHOTS
    if (screenshotDir) {
      await mkdir(screenshotDir, { recursive: true })
      await run("flow.doc().querySelector('.category-dialog details summary').click()")
      await wait("flow.doc().defaultView.getComputedStyle(flow.doc().querySelector('.category-dialog')).opacity === '1'",
        '分類の窓の表示が落ち着く')
      for (const [width, height] of [[1366, 768], [1180, 820], [1000, 760], [830, 700]]) {
        await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
        await run('new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true))))')
        const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
        await writeFile(join(screenshotDir, `category-owners-${width}.png`), Buffer.from(data, 'base64'))
      }
    }
    await run("flow.button('キャンセル').click(); flow.button('共有の金庫').click()")
    await openCategories()
    await run("flow.select('持ち主', '青空')")
    assert.equal(await run("flow.doc().querySelector('.category-row').textContent.includes('業務のシステム')"), true)
    await run("flow.select('若葉からも参照', '業務のシステム')")
    assert.equal(await run('flow.saved(false)'), true)
    await run("flow.button('キャンセル').click()")
    assert.equal(await run('flow.saved(false)'), true)
    await openCategories()
    await run("flow.select('持ち主', '青空')")
    await run("flow.select('若葉からも参照', '業務のシステム')")
    await run("flow.doc().querySelector('.category-dialog .primary').click()")
    await wait("!flow.doc().querySelector('.category-dialog')", '分類の確定')
    assert.equal(await run('flow.saved(true)'), true)
    await run("flow.folder('若葉', '業務のシステム').click()")
    await wait("!!flow.doc().querySelector('.category-references button')", 'もう一方の会社からの参照')
    await run("flow.doc().querySelector('.category-references button').click()")
    assert.equal(await run("flow.doc().querySelector('.breadcrumbs').textContent.includes('青空')"), true)
    await run("flow.folder('青空').closest('.tree-row').querySelector('.tree-add').click()")
    await run("flow.folderKindButton().click()")
    await wait("flow.folderKindButton()?.getAttribute('aria-pressed') === 'true'", 'フォルダーの種類を選ぶ')
    await run("flow.fillName('人事')")
    await run("flow.doc().querySelector('.entry-dialog button[type=submit]').click()")
    await wait("flow.hasFolder('青空', '人事')", 'カテゴリの追加')
    await run("flow.folder('青空', '人事').click(); flow.button('編集').click()")
    await run("flow.fillName('採用'); flow.moveTo('若葉'); flow.button('更新する').click()")
    await wait("flow.hasFolder('若葉', '採用')", 'カテゴリの名前変更と移動')
    await run("flow.folder('個人', 'ゲーム・Steam').click()")
    await run("flow.button('編集').click()")
    await run("flow.fillName('ゲーム配信'); flow.moveTo('若葉'); flow.button('更新する').click()")
    await wait("flow.hasFolder('若葉', 'ゲーム配信')", '既定カテゴリの移動')
    await openCategories()
    await run("flow.select('持ち主', '個人')")
    assert.equal(await run("flow.doc().querySelector('.category-row').textContent.includes('ゲーム配信')"), false)
    await run("flow.select('持ち主', '若葉')")
    assert.equal(await run("flow.doc().querySelector('.category-row').textContent.includes('ゲーム配信')"), true)
    await run("flow.button('キャンセル').click()")
    await run("flow.button('取り込みと書き出し').click()")
    await wait("!!flow.button('他のアプリ・ブラウザから取り込む')", '取り込みの一覧を開く')
    await run("flow.button('他のアプリ・ブラウザから取り込む').click()")
    await run('flow.chooseCsv()')
    await wait("!!flow.button('確認して取り込む')", '生成CSVの読込')
    await run("flow.button('確認して取り込む').click()")
    const classifyImport = "flow.button('個人の金庫に取り込んだ1件を分類する')"
    await wait(`!!${classifyImport}`, '取り込み後の分類')
    await run(`${classifyImport}.click()`)
    assert.equal(await run("flow.doc().querySelectorAll('.category-row').length === 1 && flow.doc().querySelector('.category-row').textContent.includes('ゲーム・Steam')"), true)
    await run("flow.button('キャンセル').click()")
    await run("[...flow.doc().querySelectorAll('.space-switch button')].find(el => el.textContent === '共有の金庫').click()")
    await run("flow.folder('若葉').click()")
    await run("flow.button('編集').click()")
    assert.equal(await run("[...flow.doc().querySelectorAll('.entry-dialog label')].find(el => el.textContent.startsWith('どのフォルダー')).querySelector('select').disabled"), true)
    await run("flow.fillName('若葉の仕事'); flow.button('更新する').click()")
    await wait("!!flow.folder('若葉の仕事')", '持ち主の改名')
    await openCategories()
    await run("flow.select('持ち主', '若葉の仕事')")
    assert.equal(await run("flow.doc().querySelector('.category-row').textContent.includes('ゲーム配信')"), true)
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})
