import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

// 1Password and KeePassXC let people drag files onto an item to attach them. Key-Vault accepts a drop
// only on the attachments section of the edit dialog, and the dropped files go through the same
// attach path as the file picker (per-file and per-space limits, encryption into the space pool).
// Real headless Chromium, a real encrypted test vault, real DataTransfer and File objects.

const TITLE = 'ドロップで付ける試験'

async function prepare() {
  const core = await import('/src/core/index.ts')
  const storage = await import('/src/storage/vaultPersistence.ts')
  const { draftToEntry } = await import('/src/features/vault/entryDraft.ts')
  const vaultPassword = crypto.randomUUID()
  const key = await core.generateKeyFile()
  const initial = await storage.createLocalVault(vaultPassword, key)
  const note = draftToEntry({ kind: 'note', title: 'ドロップで付ける試験', url: String(), username: String(), password: String(), parentId: null,
    space: 'shared', tags: String(), description: String(), environment: 'other', ownerLabel: String(), favorite: false,
    itemValues: { 'note-body': '添付をドロップで付けます' } })
  await storage.saveLocalVault([note], initial)
  localStorage.setItem('key-vault.public-lists-auto.v1', 'off')
  document.body.style.margin = '0'
  const frame = document.createElement('iframe')
  frame.src = '/'
  frame.style.cssText = 'display:block;border:0;width:100vw;height:100vh'
  document.body.append(frame)
  const doc = () => frame.contentDocument
  const fill = (node, value) => {
    Object.getOwnPropertyDescriptor(frame.contentWindow.HTMLInputElement.prototype, 'value').set.call(node, value)
    node.dispatchEvent(new Event('input', { bubbles: true }))
  }
  window.flow = {
    doc,
    unlock() {
      const form = doc().querySelector('.unlock-card')
      fill(form.querySelector('[type=password]'), vaultPassword)
      const data = new DataTransfer()
      data.items.add(new File([JSON.stringify(key)], 'test.kvkey', { type: 'application/json' }))
      const file = form.querySelector('[type=file]')
      file.files = data.files
      file.dispatchEvent(new Event('change', { bubbles: true }))
      form.querySelector('[type=submit]').click()
    },
    editSection: () => doc().querySelector('.entry-dialog .attachments-section'),
    detailSection: () => doc().querySelector('.detail-pane .attachments-section'),
    names: (scope) => [...doc().querySelectorAll(`${scope} .attachment-name`)].map(node => node.textContent),
    // Dispatch one drag event carrying real File objects. Returns true when the page took the event
    // (preventDefault), which is what keeps the WebView from opening the file instead.
    drag(target, type, files) {
      const view = frame.contentWindow
      const data = new view.DataTransfer()
      for (const [name, size, mime] of files) data.items.add(new view.File([new Uint8Array(size).fill(65)], name, { type: mime }))
      const event = new view.DragEvent(type, { bubbles: true, cancelable: true, dataTransfer: data })
      return !target.dispatchEvent(event)
    },
  }
}

test('編集の窓の添付の欄にファイルを落とすと付き、上限を超えた物は断り、他の場所に落としても付かず開かない', { timeout: 180_000 }, async () => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-attachment-drop-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
    await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })
    const run = expression => evaluate(page, expression)
    const wait = (expression, reason, timeout) => retry(() => run(expression), reason, timeout)
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページ')
    await run(`void (${prepare.toString()})().catch(error => { window.setupFailure = error.name })`)
    await wait("window.setupFailure || !!window.flow?.doc()?.querySelector('.unlock-card')", '試験金庫の準備', 60_000)
    assert.equal(await run('!window.setupFailure'), true)
    await run('flow.unlock()')
    await wait(`[...flow.doc().querySelectorAll('.tree-select')].some(node => node.textContent.trim() === ${JSON.stringify(TITLE)})`, '解錠')
    await run(`[...flow.doc().querySelectorAll('.tree-select')].find(node => node.textContent.trim() === ${JSON.stringify(TITLE)}).click()`)
    await wait(`flow.doc().querySelector('.detail-pane h2')?.textContent === ${JSON.stringify(TITLE)}`, '詳細')

    // The detail pane's section is not a drop place, and a drop anywhere else must not open the file.
    assert.equal(await run("flow.drag(flow.detailSection(), 'dragover', [['detail.txt', 10, 'text/plain']])"), true, '詳細の欄の上でも窓がファイルを開かない')
    assert.equal(await run("flow.drag(flow.detailSection(), 'drop', [['detail.txt', 10, 'text/plain']])"), true, '詳細の欄に落としても窓がファイルを開かない')
    assert.equal(await run("flow.drag(flow.doc().body, 'drop', [['body.txt', 10, 'text/plain']])"), true, '欄の外に落としても窓がファイルを開かない')
    assert.equal(await run("flow.detailSection().classList.contains('is-drop-target')"), false, '詳細の欄には枠を出さない')

    await run("flow.doc().querySelector('.detail-edit').click()")
    await wait('!!flow.editSection()', '編集の窓の添付の欄')

    assert.equal(await run("flow.drag(flow.editSection(), 'dragenter', [['a.txt', 10, 'text/plain']])"), true, '添付の欄はドラッグを受ける')
    assert.equal(await run("flow.drag(flow.editSection(), 'dragover', [['a.txt', 10, 'text/plain']])"), true, '添付の欄はドロップを受ける')
    assert.equal(await run("flow.editSection().classList.contains('is-drop-target')"), true, '落とせる間は欄に枠を出す')
    await run("flow.drag(flow.editSection(), 'dragleave', [['a.txt', 10, 'text/plain']])")
    assert.equal(await run("flow.editSection().classList.contains('is-drop-target')"), false, '離れたら枠を消す')

    // Several files in one drop.
    await run("flow.drag(flow.editSection(), 'dragenter', [['first.txt', 10, 'text/plain'], ['second.csv', 20, 'text/csv']])")
    assert.equal(await run("flow.drag(flow.editSection(), 'drop', [['first.txt', 10, 'text/plain'], ['second.csv', 20, 'text/csv']])"), true)
    await wait("['first.txt', 'second.csv'].every(name => flow.names('.entry-dialog').includes(name))", '落とした2件の添付')
    assert.equal(await run("flow.editSection().classList.contains('is-drop-target')"), false, '落とした後は枠を消す')

    // Over the per-file limit: refused by the same check as the picker, nothing added.
    await run(`flow.drag(flow.editSection(), 'drop', [['too-large.bin', ${4 * 1024 * 1024 + 1}, 'application/octet-stream']])`)
    await wait("flow.editSection().querySelector('[role=alert]')?.textContent.includes('1 ファイル 4 MB まで')", '上限を超えた物を断る')
    assert.equal(await run("flow.names('.entry-dialog').includes('too-large.bin')"), false, '断った物は一覧に入らない')

    // The detail pane drops from before attached nothing; the edit dialog holds exactly the two dropped files.
    assert.deepEqual(await run("flow.names('.entry-dialog').sort()"), ['first.txt', 'second.csv'])
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})

test('デスクトップの窓は落とされたファイルを WebView の HTML5 のドロップとして渡す（Tauri の dragDropEnabled を切る）', async () => {
  const config = JSON.parse(await readFile(new URL('../src-tauri/tauri.conf.json', import.meta.url), 'utf8'))
  for (const window of config.app.windows) assert.equal(window.dragDropEnabled, false, `${window.title} の窓`)
})
