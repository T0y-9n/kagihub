import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { DOMParser, XMLSerializer } from '@xmldom/xmldom'
import { CryptoEngine, Credentials, Kdbx, KdbxUuid, ProtectedValue } from 'kdbxweb'
import { argon2d, argon2id } from 'hash-wasm'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

Object.assign(globalThis, { DOMParser, XMLSerializer })
// Node has no argon2 for kdbxweb; give it the same implementation the app uses (src/features/import/keepass-argon2.ts)
// so the KDBX the app wrote back (KDBX 4, argon2) can be opened here.
CryptoEngine.setArgon2Impl(async (password, salt, memory, iterations, length, parallelism, type) => Uint8Array.from(
  await (type === CryptoEngine.Argon2TypeArgon2d ? argon2d : argon2id)({ password: new Uint8Array(password), salt: new Uint8Array(salt),
    memorySize: memory, iterations, parallelism, hashLength: length, outputType: 'binary' })).buffer)

function uuidBytes(id) {
  const hex = id.replaceAll('-', '')
  return Uint8Array.from(hex.match(/../g), pair => Number.parseInt(pair, 16))
}

async function writeSyncKdbx(path, unlock, entryId, title, secret, missing) {
  const credentials = new Credentials(ProtectedValue.fromString(unlock))
  await credentials.ready
  const database = Kdbx.create(credentials, '同期の実ブラウザ試験')
  database.setVersion(3)
  const personal = database.createGroup(database.getDefaultGroup(), '個人')
  const entry = database.createEntry(personal)
  entry.uuid = new KdbxUuid(uuidBytes(entryId).buffer)
  entry.fields.set('Title', title)
  entry.fields.set('UserName', `利用者-${randomUUID()}`)
  entry.fields.set('Password', ProtectedValue.fromString(secret))
  entry.times.creationTime = new Date('2026-12-01T01:00:00.000Z')
  entry.times.lastModTime = new Date(Date.now() + 60_000)
  if (missing) {
    const other = database.createEntry(personal)
    other.fields.set('Title', missing.title)
    other.fields.set('UserName', missing.user)
    other.fields.set('Password', ProtectedValue.fromString(missing.secret))
  }
  await writeFile(path, new Uint8Array(await database.save()))
  await credentials.setPassword(null)
}

// Runs inside the test page. Creates a real encrypted local vault in this profile's IndexedDB and exposes
// helpers that drive the real app (in an iframe) or the real dialog (mounted by the test host module).
async function seed(syncEntry, viewport) {
  const core = await import('/src/core/index.ts')
  const store = await import('/src/storage/vaultPersistence.ts')
  const phrase = crypto.randomUUID()
  const key = await core.generateKeyFile()
  let session = await store.createLocalVault(phrase, key)
  if (syncEntry) {
    const entry = {
      id: syncEntry.id, parentId: null, kind: 'login', title: syncEntry.title, description: '', environment: 'cloud', ownerLabel: '', url: '',
      fields: [
        { id: crypto.randomUUID(), label: '利用者名', purpose: 'username', value: `利用者-${crypto.randomUUID()}`, sensitive: false, autofill: true },
        { id: crypto.randomUUID(), label: '合言葉', purpose: 'password', value: syncEntry.secret, sensitive: true, autofill: true },
      ],
      tags: [], favorite: false, createdAt: '2026-12-01T01:00:00.000Z', updatedAt: '2026-12-01T01:00:00.000Z', space: 'personal',
    }
    session = await store.saveLocalVault([entry], session)
    if (syncEntry.historyLimit !== undefined) session = await store.saveLocalEntryHistoryLimit([entry], session, 'personal', syncEntry.historyLimit)
    if (syncEntry.profile) session = await store.saveLocalSpaceProfile([entry], session, 'personal', syncEntry.profile)
  }
  const frame = document.createElement('iframe')
  if (viewport) {
    frame.style.width = `${viewport.width}px`
    frame.style.height = `${viewport.height}px`
    frame.style.border = '0'
    frame.style.display = 'block'
  }
  frame.src = '/'
  document.body.append(frame)
  const doc = () => frame.contentDocument
  const dialog = () => doc().querySelector('.import-dialog')
  const button = (root, text) => [...root.querySelectorAll('button')].find(el => el.textContent.trim() === text)
  const setValue = (input, value) => {
    Object.getOwnPropertyDescriptor(frame.contentWindow.HTMLInputElement.prototype, 'value').set.call(input, value)
    input.dispatchEvent(new Event('input', { bubbles: true }))
  }
  window.flow = { doc, dialog, button,
    phrase: () => phrase,
    keyText: () => JSON.stringify(key),
    unlock() {
      const form = doc().querySelector('.unlock-card')
      const input = form.querySelector('input[type=password]')
      setValue(input, phrase)
      const transfer = new DataTransfer()
      transfer.items.add(new File([JSON.stringify(key)], 'generated.kvkey'))
      const fileInput = form.querySelector('input[type=file]')
      fileInput.files = transfer.files
      fileInput.dispatchEvent(new Event('change', { bubbles: true }))
    },
    // The key file is read asynchronously after the change event; pressing open before that does nothing.
    submitUnlock() {
      const submit = doc().querySelector('.unlock-card button[type=submit]')
      if (!submit || submit.disabled) return false
      submit.click()
      return true
    },
    async logins() {
      const { entries } = await store.unlockLocalVault(phrase, key)
      return entries.filter(entry => entry.kind === 'login').map(entry => entry.title).sort()
    },
    setValue,
    async entryState(entryId) {
      const unlocked = await store.unlockLocalVault(phrase, key)
      const entry = unlocked.entries.find(candidate => candidate.id === entryId)
      const history = await store.readLocalEntryHistory('personal', entryId, unlocked.session)
      return {
        secret: entry?.fields.find(field => field.purpose === 'password')?.value,
        historySecret: history[0]?.snapshot.fields.find(field => field.purpose === 'password')?.value,
        historyCount: history.length,
      }
    },
    // Mounts the real dialog for a member who may not write to the shared space. Imports go to the real vault.
    async mountMember() {
      // Load the host inside the app's iframe: that page carries @vitejs/plugin-react's preamble.
      const { mountKeePassImportDialog } = await frame.contentWindow.eval("import('/test/keepass-import-dialog-host.tsx')")
      const session = await store.unlockLocalVault(phrase, key)
      const host = doc().createElement('div')
      doc().body.append(host)
      mountKeePassImportDialog(host, { existing: session.entries, canWriteShared: false,
        onImport: async (next) => { await store.saveLocalVault(next, session.session); return true } })
      window.memberHost = host
    },
  }
}

test('KeePassXC CSV の確認画面は URL の中の ID とパスワードを出さず、二度押しでも一度だけ保存し、共有に書けない人には共有を選ばせない', { timeout: 180_000 }, async () => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const directory = await mkdtemp(join(tmpdir(), 'kv-keepass-review-'))
  const clients = []
  let browser
  try {
    const urlUser = randomUUID()
    const urlPass = randomUUID()
    // The URL carries a generated ID and password in its userinfo part, as some KeePass entries do.
    const credentialUrl = new URL('https://kp.test/login')
    credentialUrl.username = urlUser
    credentialUrl.password = urlPass
    const titles = [`取込A-${randomUUID().slice(0, 8)}`, `取込B-${randomUUID().slice(0, 8)}`]
    const csv = ['"Group","Title","Username","Password","URL","Notes"',
      `"Root/業務","${titles[0]}","${randomUUID()}","${randomUUID()}","${credentialUrl.href}",""`,
      `"Root/業務","${titles[1]}","${randomUUID()}","${randomUUID()}","https://other.test/",""`].join('\n')
    const file = join(directory, 'generated-keepassxc.csv')
    await writeFile(file, csv)
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-keepass-browser-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
    const run = expression => evaluate(page, expression)
    const wait = (expression, message) => retry(() => run(expression), message, 60_000)
    const choose = async (selector) => {
      const { result } = await page.send('Runtime.evaluate', { expression: selector })
      await page.send('DOM.setFileInputFiles', { objectId: result.objectId, files: [file] })
    }
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページの起動')
    await run(`(${seed.toString()})()`)
    await wait("!!flow.doc()?.querySelector('.unlock-card')", '試験金庫を準備')
    await run('flow.unlock()')
    await wait('flow.submitUnlock()', '鍵のファイルを読み終えて開くを押す')
    await wait("!!flow.button(flow.doc(), '取り込みと書き出し')", '金庫を解錠')

    // The owner's app: preview, then press the import button twice before React re-renders.
    await run("flow.button(flow.doc(), '取り込みと書き出し').click()")
    await wait("!!flow.button(flow.doc(), 'KeePass から取り込む')", '取り込みの一覧を開く')
    await run("flow.button(flow.doc(), 'KeePass から取り込む').click()")
    await choose("flow.dialog().querySelector('input[type=file]')")
    await wait("!!flow.button(flow.dialog(), '確認して取り込む')", 'KeePassXC CSV を読み込み')
    const text = await run('flow.dialog().textContent')
    assert.equal(text.includes(urlPass), false, '確認画面に URL の中のパスワードを出さない')
    assert.equal(text.includes(urlUser), false, '確認画面に URL の中の ID を出さない')
    assert.equal(text.includes('kp.test'), true, '確認画面にはホスト名を出す')
    await run("flow.dialog().querySelector('.deletion-check input[type=checkbox]').click()")
    const saves = await run(`(() => { const button = flow.button(flow.dialog(), '確認して取り込む'); button.click(); button.click(); return true })()`)
    assert.equal(saves, true)
    await wait("!flow.dialog()?.textContent.includes('端末内の金庫に保存しています')", '取り込みの保存の終わり')
    const after = await run('flow.dialog()?.textContent ?? ""')
    assert.equal(after.includes('保存できませんでした'), false, '二度押しで保存の失敗を出さない')
    assert.equal(after.includes('端末内保存に失敗しました') || (await run('flow.doc().body.textContent')).includes('端末内保存に失敗しました'), false, '二度押しで端末内保存の失敗を出さない')
    assert.deepEqual(await run('flow.logins()'), [...titles].sort(), '再解錠した金庫に 2 件だけ入る')

    // A member who may not write to the shared space sees no shared choice in the real dialog.
    await run('flow.mountMember()')
    await wait("!!memberHost.querySelector('input[type=file]')", '職員の取り込み画面')
    await choose("memberHost.querySelector('input[type=file]')")
    await wait("!!memberHost.querySelector('[aria-label=保存先]') || memberHost.textContent.includes('確認して取り込む')", '職員の確認画面')
    assert.equal(await run("!!memberHost.querySelector('option[value=shared]')"), false, '共有に書けない人には共有を選ばせない')
    assert.equal((await readFile(file, 'utf8')) === csv, true, '元のファイルを変えない')
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally {
      await server.close()
      await rm(directory, { recursive: true, force: true })
    }
  }
})

test('KDBX 同期は1180x820の確認画面で件数と未保存を示し、合わせるまで書かず、押した後に値と履歴を暗号金庫へ保存する', { timeout: 180_000 }, async () => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const directory = await mkdtemp(join(tmpdir(), 'kv-keepass-sync-browser-'))
  const clients = []
  let browser
  try {
    const entryId = randomUUID()
    const title = `同期項目-${randomUUID().slice(0, 8)}`
    const beforeSecret = randomUUID()
    const afterSecret = randomUUID()
    const unlock = `keepass-${randomUUID()}`
    const file = join(directory, 'generated-sync.kdbx')
    await writeSyncKdbx(file, unlock, entryId, title, afterSecret)
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-keepass-sync-browser-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
    const run = expression => evaluate(page, expression)
    const wait = (expression, message) => retry(() => run(expression), message, 60_000)
    const choose = async selector => {
      const { result } = await page.send('Runtime.evaluate', { expression: selector })
      await page.send('DOM.setFileInputFiles', { objectId: result.objectId, files: [file] })
    }
    await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページの起動')
    await run(`(${seed.toString()})(${JSON.stringify({ id: entryId, title, secret: beforeSecret })}, ${JSON.stringify({ width: 1180, height: 820 })})`)
    await wait("!!flow.doc()?.querySelector('.unlock-card')", '試験金庫を準備')
    await run('flow.unlock()')
    await wait('flow.submitUnlock()', '鍵のファイルを読み終えて開くを押す')
    await wait("!!flow.button(flow.doc(), '取り込みと書き出し')", '金庫を解錠')
    await run("flow.button(flow.doc(), '取り込みと書き出し').click()")
    await wait("!!flow.button(flow.doc(), 'KeePass から取り込む')", '取り込みの一覧を開く')
    await run("flow.button(flow.doc(), 'KeePass から取り込む').click()")
    await wait("!!flow.button(flow.dialog(), 'KeePass のファイルと同期')", '同期の入口を表示')
    await run("flow.button(flow.dialog(), 'KeePass のファイルと同期').click()")
    await choose("flow.dialog().querySelector('input[type=file]')")
    await wait("!!flow.button(flow.dialog(), '開いて内容を確認')", 'KDBXの認証欄を表示')
    await run(`flow.setValue(flow.dialog().querySelector('input[type=password]'), ${JSON.stringify(unlock)})`)
    await run("flow.button(flow.dialog(), '開いて内容を確認').click()")
    await wait("flow.dialog()?.textContent.includes('同期前の確認')", '同期前の件数を表示')

    const previewText = await run('flow.dialog().textContent')
    assert.equal(previewText.includes('足す 0件'), true)
    assert.equal(previewText.includes('更新 1件'), true)
    assert.equal(previewText.includes('相手で削除された 0件'), true)
    assert.equal(previewText.includes('まだ金庫には書いていません'), true)
    assert.equal(await run("flow.dialog().querySelector('input[type=checkbox]').checked"), false, 'KDBX書き戻しは既定で切')
    const beforeApply = await run(`flow.entryState(${JSON.stringify(entryId)})`)
    assert.equal(beforeApply.secret === beforeSecret && beforeApply.historyCount === 0, true,
      '合わせる前は値と履歴を変えない')
    const rect = await run(`(() => { const r = flow.dialog().getBoundingClientRect(); return { left: r.left, top: r.top, right: r.right, bottom: r.bottom, scrollable: flow.dialog().scrollHeight <= flow.dialog().clientHeight || getComputedStyle(flow.dialog()).overflowY !== 'visible' } })()`)
    assert.equal(rect.left >= 0 && rect.top >= 0 && rect.right <= 1180 && rect.bottom <= 820, true,
      `同期画面が1180x820に収まる: ${JSON.stringify(rect)}`)
    assert.equal(rect.scrollable, true, '内容が増えた時に小窓内でスクロールできる')

    await run("flow.button(flow.dialog(), '合わせる').click()")
    await wait("flow.dialog()?.textContent.includes('同期結果')", '暗号金庫へ同期結果を保存')
    const afterApply = await run(`flow.entryState(${JSON.stringify(entryId)})`)
    assert.equal(afterApply.secret === afterSecret && afterApply.historySecret === beforeSecret && afterApply.historyCount === 1, true,
      '合わせた後はKDBXの新しい値とKVの前の値1版を暗号金庫に保存する')
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally {
      await server.close()
      await rm(directory, { recursive: true, force: true })
    }
  }
})

test('KDBX 同期の書き戻しは、その空間の履歴の件数と既定の利用者名・説明を KDBX に書く', { timeout: 180_000 }, async () => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const directory = await mkdtemp(join(tmpdir(), 'kv-keepass-writeback-browser-'))
  const downloads = join(directory, 'downloads')
  const clients = []
  let browser
  try {
    const entryId = randomUUID()
    const title = `書き戻し項目-${randomUUID().slice(0, 8)}`
    const unlock = `keepass-${randomUUID()}`
    const file = join(directory, 'generated-sync.kdbx')
    const profile = { defaultUserName: `既定-${randomUUID().slice(0, 8)}`, description: `説明-${randomUUID().slice(0, 8)}` }
    await writeSyncKdbx(file, unlock, entryId, title, randomUUID())
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-keepass-writeback-browser-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
    const run = expression => evaluate(page, expression)
    const wait = (expression, message) => retry(() => run(expression), message, 60_000)
    const choose = async (selector, path) => {
      const { result } = await page.send('Runtime.evaluate', { expression: selector })
      await page.send('DOM.setFileInputFiles', { objectId: result.objectId, files: [path] })
    }
    await page.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: downloads })
    await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページの起動')
    await run(`(${seed.toString()})(${JSON.stringify({ id: entryId, title, secret: randomUUID(), historyLimit: 7, profile })}, ${JSON.stringify({ width: 1180, height: 820 })})`)
    await wait("!!flow.doc()?.querySelector('.unlock-card')", '試験金庫を準備')
    await run('flow.unlock()')
    await wait('flow.submitUnlock()', '鍵のファイルを読み終えて開くを押す')
    await wait("!!flow.button(flow.doc(), '取り込みと書き出し')", '金庫を解錠')
    await run("flow.button(flow.doc(), '取り込みと書き出し').click()")
    await wait("!!flow.button(flow.doc(), 'KeePass から取り込む')", '取り込みの一覧を開く')
    await run("flow.button(flow.doc(), 'KeePass から取り込む').click()")
    await wait("!!flow.button(flow.dialog(), 'KeePass のファイルと同期')", '同期の入口を表示')
    await run("flow.button(flow.dialog(), 'KeePass のファイルと同期').click()")
    await choose("flow.dialog().querySelector('input[type=file]')", file)
    await wait("!!flow.button(flow.dialog(), '開いて内容を確認')", 'KDBXの認証欄を表示')
    await run(`flow.setValue(flow.dialog().querySelector('input[type=password]'), ${JSON.stringify(unlock)})`)
    await run("flow.button(flow.dialog(), '開いて内容を確認').click()")
    await wait("flow.dialog()?.textContent.includes('同期前の確認')", '同期前の件数を表示')

    // Turn on the write-back and give the vault's own unlock (passphrase and key file) as the panel asks.
    await run("(() => { const box = flow.dialog().querySelector('input[type=checkbox]'); box.click(); return box.checked })()")
    await wait("!!flow.dialog().querySelector('input[type=password][autocomplete=current-password], input[type=password]:not([disabled])')", '書き戻しの認証欄を表示')
    const keyPath = join(directory, 'vault.kvkey')
    await writeFile(keyPath, await run('flow.keyText()'))
    await run(`(() => { const inputs = [...flow.dialog().querySelectorAll('input[type=password]')]; flow.setValue(inputs[inputs.length - 1], flow.phrase()) })()`)
    await choose("[...flow.dialog().querySelectorAll('input[type=file]')].at(-1)", keyPath)
    await run("flow.button(flow.dialog(), '合わせる').click()")
    await wait("flow.dialog()?.textContent.includes('同期結果')", '同期と書き戻しを終える')

    const written = await retry(async () => {
      try { return await readFile(join(downloads, 'generated-sync-synced.kdbx')) } catch { return null }
    }, '書き戻した KDBX が落ちてくる', 60_000)
    const credentials = new Credentials(ProtectedValue.fromString(unlock))
    await credentials.ready
    const database = await Kdbx.load(Uint8Array.from(written).buffer, credentials)
    assert.equal(database.meta.historyMaxItems, 7, 'その空間の履歴の件数を HistoryMaxItems に書く')
    assert.equal(database.meta.defaultUser, profile.defaultUserName, 'その空間の既定の利用者名を DefaultUserName に書く')
    assert.equal(database.meta.desc, profile.description, 'その空間の説明を DatabaseDescription に書く')
    await credentials.setPassword(null)
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally {
      await server.close()
      await rm(directory, { recursive: true, force: true })
    }
  }
})

for (const viewport of [{ width: 1180, height: 820 }, { width: 390, height: 780 }]) {
  test(`KeePass と見比べる画面は値と ID を出さず金庫に書かず、無い物だけを取り込みへ渡す（幅 ${viewport.width}）`, { timeout: 180_000 }, async () => {
    const port = await freePort()
    const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
    const directory = await mkdtemp(join(tmpdir(), 'kv-keepass-compare-browser-'))
    const clients = []
    let browser
    try {
      const entryId = randomUUID()
      const title = `在る項目-${randomUUID().slice(0, 8)}`
      const secret = randomUUID()
      const missing = { title: `無い項目-${randomUUID().slice(0, 8)}`, user: `利用者-${randomUUID()}`, secret: randomUUID() }
      const unlock = `keepass-${randomUUID()}`
      const file = join(directory, 'generated-compare.kdbx')
      // The saved item has another login ID in the file, so it is reported as missing too: two items go on.
      await writeSyncKdbx(file, unlock, entryId, title, secret, missing)
      await server.listen()
      browser = await launchChromium({ profilePrefix: 'kv-keepass-compare-browser-', clients, headless: true, withExtension: false })
      const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
      const run = expression => evaluate(page, expression)
      const wait = (expression, message) => retry(() => run(expression), message, 60_000)
      await page.send('Emulation.setDeviceMetricsOverride', { ...viewport, deviceScaleFactor: 1, mobile: false })
      await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページの起動')
      await run(`(${seed.toString()})(${JSON.stringify({ id: entryId, title, secret })}, ${JSON.stringify(viewport)})`)
      await wait("!!flow.doc()?.querySelector('.unlock-card')", '試験金庫を準備')
      await run('flow.unlock()')
      await wait('flow.submitUnlock()', '鍵のファイルを読み終えて開くを押す')
      await wait("!!flow.button(flow.doc(), '取り込みと書き出し')", '金庫を解錠')
      await run("flow.button(flow.doc(), '取り込みと書き出し').click()")
      await wait("!!flow.button(flow.doc(), 'KeePass から取り込む')", '取り込みの一覧を開く')
      await run("flow.button(flow.doc(), 'KeePass から取り込む').click()")
      await wait("!!flow.button(flow.dialog(), 'KeePass と見比べる（保存しない）')", '見比べる入口を表示')
      await run("flow.button(flow.dialog(), 'KeePass と見比べる（保存しない）').click()")
      await wait("flow.dialog().textContent.includes('見比べる KeePass のファイル')", '見比べる画面へ替わる')
      const { result } = await page.send('Runtime.evaluate', { expression: "flow.dialog().querySelector('input[type=file]')" })
      await page.send('DOM.setFileInputFiles', { objectId: result.objectId, files: [file] })
      await wait("!!flow.button(flow.dialog(), '開いて内容を確認')", 'KDBXの認証欄を表示')
      await run(`flow.setValue(flow.dialog().querySelector('input[type=password]'), ${JSON.stringify(unlock)})`)
      await run("flow.button(flow.dialog(), '開いて内容を確認').click()")
      await wait("flow.dialog()?.textContent.includes('見比べた結果')", '見比べた結果を表示')

      const text = await run('flow.dialog().textContent')
      assert.equal(text.includes('KeePass 2件') && text.includes('鍵ハブに無い 2件'), true, '件数を出す')
      assert.equal(text.includes('金庫には何も書いていません'), true)
      assert.equal(text.includes(missing.title), true, '無い項目の名前を出す')
      for (const hidden of [missing.user, missing.secret, secret, unlock]) assert.equal(text.includes(hidden), false, 'ID・パスワードを画面に出さない')
      const cell = await run("(() => { const r = flow.dialog().querySelector('td.compare-result').getBoundingClientRect(); return { width: r.width, right: r.right } })()")
      assert.equal(cell.width > 40 && cell.right <= viewport.width, true, `結果の列が見える: ${JSON.stringify(cell)}`)
      assert.deepEqual(await run('flow.logins()'), [title], '見比べただけでは金庫が変わらない')

      await run("flow.button(flow.dialog(), '無い 2件の取り込みへ進む').click()")
      await wait("!!flow.button(flow.dialog(), '確認して取り込む')", '取り込みの確認へ進む')
      assert.deepEqual(await run('flow.logins()'), [title], '確認するまで金庫が変わらない')
      await run("flow.button(flow.dialog(), '確認して取り込む').click()")
      await wait("flow.dialog()?.textContent.includes('取込完了')", '取り込みを終える')
      const logins = await run('flow.logins()')
      assert.equal(logins.length, 3, '元の 1 件を残して 2 件を足す')
      assert.equal(logins.includes(missing.title) && logins.includes(title), true)
      assert.equal((await run(`flow.entryState(${JSON.stringify(entryId)})`)).secret === secret, true, '在った項目を変えない')
    } finally {
      for (const client of clients) client.close()
      try { await browser?.shutdown() } finally {
        await server.close()
        await rm(directory, { recursive: true, force: true })
      }
    }
  })
}
