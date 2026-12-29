import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

// A saved vault that cannot be read must never look like "no vault yet": the first-run screen offers to make a new
// one, and that replaces what is stored. The broken states here are real ones, made in the browser's own database.
async function withBrowser(verify) {
  const port = await freePort()
  const origin = 'http://127.0.0.1:' + port
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-unreadable-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, origin + '/robots.txt'), clients)
    const run = expression => evaluate(page, expression)
    const wait = (expression, label) => retry(() => run(expression), label, 25_000)
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページ')
    await verify({ page, run, wait, open: () => page.send('Page.navigate', { url: origin + '/' }) })
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
}

const CREATE = `(async () => {
  const core = await import('/src/core/index.ts')
  const storage = await import('/src/storage/vaultPersistence.ts')
  return (await storage.createLocalVault(crypto.randomUUID(), await core.generateKeyFile())).identity.userId
})()`
// Reads or changes the stored records without going through the app. Version 0 means "whatever is there".
const database = (version, work) => `new Promise((resolve, reject) => {
  const opening = indexedDB.open('key-vault-encrypted'${version ? ', ' + version : ''})
  opening.onerror = () => reject(opening.error)
  opening.onsuccess = () => {
    const db = opening.result
    const change = db.transaction(['envelopes', 'metadata'], 'readwrite')
    const envelopes = change.objectStore('envelopes'), metadata = change.objectStore('metadata')
    let answer
    ${work}
    change.oncomplete = () => { db.close(); resolve(answer) }
    change.onerror = () => { db.close(); reject(change.error) }
  }
})`
const COUNT = 'envelopes.count().onsuccess = event => { answer = event.target.result }'
const settled = "!!document.querySelector('.setup-start-card, .unlock-card, .vault-trouble')"

test('金庫の片方だけが欠けた時は、はじめての画面を出さず、残りを消さない', { timeout: 90_000 }, () => withBrowser(async ({ page, run, wait, open }) => {
  await run(CREATE)
  await run(database(0, "metadata.get('organization').onsuccess = event => { envelopes.delete(event.target.result.spaceIds.personal) }"))
  await open()
  await wait(settled, '起動の後の画面')
  assert.equal(await run("!!document.querySelector('.setup-start-card')"), false)
  assert.match(await run('document.body.innerText'), /金庫の一部が見つかりません/u)
  assert.equal(await run(database(0, COUNT)), 1)

  // Starting over stays possible, but only after an answer.
  await page.send('Page.enable')
  const startOver = async accept => {
    await run("setTimeout(() => document.querySelector('.vault-trouble .secondary').click()); true")
    await retry(() => page.send('Page.handleJavaScriptDialog', { accept }).then(() => true, () => false), '確かめの問い')
  }
  await startOver(false)
  assert.equal(await run("!!document.querySelector('.setup-start-card')"), false)
  await startOver(true)
  await wait("!!document.querySelector('.setup-start-card')", 'はじめての画面')
}))

test('保存を開けない時は、はじめての画面を出さず、残っていると伝える', { timeout: 90_000 }, () => withBrowser(async ({ run, wait, open }) => {
  await run(CREATE)
  // What an older copy of the app meets after a newer one has upgraded the database.
  await run(database(1000, ''))
  await open()
  await wait(settled, '起動の後の画面')
  assert.equal(await run("!!document.querySelector('.setup-start-card')"), false)
  assert.match(await run('document.body.innerText'), /保存済みの金庫を読めませんでした/u)
  assert.equal(await run(database(1000, COUNT)), 2)
}))

const COPY = `(async () => {
  const backup = await import('/src/storage/vaultBackup.ts')
  window.savedCopy = backup.serializeEncryptedVaultBackup(await backup.createEncryptedVaultBackup())
})()`
const STORED_USER = "metadata.get('organization').onsuccess = event => { answer = event.target.result?.userId }"
async function restoreCopy(run, wait) {
  await run("document.querySelectorAll('.setup-choice')[2].click()")
  await wait("!!document.querySelector('.setup-card input[type=file]')", '控えを選ぶ欄')
  await run(`(() => {
    const transfer = new DataTransfer()
    transfer.items.add(new File([savedCopy], 'saved.kvault', { type: 'application/json' }))
    const input = document.querySelector('.setup-card input[type=file]')
    input.files = transfer.files
    input.dispatchEvent(new Event('change', { bubbles: true }))
  })()`)
  await wait("!!document.querySelector('.unlock-card, .form-error')", '復元の結果')
}

test('はじめての画面で控えから戻すと、解錠の画面へ進む', { timeout: 90_000 }, () => withBrowser(async ({ run, wait, open }) => {
  await open()
  await wait("!!document.querySelector('.setup-start-card')", 'はじめての画面')
  const saved = await run(CREATE)
  await run(COPY)
  await run(database(0, 'envelopes.clear(); metadata.clear()'))
  await restoreCopy(run, wait)
  assert.equal(await run("!!document.querySelector('.unlock-card')"), true)
  assert.equal(await run(database(0, STORED_USER)), saved)
}))

test('はじめての画面を開いている間に出来た金庫を、控えの復元で上書きしない', { timeout: 90_000 }, () => withBrowser(async ({ run, wait, open }) => {
  await open()
  await wait("!!document.querySelector('.setup-start-card')", 'はじめての画面')
  await run(CREATE)
  await run(COPY)
  const kept = await run(CREATE)
  await restoreCopy(run, wait)
  assert.match(await run('document.body.innerText'), /保存済みの金庫があります/u)
  assert.equal(await run(database(0, STORED_USER)), kept)
}))
