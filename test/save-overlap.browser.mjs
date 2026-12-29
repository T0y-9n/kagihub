import assert from 'node:assert/strict'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

async function prepare() {
  const { generateKeyFile } = await import('/src/core/index.ts')
  const { createLocalVault, saveLocalVault, unlockLocalVault } = await import('/src/storage/vaultPersistence.ts')
  const { draftToEntry } = await import('/src/features/vault/entryDraft.ts')
  const password = crypto.randomUUID()
  const key = await generateKeyFile()
  const session = await createLocalVault(password, key)
  const entry = draftToEntry({
    kind: 'login', title: '元の項目名', url: 'https://example.test/', username: crypto.randomUUID(),
    password: crypto.randomUUID(), parentId: null, space: 'shared', tags: '', description: '',
    environment: 'other', ownerLabel: '', favorite: false,
  })
  await saveLocalVault([entry], session)
  const frame = document.createElement('iframe')
  frame.src = '/'
  document.body.append(frame)
  const doc = () => frame.contentDocument

  function chooseFile(input, name, value) {
    const transfer = new DataTransfer()
    transfer.items.add(new File([JSON.stringify(value)], name, { type: 'application/json' }))
    input.files = transfer.files
    input.dispatchEvent(new Event('change', { bubbles: true }))
  }

  window.flow = {
    doc,
    button: text => [...doc().querySelectorAll('button')].find(button => button.textContent.trim() === text),
    confirmClear: () => [...doc().querySelectorAll('[role=alertdialog] button')].find(button => button.textContent.trim() === '消す'),
    async activityKinds() {
      const { readLocalActivityLog } = await import('/src/storage/vaultPersistence.ts')
      const { session: opened } = await unlockLocalVault(password, key)
      return (await readLocalActivityLog(opened)).map(row => row.kind)
    },
    unlock() {
      const form = doc().querySelector('.unlock-card')
      const input = form.querySelector('input[type=password]')
      Object.getOwnPropertyDescriptor(frame.contentWindow.HTMLInputElement.prototype, 'value').set.call(input, password)
      input.dispatchEvent(new Event('input', { bubbles: true }))
      chooseFile(form.querySelector('input[type=file]'), 'generated.kvkey', key)
      form.querySelector('[type=submit]').click()
    },
    async savedEntry() {
      const { entries } = await unlockLocalVault(password, key)
      const { title, archived } = entries.find(item => item.id === entry.id)
      return { title, archived: archived === true }
    },
  }
}

async function withVaultBrowser(check) {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-save-overlap-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
    const run = expression => evaluate(page, expression)
    const wait = (expression, message) => retry(() => run(expression), message, 35_000)
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページの起動')
    await run(`(${prepare.toString()})()`)
    await wait("!!flow.doc().querySelector('.unlock-card [type=submit]:enabled')", '解錠ボタンが押せる')
    await run('flow.unlock()')
    await wait("flow.doc().querySelector('.list-pane')?.textContent.includes('元の項目名')", '元の項目が表示される')
    await check(run, wait)
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
}

test('操作の記録を消した直後にアーカイブしても、両方が残る', { timeout: 120_000 }, () =>
  withVaultBrowser(async (run, wait) => {
    await run("[...flow.doc().querySelectorAll('.list-pane button')].find(button => button.textContent.includes('元の項目名')).click()")
    await wait("!!flow.button('アーカイブする')", '項目の詳細が出る')
    await run("flow.button('設定').click()")
    await wait("!!flow.button('操作の記録を見る')", '設定に操作の記録の入口が出る')
    await run("flow.button('操作の記録を見る').click()")
    await wait("flow.button('操作の記録を消す')?.disabled === false", '消せる記録が在る')
    await run("flow.button('操作の記録を消す').click()")
    await wait("!!flow.confirmClear()", '消す前の確かめが出る')
    // Both presses in one task: the second starts while the first is still being written.
    await run("flow.confirmClear().click(); flow.button('アーカイブする').click()")
    await wait("flow.savedEntry().then(entry => entry.archived)", 'アーカイブが保存される')
    assert.equal(await run("flow.doc().querySelector('.notice-toast')?.textContent.includes('できませんでした') ?? false"), false)
    assert.equal((await run('flow.activityKinds()')).includes('unlock'), false)
  }))
