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
    unlock() {
      const form = doc().querySelector('.unlock-card')
      const input = form.querySelector('input[type=password]')
      Object.getOwnPropertyDescriptor(frame.contentWindow.HTMLInputElement.prototype, 'value').set.call(input, password)
      input.dispatchEvent(new Event('input', { bubbles: true }))
      chooseFile(form.querySelector('input[type=file]'), 'generated.kvkey', key)
      form.querySelector('[type=submit]').click()
    },
    chooseProposal() {
      chooseFile(doc().querySelector('.organize-dialog input[type=file]'), 'proposal.json', {
        version: 1, space: 'shared',
        changes: [{ op: 'rename', id: entry.id, title: '提案された項目名', reason: '整理案の試験' }],
      })
    },
    async saveFromAnotherSession() {
      const fresh = await unlockLocalVault(password, key)
      await saveLocalVault(fresh.entries.map(item => item.id === entry.id ? { ...item, description: '別の保存' } : item), fresh.session)
    },
    async savedEntry() {
      const { entries } = await unlockLocalVault(password, key)
      const { title, description, space } = entries.find(item => item.id === entry.id)
      return { title, description, space }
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
    browser = await launchChromium({ profilePrefix: 'kv-organize-conflict-', clients, headless: true, withExtension: false })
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

test('整理案の保存が競合したとき一覧に未保存の変更を出さない', { timeout: 120_000 }, () =>
  withVaultBrowser(async (run, wait) => {
    await run("flow.button('整理').click()")
    await wait("!!flow.button('AIに整理してもらう')", '整理案の入口')
    await run("flow.button('AIに整理してもらう').click()")
    await wait("!!flow.doc().querySelector('.organize-dialog input[type=file]')", '整理案の画面')
    await run('flow.chooseProposal()')
    await wait("!!flow.doc().querySelector('.organize-list input[type=checkbox]')", '整理案が読まれる')
    await run("flow.doc().querySelector('.organize-list input[type=checkbox]').click()")
    await run('flow.saveFromAnotherSession()')
    await run("flow.button('選んだ1件を適用').click()")
    await wait("flow.doc().querySelector('.notice-toast')?.textContent.includes('端末内保存に失敗しました')", '保存競合が通知される')
    assert.deepEqual(await run('flow.savedEntry()'), { title: '元の項目名', description: '別の保存', space: 'shared' })
    assert.equal(await run("flow.doc().querySelector('.list-pane').textContent.includes('提案された項目名')"), false)
    assert.equal(await run("flow.doc().querySelector('.list-pane').textContent.includes('元の項目名')"), true)
  }))

test('スペース移動の保存が競合したとき項目を元の一覧に残す', { timeout: 120_000 }, () =>
  withVaultBrowser(async (run, wait) => {
    await run("flow.button('整理').click()")
    await wait("!!flow.button('スペースを一括で移す（移行用）')", 'スペース移動の入口')
    await run("flow.button('スペースを一括で移す（移行用）').click()")
    await wait("!!flow.doc().querySelector('[aria-label=\"スペースを一括で移す\"] input[type=checkbox]')", 'スペース移動画面')
    await run("flow.doc().querySelector('[aria-label=\"スペースを一括で移す\"] input[type=checkbox]').click()")
    await run('flow.saveFromAnotherSession()')
    await run("flow.button('共有の全項目を個人へ').click()")
    await wait("flow.doc().querySelector('.notice-toast')?.textContent.includes('端末内保存に失敗しました')", '保存競合が通知される')
    assert.deepEqual(await run('flow.savedEntry()'), { title: '元の項目名', description: '別の保存', space: 'shared' })
    assert.equal(await run("flow.doc().querySelector('.list-pane').textContent.includes('元の項目名')"), true)
  }))
