import assert from 'node:assert/strict'
import { mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

async function prepare() {
  const core = await import('/src/core/index.ts')
  const storage = await import('/src/storage/vaultPersistence.ts')
  const { draftToEntry } = await import('/src/features/vault/entryDraft.ts')
  const passphrase = crypto.randomUUID()
  const key = await core.generateKeyFile()
  const initial = await storage.createLocalVault(passphrase, key)
  const login = draftToEntry({ kind: 'login', title: '移動元', url: '', username: crypto.randomUUID(), password: crypto.randomUUID(),
    parentId: null, space: 'shared', tags: '', description: '', environment: 'other', ownerLabel: '', favorite: false })
  const folder = { ...login, id: crypto.randomUUID(), title: '保存先', kind: 'group', space: 'personal', fields: [] }
  await storage.saveLocalVault([login, folder], initial)
  const frame = document.createElement('iframe')
  frame.src = '/'
  document.body.append(frame)
  const doc = () => frame.contentDocument
  const button = (selector, text) => [...doc().querySelectorAll(selector)].find(node => node.textContent.trim() === text)
  const fill = (node, value) => {
    Object.getOwnPropertyDescriptor(frame.contentWindow.HTMLInputElement.prototype, 'value').set.call(node, value)
    node.dispatchEvent(new Event('input', { bubbles: true }))
  }
  window.flow = {
    doc, button,
    unlock() {
      const form = doc().querySelector('.unlock-card')
      fill(form.querySelector('[type=password]'), passphrase)
      const data = new DataTransfer()
      data.items.add(new File([JSON.stringify(key)], 'test.kvkey', {type:'application/json'}))
      const file = form.querySelector('[type=file]')
      file.files = data.files
      file.dispatchEvent(new Event('change', {bubbles:true}))
    },
    choose() {
      const form = doc().querySelector('.entry-dialog')
      if (!form.querySelector('input[required]').value) fill(form.querySelector('input[required]'), '新規')
      const select = [...form.querySelectorAll('select')].find(el => [...el.options].some(option => option.value === folder.id))
      select.value = folder.id
      select.dispatchEvent(new Event('change', {bubbles:true}))
    },
    async staleWriteAfterRegistration(purge) {
      const stale = await storage.unlockLocalVault(passphrase, key)
      const active = await storage.unlockLocalVault(passphrase, key)
      const added = { ...login, id: crypto.randomUUID(), title: '後から登録', space: 'personal', parentId: folder.id }
      await storage.saveLocalEntry([...active.entries, added], active.session, added)
      let rejected = false
      try {
        if (purge) await storage.purgeSpaceHistory('personal', stale.session)
        else await storage.saveLocalVault([], stale.session)
      } catch { rejected = true }
      const reopened = await storage.unlockLocalVault(passphrase, key)
      return {
        rejected,
        originalPresent: reopened.entries.some(entry => entry.id === login.id && entry.space === 'shared'),
        folderPresent: reopened.entries.some(entry => entry.id === folder.id),
        addedPresent: reopened.entries.some(entry => entry.id === added.id && entry.parentId === folder.id),
      }
    },
    async removeFolder() {
      const other = await storage.unlockLocalVault(passphrase, key)
      await storage.saveLocalVault(other.entries.filter(entry => entry.id !== folder.id), other.session)
    },
    async intact() {
      const { entries } = await storage.unlockLocalVault(passphrase, key)
      return entries.length === 1 && entries[0].id === login.id && entries[0].space === 'shared'
        && entries[0].parentId === null && !entries.some(entry => entry.id === folder.id)
    },
  }
}

for (const operation of ['登録', '保管庫間の移動', '通常保存', '履歴整理']) {
  const staleWriter = operation === '通常保存' || operation === '履歴整理'
  const title = operation + (staleWriter ? 'も先に登録した項目を古い版で消さない' : 'では別セッションが先に削除した親へ書き込まない')
  test(title, {timeout: 90_000}, async () => {
    const port = await freePort()
    const cacheDir = await mkdtemp(join(tmpdir(), 'kv-entry-vite-'))
    let server
    const clients = []
    let browser
    try {
      server = await createServer({cacheDir, logLevel:'error', server:{host:'127.0.0.1', port, strictPort:true}})
      await server.listen()
      browser = await launchChromium({profilePrefix:'kv-entry-race-', clients})
      const page = await attach(await openTarget(browser.debugPort, 'http://127.0.0.1:' + port + '/robots.txt'), clients)
      const run = expr => evaluate(page, expr)
      const wait = (expr, reason) => retry(() => run(expr), reason)
      await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'","試験ページ")
      await run('void (' + prepare.toString() + ')().catch(error => { window.setupFailure = error.name })')
      await wait("window.setupFailure || !!window.flow?.doc()?.querySelector('.unlock-card')","試験金庫の準備")
      assert.equal(await run('window.setupFailure ?? null'), null, '試験金庫の準備に失敗しました')
      await run('flow.unlock()')
      await wait("!!flow.doc().querySelector('.unlock-card .keyfile-drop.has-file') && !!flow.doc().querySelector('.unlock-card button[type=submit]:enabled')","鍵の選択と解錠ボタンの有効化")
      await run("flow.doc().querySelector('.unlock-card button[type=submit]').click()")
      await wait("!!flow.doc().querySelector('[aria-label=ルートに登録]')","解錠")
      if (staleWriter) {
        assert.deepEqual(await run('flow.staleWriteAfterRegistration(' + (operation === '履歴整理') + ')'), { rejected:true, originalPresent:true, folderPresent:true, addedPresent:true })
        return
      }
      if (operation === '保管庫間の移動') {
        await run("flow.button('.tree-select','移動元').click()")
        await run("flow.doc().querySelector('.detail-edit').click()")
      } else {
        await run("flow.doc().querySelector('[aria-label=ルートに登録]').click()")
      }
      await run("flow.doc().querySelector('.entry-dialog .destination input[type=radio]').click()")
      await run('flow.choose()')
      await run('flow.removeFolder()')
      await run("flow.doc().querySelector('.entry-dialog [type=submit]').click()")
      await wait("!flow.doc().querySelector('.entry-dialog') || !!flow.doc().querySelector('.notice-toast')?.textContent.includes('保存先')","確定時の結果")
      if (await run("!flow.doc().querySelector('.entry-dialog')")) await wait("flow.intact().then(ok => !ok)","保存後の金庫")
      assert.equal(await run('flow.intact()'),true,'金庫を再度開いて、削除済みの親・未登録の新規項目・元の項目を確認する')
      assert.equal(await run("!!flow.doc().querySelector('.entry-dialog')"),true,'編集画面に留まって保存先を確認する')
    } finally {
      for (const client of clients) client.close()
      try { await browser?.shutdown() } finally {
        try { await server?.close() } finally { await rm(cacheDir, {recursive:true, force:true}) }
      }
    }
  })
}
