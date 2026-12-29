import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { DOMParser, XMLSerializer } from '@xmldom/xmldom'
import kdbxweb from 'kdbxweb'
import { createServer } from 'vite'
import { attach, closeTarget, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

Object.assign(globalThis, { DOMParser, XMLSerializer })
const { Consts, Credentials, Kdbx, ProtectedValue } = kdbxweb

async function setup() {
  const core = await import('/src/core/index.ts')
  const store = await import('/src/storage/vaultPersistence.ts')
  const { PUBLIC_LIST_AUTO_KEY } = await import('/src/features/security/useSiteBreaches.ts')
  // Keep the unrelated, opt-out public list refresh off across both unlocks.
  localStorage.setItem(PUBLIC_LIST_AUTO_KEY, 'off')
  const phrase = crypto.randomUUID()
  const key = await core.generateKeyFile()
  store.clearVaultSession(await store.createLocalVault(phrase, key))
  const frame = document.createElement('iframe')
  frame.src = '/'
  document.body.append(frame)
  const doc = () => frame.contentDocument
  const button = label => [...doc().querySelectorAll('button')].find(b => b.textContent.trim() === label)
  const dialog = () => doc().querySelector('.import-dialog')
  const inputText = (input, value) => {
    Object.getOwnPropertyDescriptor(frame.contentWindow.HTMLInputElement.prototype, 'value').set.call(input, value)
    input.dispatchEvent(new Event('input', { bubbles: true }))
  }
  window.flow = { doc, button, dialog, inputText,
    fillUnlockForm() {
      const form = doc().querySelector('.unlock-card')
      inputText(form.querySelector('input[type=password]'), phrase)
      const transfer = new DataTransfer()
      transfer.items.add(new File([JSON.stringify(key)], 'generated.kvkey'))
      const input = form.querySelector('input[type=file]')
      input.files = transfer.files
      input.dispatchEvent(new Event('change', { bubbles: true }))
    },
    async writeFromOtherSession() {
      const { draftToEntry } = await import('/src/features/vault/entryDraft.ts')
      const { entries, session } = await store.unlockLocalVault(phrase, key)
      try {
        const entry = draftToEntry({ kind: 'group', title: '別セッションの項目', parentId: null,
          space: 'personal', environment: 'other', ownerLabel: '', tags: '', description: '',
          username: '', password: '', url: '', favorite: false })
        await store.saveLocalVault([...entries, entry], session)
      } finally { store.clearVaultSession(session) }
    },
    async holdWrites() {
      // Hold a real IndexedDB transaction so the application's commit cannot finish.
      await new Promise((resolve, reject) => {
        const open = indexedDB.open('key-vault-encrypted')
        open.onerror = () => reject(open.error)
        open.onsuccess = () => {
          const database = open.result
          const transaction = database.transaction('envelopes', 'readwrite')
          transaction.oncomplete = () => database.close()
          let hold = true
          window.flow.releaseWrites = () => { hold = false }
          const tick = () => {
            const read = transaction.objectStore('envelopes').count()
            read.onsuccess = () => { resolve(); if (hold) tick() }
          }
          tick()
        }
      })
    },
    async contains(title) {
      const { entries, session } = await store.unlockLocalVault(phrase, key)
      try { return entries.some(entry => entry.title === title) }
      finally { store.clearVaultSession(session) }
    },
    async matches(expected) {
      const { entries, session } = await store.unlockLocalVault(phrase, key)
      try {
        const entry = entries.find(item => item.title === expected.title)
        if (!entry) return false
        if (entry.fields.some(item => !item.sensitive && item.value === expected.password)) {
          throw new Error('再解錠した金庫の非秘密欄にもパスワードが保存されました。')
        }
        const field = purpose => entry.fields.find(item => item.purpose === purpose)?.value
        return entry.url === expected.url && field('password') === expected.password
          && field('username') === expected.username && entry.description.includes(expected.note)
          && (!expected.otp || (field('otp-secret') && new URL(field('otp-secret')).searchParams.get('secret') === expected.otp))
          && (!expected.group || entries.find(item => item.id === entry.parentId)?.title === expected.group)
          && (!expected.dates || expected.dates.every(date => entry.description.includes(date) || entry.fields.some(item => item.value === date)))
      } finally { store.clearVaultSession(session) }
    },
  }
}

function csv(rows) {
  return rows.map(row => row.map(value => '"' + value.replaceAll('"', '""') + '"').join(',')).join('\r\n')
}

test('書き出し形式ごとに確認・保存し、施錠後の試験金庫と元ファイルを照合する', { timeout: 300_000 }, async t => {
  const port = await freePort()
  const origin = 'http://127.0.0.1:' + port
  const server = await createServer({ logLevel: 'error', optimizeDeps: { include: ['kdbxweb', 'hash-wasm'] }, server: { host: '127.0.0.1', port, strictPort: true } })
  const directory = await mkdtemp(join(tmpdir(), 'kv-formats-'))
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-formats-', clients })
    for (const format of ['Chrome', 'Edge', 'Apple', 'KeePassXC', 'KDBX', 'KeePass1-Created', 'KeePass1-TOTP', 'KeePass1-QuotedNote']) await t.test(format, async subtest => {
      const target = await openTarget(browser.debugPort, origin + '/robots.txt')
      subtest.after(() => closeTarget(browser.debugPort, target.id))
      const page = await attach(target, clients)
      const run = expression => evaluate(page, expression)
      const wait = (expression, label) => retry(() => run(expression), label, 25_000)
      const unlock = async () => {
        await wait("!!flow.doc()?.querySelector('.unlock-card')", '施錠画面')
        await run('flow.fillUnlockForm()')
        const submit = "flow.doc().querySelector('.unlock-card button[type=submit]')"
        await wait(`${submit}?.disabled === false`, '解錠ボタンが有効になる')
        await run(`${submit}.click()`)
      }
      const expected = { title: format, url: 'https://login.example.test/', username: randomUUID(), password: randomUUID(), note: '試験, メモ' }
      const master = randomUUID()
      let bytes
      if (format === 'KDBX') {
        const database = Kdbx.create(new Credentials(ProtectedValue.fromString(master)), '検証用')
        database.setKdf(Consts.KdfId.Aes)
        const entry = database.createEntry(database.getDefaultGroup())
        for (const [key, value] of Object.entries({ Title: format, UserName: expected.username, Password: expected.password, URL: expected.url, Notes: expected.note })) entry.fields.set(key, ProtectedValue.fromString(value))
        bytes = Buffer.from(await database.save())
      } else if (format.startsWith('KeePass1-')) {
        const quotedNote = format === 'KeePass1-QuotedNote'
        const firstPassword = quotedNote ? 'Created' : format.slice('KeePass1-'.length)
        const firstNote = quotedNote ? 'メモ,Group,Title,Username,Password,URL,Notes,\r\n続き' : ''
        bytes = Buffer.from(csv([
          ['先頭行', randomUUID(), firstPassword, 'https://first.example.test/', firstNote],
          [expected.title, expected.username, expected.password, expected.url, expected.note],
        ]))
      } else {
        let headers = ['name', 'url', 'username', 'password', 'note']
        let row = [format, expected.url, expected.username, expected.password, expected.note]
        if (format === 'Apple' || format === 'KeePassXC') {
          const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
          expected.otp = [...randomBytes(32)].map(value => alphabet[value % 32]).join('')
          const otp = 'otpauth://totp/example?secret=' + expected.otp
          if (format === 'Apple') { headers = ['Title', 'URL', 'Username', 'Password', 'Notes', 'OTPAuth']; row.push(otp) }
          else {
            expected.group = '試験グループ'
            expected.note += '\\'
            expected.dates = ['2024-01-02T03:04:05Z', '2025-02-03T04:05:06Z']
            headers = ['Group', 'Title', 'Username', 'Password', 'URL', 'Notes', 'TOTP', 'Icon', 'Last Modified', 'Created']
            row = [expected.group, format, expected.username, expected.password, expected.url, expected.note, otp, '0', expected.dates[1], expected.dates[0]]
          }
        }
        bytes = Buffer.from(csv([headers, row]))
      }
      const file = join(directory, format + (format === 'KDBX' ? '.kdbx' : '.csv'))
      await writeFile(file, bytes)
      await wait("document.readyState === 'complete'", '起動')
      await page.send('Storage.clearDataForOrigin', { origin, storageTypes: 'all' })
      await run('(' + setup.toString() + ')()')
      await unlock()
      const keePass = format.startsWith('KeePass') || format === 'KDBX'
      const label = keePass ? 'KeePass から取り込む' : '他のアプリ・ブラウザから取り込む'
      const openImport = async () => {
        await wait("!!flow.button('取り込みと書き出し')", '解錠')
        await run("flow.button('取り込みと書き出し').click()")
        await wait('!!flow.button(' + JSON.stringify(label) + ')', '取り込みの一覧を開く')
        await run('flow.button(' + JSON.stringify(label) + ').click()')
      }
      await openImport()
      const secrets = [expected.password, expected.otp, master].filter(Boolean)
      const consoleChecks = []
      page.on('Runtime.consoleAPICalled', ({ args }) => {
        consoleChecks.push(Promise.all(args.map(async arg => {
          if (secrets.some(secret => JSON.stringify(arg).includes(secret))) return true
          if (!arg.objectId) return false
          const inspected = await page.send('Runtime.callFunctionOn', {
            objectId: arg.objectId,
            functionDeclaration: 'function(secrets) { const text = JSON.stringify(this); return !!text && secrets.some(secret => text.includes(secret)) }',
            arguments: [{ value: secrets }], returnByValue: true,
          })
          if (inspected.exceptionDetails) throw new Error('コンソールの出力内容を照合できませんでした。')
          return inspected.result.value === true
        })))
      })
      let exposed = false
      let externalRequest = false
      await page.send('Network.enable')
      page.on('Network.requestWillBeSent', ({ request }) => {
        const destination = new URL(request.url)
        if (['http:', 'https:'].includes(destination.protocol) && destination.origin !== origin) externalRequest = true
        const data = request.url + (request.postData ?? '') + JSON.stringify(request.headers)
        if ([expected.username, expected.password, expected.otp, master].filter(Boolean).some(value => data.includes(value))) exposed = true
      })
      const pick = async path => {
        const input = await page.send('Runtime.evaluate', { expression: "flow.dialog().querySelector('input[type=file]')" })
        await page.send('DOM.setFileInputFiles', { objectId: input.result.objectId, files: [path] })
      }
      if (expected.otp) {
        const invalid = join(directory, format + '-invalid.csv')
        await writeFile(invalid, bytes.toString().replace('otpauth://totp/', 'otpauth://hotp/'))
        await pick(invalid)
        await wait("!!flow.dialog()?.querySelector('[role=alert], .form-error')", '非対応の確認コードは保存前に止める')
        assert.equal(await run("flow.dialog().textContent.includes(" + JSON.stringify(expected.otp) + ")"), false)
      }
      await pick(file)
      if (format === 'KDBX') {
        await wait("!!flow.dialog().querySelector('input[type=password]')", 'KDBX解錠画面')
        await run("flow.inputText(flow.dialog().querySelector('input[type=password]'), " + JSON.stringify(master) + ")")
        await run("flow.button('開いて内容を確認').click()")
      }
      await wait("!!flow.dialog()?.querySelector('tbody tr, .form-error')", '取り込み確認')
      assert.equal(await run("!!flow.dialog().querySelector('tbody tr')"), true, '選択した実ファイルを受理する')
      const secretInPreview = await run('(' + (secrets => {
        const root = window.flow.dialog()
        const titles = [...root.querySelectorAll('[title], [aria-label], input:not([type=password])')]
          .flatMap(element => [element.title, element.getAttribute('aria-label'), element.value])
        return secrets.some(secret => [root.textContent, ...titles].some(value => value?.includes(secret)))
      }).toString() + ')(' + JSON.stringify(secrets) + ')')
      assert.equal(secretInPreview, false, '通常の確認画面にパスワードや確認コードの元の値を表示しない')
      if (format === 'KDBX') assert.equal(await run("flow.dialog().textContent.includes('削除します')"), false, '暗号化された原本の削除を促さない')
      if (format !== 'KDBX') await run("flow.dialog().querySelector('.deletion-check input')?.click()")
      if (format === 'KeePassXC') {
        await run('flow.writeFromOtherSession()')
        await run('flow.holdWrites()')
        try {
          await run("flow.button('確認して取り込む').click()")
          assert.equal(await run("flow.dialog().textContent.includes('取込完了')"), false, '実際の書込完了までは未完了')
          assert.equal(await run("!!flow.button('検証')"), false, '書込中は検証できない')
        } finally { await run('flow.releaseWrites()') }
        await wait("!!flow.dialog()?.querySelector('.form-error')", '同時更新による保存拒否を通知')
        assert.equal(await run("!!flow.button('検証') || flow.dialog().textContent.includes('取込完了')"), false)
        assert.equal(await run("flow.button('確認して取り込む')?.disabled"), false, '失敗後に再試行できる')
        assert.equal(await run('flow.contains(' + JSON.stringify(format) + ')'), false, '競合した取り込みは未保存')
        await run("flow.dialog().querySelector('[aria-label=閉じる]').click(); flow.button('ロック').click()")
        await unlock()
        await openImport()
        await pick(file)
        await wait("!!flow.dialog()?.querySelector('tbody tr')", '元のファイルを再確認')
        await run("flow.dialog().querySelector('.deletion-check input').click()")
      }
      await run("flow.button('確認して取り込む').click()")
      if (keePass) {
        await wait("!!flow.button('検証')", '暗号化保存')
        await run("flow.button('検証').click()")
        await wait("flow.dialog()?.textContent.includes('検証一致')", '保存内容照合')
        await run("flow.button('閉じる').click()")
      } else {
        await wait("!flow.dialog()", '暗号化保存')
      }
      await wait('flow.contains(' + JSON.stringify(format) + ')', '端末内への保存')
      await run("flow.button('ロック').click()")
      await wait("!!flow.doc()?.querySelector('.unlock-card')", '再施錠')
      assert.equal(await run('flow.matches(' + JSON.stringify(expected) + ')'), true, '再解錠後の保存先・項目が書き出しと一致')
      if (format === 'KeePassXC') assert.equal(await run("flow.contains('別セッションの項目')"), true, '競合元の更新も保持する')
      assert.equal(externalRequest, false, '取り込み中に試験サイトの外へHTTP通信しない')
      assert.equal(exposed, false, '入力値を通信に含めない')
      assert.equal((await Promise.all(consoleChecks)).flat().some(Boolean), false, 'コンソールに秘密を書かない')
      assert.equal((await readFile(file)).equals(bytes), true, '元ファイルの保持')

    })
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close(); await rm(directory, { recursive: true, force: true }) }
  }
})
