import assert from 'node:assert/strict'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

// Secure notes, payment cards and identities / qualifications (1Password's "Secure Note", "Credit Card",
// "Identity" and "Driver License"), with an expiry notice. The vault, the card number (a public test
// number) and the passwords are made by the test; nothing real is opened. Set KV_SHOTS to a folder to
// keep screenshots of each screen.
const VISA = '4' + '1'.repeat(15)
const SHOTS = process.env.KV_SHOTS

async function prepare() {
  const core = await import('/src/core/index.ts')
  const storage = await import('/src/storage/vaultPersistence.ts')
  const { draftToEntry } = await import('/src/features/vault/entryDraft.ts')
  const passphrase = crypto.randomUUID()
  const key = await core.generateKeyFile()
  const initial = await storage.createLocalVault(passphrase, key)
  await storage.saveLocalVault([{ ...draftToEntry({ kind: 'login', title: '既存のログイン', url: 'https://shop.example/login', username: 'office',
    password: crypto.randomUUID() + '-Aa1!', parentId: null, space: 'shared', tags: '', description: '', environment: 'cloud', ownerLabel: '', favorite: false }),
  passwordMaxAgeDays: 0 }], initial)
  localStorage.setItem('key-vault.public-lists-auto.v1', 'off')
  document.body.style.margin = '0'
  const frame = document.createElement('iframe')
  frame.src = '/'
  frame.style.cssText = 'display:block;border:0;width:100vw;height:100vh'
  document.body.append(frame)
  const doc = () => frame.contentDocument
  const fill = (node, value) => {
    const view = frame.contentWindow
    const proto = node instanceof view.HTMLTextAreaElement ? view.HTMLTextAreaElement.prototype
      : node instanceof view.HTMLSelectElement ? view.HTMLSelectElement.prototype : view.HTMLInputElement.prototype
    Object.getOwnPropertyDescriptor(proto, 'value').set.call(node, value)
    node.dispatchEvent(new Event(node instanceof view.HTMLSelectElement ? 'change' : 'input', { bubbles: true }))
  }
  const day = offset => {
    const date = new Date()
    date.setDate(date.getDate() + offset)
    return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`
  }
  window.flow = {
    doc,
    day,
    unlock() {
      const form = doc().querySelector('.unlock-card')
      fill(form.querySelector('[type=password]'), passphrase)
      const data = new DataTransfer()
      data.items.add(new File([JSON.stringify(key)], 'test.kvkey', { type: 'application/json' }))
      const file = form.querySelector('[type=file]')
      file.files = data.files
      file.dispatchEvent(new Event('change', { bubbles: true }))
      form.querySelector('[type=submit]').click()
    },
    button: label => [...doc().querySelectorAll('button')].find(node => node.textContent.trim() === label || node.getAttribute('aria-label') === label),
    treeRows: () => [...doc().querySelectorAll('.tree-select')].map(node => node.textContent.trim()),
    treeRow: title => [...doc().querySelectorAll('.tree-select')].find(node => node.textContent.trim() === title),
    detailTitle: () => doc().querySelector('.detail-pane h2')?.textContent ?? null,
    detailText: () => doc().querySelector('.detail-pane')?.textContent ?? '',
    eyebrow: () => doc().querySelector('.detail-pane .eyebrow')?.textContent ?? null,
    editor: () => doc().querySelector('form.entry-dialog'),
    input(label) {
      const node = [...flow.editor().querySelectorAll('label')].find(item => item.firstChild?.textContent?.trim() === label)
      return node?.querySelector('input, textarea, select')
    },
    set: (label, value) => fill(flow.input(label), value),
    save: () => flow.editor().querySelector('[type=submit]').click(),
    listSubs: () => [...doc().querySelectorAll('.entry-sub')].map(node => node.textContent.trim()),
    expiryState: () => doc().querySelector('.detail-pane .item-expiry')?.className ?? null,
    chooseNotice: days => fill(doc().querySelector('.detail-pane select[aria-label="期限の知らせ"]'), String(days)),
    notice: () => doc().querySelector('.detail-pane select[aria-label="期限の知らせ"]')?.value ?? null,
    reveal: label => flow.button(`${label}を表示`).click(),
    shown(label) {
      return [...doc().querySelectorAll('.detail-pane .secret-field')].find(node => node.querySelector('.field-label')?.textContent === label)
        ?.querySelector('.field-value')?.textContent ?? null
    },
    // Names of the parts whose box reaches outside the window, or whose content is wider than the part.
    // Parts inside a scrolling dialog only need to fit across: `across` skips the bottom edge.
    outside(selectors, across = false) {
      const width = frame.contentWindow.innerWidth, height = across ? Infinity : frame.contentWindow.innerHeight
      return selectors.flatMap(selector => [...doc().querySelectorAll(selector)].map(node => [selector, node])).filter(([, node]) => {
        const box = node.getBoundingClientRect()
        return box.width === 0 || box.left < 0 || box.right > width + 0.5 || box.bottom > height + 0.5 || node.scrollWidth > node.clientWidth + 1
      }).map(([selector, node]) => {
        // Name the widest child that sticks out, so a failure says what to fix.
        const edge = node.getBoundingClientRect().right
        const wide = [...node.querySelectorAll('*')].filter(child => child.getBoundingClientRect().right > edge + 0.5)
          .map(child => `${child.tagName.toLowerCase()}.${child.className || ''}[${child.firstChild?.textContent?.trim().slice(0, 12) ?? ''}]`)
        const box = node.getBoundingClientRect()
        const size = `${Math.round(box.left)}-${Math.round(box.right)}x${Math.round(box.bottom)} scroll ${node.scrollWidth}/${node.clientWidth}`
        return wide.length ? `${selector} ${size} <- ${wide.slice(0, 3).join(' / ')}` : `${selector} ${size}`
      })
    },
  }
}

test('メモ・カード・身分証と資格を作り、期限の知らせを変え、施錠して開き直しても値と知らせが残り、1180x820 の窓に収まる', { timeout: 300_000 }, async () => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-item-kinds-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients, ['Runtime', 'Page'])
    await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })
    const run = expression => evaluate(page, expression)
    const wait = (expression, reason, timeout) => retry(() => run(expression), reason, timeout)
    const shot = async name => {
      if (!SHOTS) return
      mkdirSync(SHOTS, { recursive: true })
      const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
      writeFileSync(join(SHOTS, `${name}.png`), Buffer.from(data, 'base64'))
    }
    const unlock = async reason => {
      await wait("window.flow?.doc()?.querySelector('.unlock-card [type=submit]')?.disabled === false", reason, 60_000)
      await run('flow.unlock()')
      await wait("!!flow.treeRow('既存のログイン')", reason + 'の後の木')
    }
    const create = async (kind, title, values, check) => {
      await run("flow.button('登録').click()")
      await wait('!!flow.editor()', `${kind}の新規の窓`)
      await run(`flow.button(${JSON.stringify(kind)}).click()`)
      await wait(`!!flow.input(${JSON.stringify(Object.keys(values)[0])})`, `${kind}の欄`)
      await run(`flow.set('名前（必須）', ${JSON.stringify(title)})`)
      for (const [label, value] of Object.entries(values)) await run(`flow.set(${JSON.stringify(label)}, ${JSON.stringify(value)})`)
      if (check) await check()
      await run('flow.save()')
      await wait('!flow.editor()', `${kind}を保存して窓が閉じる`)
      await wait(`flow.detailTitle() === ${JSON.stringify(title)}`, `${kind}の詳細`)
    }

    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページ')
    await run(`void (${prepare.toString()})().catch(error => { window.setupFailure = error.name })`)
    await wait("window.setupFailure || !!window.flow?.doc()?.querySelector('.unlock-card')", '試験金庫の準備', 60_000)
    assert.equal(await run('!window.setupFailure'), true)
    await unlock('解錠')

    await create('クレジットカード', '普段のカード', { 名義: 'TARO YAMADA', カード番号: VISA, 有効期限: '03/99', セキュリティコード: '123' }, async () => {
      assert.match(await run("flow.editor().querySelector('.card-number-hint')?.textContent ?? ''"), /^VISA$/, 'ブランドが出て、チェック桁の警告は出ない')
      assert.deepEqual(await run("flow.outside(['form.entry-dialog'])"), [], 'カードの入力の窓が 1180x820 に収まる')
      assert.deepEqual(await run("flow.outside(['form.entry-dialog .form-grid', 'form.entry-dialog .password-input-row'], true)"), [], 'カードの欄が横にはみ出さない')
      await shot('1_カードの入力')
    })
    assert.equal(await run('flow.eyebrow()'), 'クレジットカード')
    assert.equal(await run(`flow.detailText().includes(${JSON.stringify(VISA)})`), false, 'カード番号は隠れている')
    assert.ok((await run('flow.listSubs()')).includes('VISA •••• 1111'), '一覧にブランドと下 4 桁')
    assert.deepEqual(await run("flow.outside(['.detail-pane', '.detail-edit', '.detail-action-menu summary', '.entry-list'])"), [], 'カードの詳細が窓に収まる')
    await shot('2_カードの詳細')

    const soon = await run('flow.day(200)')
    await create('身分証・資格', '介護福祉士の登録証', { 種類の名前: '介護福祉士', 氏名: '山田 太郎', 番号: 'R-0001', 有効期限: soon })
    assert.match(await run('flow.expiryState()'), /item-expiry ok/, '200 日先は既定の 90 日の外')
    await run('flow.chooseNotice(365)')
    await wait("/item-expiry soon/.test(flow.expiryState())", '知らせを 1 年前にすると黄色になる')
    assert.equal(await run('flow.notice()'), '365')
    assert.deepEqual(await run("flow.outside(['.detail-pane', '.detail-edit', '.detail-action-menu summary'])"), [], '身分証の詳細が窓に収まる')
    await run("flow.doc().querySelector('.detail-pane').scrollTop = 10000")
    await shot('3_身分証の詳細_期限が近い')

    await create('秘密のメモ', '金庫のメモ', { 本文: '一行目\n二行目' })
    await run("flow.button('本文を書式なしで見る').click()")
    await wait("!!flow.doc().querySelector('.detail-pane .note-field .markdown-plain')", '本文を書式なしで表示')
    assert.equal(await run("flow.doc().querySelector('.detail-pane .note-field .markdown-plain')?.textContent"), '一行目\n二行目')
    await shot('5_メモの詳細')

    await run("flow.button('金庫の点検').click()")
    await wait("!!flow.doc().querySelector('.item-expiry-audit')", '安全の画面')
    const audit = await run("flow.doc().querySelector('.item-expiry-audit').textContent")
    assert.match(audit, /有効期限が切れた・近いものが1件あります/)
    assert.match(audit, /介護福祉士の登録証/)
    assert.doesNotMatch(audit, /R-0001/)
    await shot('4_安全の画面')
    await run("flow.doc().querySelector('dialog.vault-audit-dialog button[aria-label=\"点検を閉じる\"]').click()")
    await wait("!flow.doc().querySelector('.item-expiry-audit')", '安全の画面を閉じる')

    await run("flow.button('ロック').click()")
    await unlock('もう一度の解錠')
    for (const title of ['普段のカード', '介護福祉士の登録証', '金庫のメモ']) assert.ok((await run('flow.treeRows()')).includes(title), `${title}が施錠の後も残る`)
    await run("flow.treeRow('普段のカード').click()")
    await wait("flow.detailTitle() === '普段のカード'", 'カードを開き直す')
    await run("flow.reveal('カード番号')")
    await wait(`flow.shown('カード番号') === ${JSON.stringify(VISA)}`, 'カード番号が施錠の後も同じ')
    await run("flow.treeRow('介護福祉士の登録証').click()")
    await wait("flow.detailTitle() === '介護福祉士の登録証'", '身分証を開き直す')
    assert.equal(await run('flow.notice()'), '365', '知らせの日数が施錠の後も残る')
    await run("flow.treeRow('金庫のメモ').click()")
    await wait("flow.detailTitle() === '金庫のメモ'", 'メモを開き直す')
    assert.equal(await run("flow.doc().querySelector('.detail-pane .note-field .markdown-plain')?.textContent"), '一行目\n二行目', 'メモの改行が残る')
    await run("flow.doc().defaultView.confirm = () => { throw new Error('ごみ箱へ移す時は確認しない') }")
    const deleteMemo = async () => {
      await run("flow.doc().querySelector('.detail-action-menu summary').click()")
      await run("flow.doc().querySelector('.detail-action-menu[open] .danger-quiet').click()")
    }
    await deleteMemo()
    await wait("!flow.treeRow('金庫のメモ') && !!flow.doc().querySelector('.trash-undo button')", '確認を挟まずごみ箱に移す')
    await run("flow.doc().querySelector('.trash-undo button').click()")
    await wait("!!flow.treeRow('金庫のメモ')", '元に戻すと一覧に戻る')
    await run("flow.treeRow('金庫のメモ').click()")
    await wait("flow.detailTitle() === '金庫のメモ'", '戻したメモを確認する')
    await deleteMemo()
    await wait("!flow.treeRow('金庫のメモ')", '確認なしで再度ごみ箱に移す')
    await run("flow.button('整理').click()")
    await run("flow.button('最近削除した項目').click()")
    await wait("!!flow.button('「金庫のメモ」をすぐに完全に消す')", 'ごみ箱にメモがある')
    await run("flow.button('「金庫のメモ」をすぐに完全に消す').click()")
    await wait("!!flow.doc().querySelector('[role=alertdialog]')", '完全に消す操作に確認が出る')
    await run("flow.button('やめる').click()")
    await wait("!flow.doc().querySelector('[role=alertdialog]') && !!flow.button('「金庫のメモ」をすぐに完全に消す')", 'やめると項目が残る')
    await run("flow.button('「金庫のメモ」をすぐに完全に消す').click()")
    await run("flow.button('完全に削除する').click()")
    await wait("!flow.button('「金庫のメモ」をすぐに完全に消す')", '完全に消した項目はごみ箱からも消える')
    await run("flow.doc().querySelector('[aria-labelledby=recently-deleted-title] [aria-label=閉じる]').click()")

    const clickListItem = (title, ctrlKey) => run(`(() => {
      const card = [...flow.doc().querySelectorAll('.entry-card')].find(item => item.querySelector('.entry-name')?.textContent === ${JSON.stringify(title)})
      card.dispatchEvent(new MouseEvent('click', { bubbles: true, ctrlKey: ${ctrlKey} }))
    })()`)
    await clickListItem('普段のカード', false)
    await clickListItem('介護福祉士の登録証', true)
    await wait("!!flow.button('2件を削除')", '一覧で二つ選ぶ')
    await run("flow.button('2件を削除').click()")
    await wait("!flow.treeRow('普段のカード') && !flow.treeRow('介護福祉士の登録証') && !!flow.doc().querySelector('.trash-undo button')", '二つとも確認なしでごみ箱へ移す')
    await run("flow.doc().querySelector('.trash-undo button').click()")
    await wait("!!flow.treeRow('普段のカード') && !!flow.treeRow('介護福祉士の登録証')", '一回の操作で二つとも戻る')
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})
