import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'
import { createShareRelay } from '../share-relay/relay.mjs'

// Share links (Bitwarden Send, 1Password share links, Proton Pass secure links).
// The vault, its passphrase, the password and the link passphrase are all made by the test. The relay runs
// on a free loopback port in this process; nothing is sent anywhere else.
const TITLE = 'リンクの試験'
const screenshotDirectory = process.env.KV_SHARE_LINK_SCREENSHOTS

async function capture(page, name) {
  if (!screenshotDirectory) return
  await mkdir(screenshotDirectory, { recursive: true })
  const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
  await writeFile(join(screenshotDirectory, `${name}.png`), Buffer.from(data, 'base64'))
}

async function captureWidths(page, name) {
  if (!screenshotDirectory) return
  for (const width of [1366, 1180, 1000, 390]) {
    const height = width === 390 ? 844 : 820
    await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
    await capture(page, `${name}-${width}`)
  }
}

async function prepare(relayOrigin) {
  const core = await import('/src/core/index.ts')
  const storage = await import('/src/storage/vaultPersistence.ts')
  const { draftToEntry } = await import('/src/features/vault/entryDraft.ts')
  const passphrase = crypto.randomUUID()
  const password = crypto.randomUUID()
  const key = await core.generateKeyFile()
  const initial = await storage.createLocalVault(passphrase, key)
  await storage.saveLocalVault([{ ...draftToEntry({ kind: 'login', title: 'リンクの試験', url: 'https://example.com/login', username: 'link-user',
    password, parentId: null, space: 'shared', tags: '', description: '', environment: 'other', ownerLabel: '', favorite: false }),
  passwordMaxAgeDays: 0 }], initial)
  localStorage.setItem('key-vault.public-lists-auto.v1', 'off')
  localStorage.setItem('key-vault.share-link-relay.v1', relayOrigin)
  document.body.style.cssText = 'margin:0;overflow:hidden'
  const frame = document.createElement('iframe')
  frame.src = '/'
  frame.style.cssText = 'display:block;border:0;width:100vw;height:100vh'
  document.body.replaceChildren(frame)
  const doc = () => frame.contentDocument
  const fill = (node, value) => {
    Object.getOwnPropertyDescriptor(frame.contentWindow.HTMLInputElement.prototype, 'value').set.call(node, value)
    node.dispatchEvent(new Event('input', { bubbles: true }))
  }
  window.flow = {
    doc,
    password,
    linkPassphrase: crypto.randomUUID(),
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
    button: (label, root = doc()) => [...root.querySelectorAll('button')].find(node => node.textContent.trim() === label || node.getAttribute('aria-label') === label),
    treeRow: title => [...doc().querySelectorAll('.tree-select')].find(node => node.textContent.trim() === title),
    detailTitle: () => doc().querySelector('.detail-pane h2')?.textContent ?? null,
    dialog: () => doc().querySelector('[role=dialog][aria-label="リンクで渡す"]'),
    setPassphrase() { fill(flow.dialog().querySelector('input[name=share-passphrase]'), flow.linkPassphrase) },
    link: () => flow.dialog()?.querySelector('input[name=share-link]')?.value ?? '',
    rows: () => [...(flow.dialog()?.querySelectorAll('.share-link-row') ?? [])].map(row => row.textContent),
  }
}

test('共有リンクの受け取りは一時停止後に自動で再開し、使い切ると開けない', { timeout: 240_000 }, async () => {
  const relay = createShareRelay({ maxFailedOpens: 2 })
  const relayPort = await relay.listen(0, '127.0.0.1')
  const relayOrigin = `http://127.0.0.1:${relayPort}`
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-share-link-', clients, headless: true, withExtension: false })
    const origin = `http://127.0.0.1:${port}`
    const page = await attach(await openTarget(browser.debugPort, `${origin}/robots.txt`), clients)
    await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })
    const run = expression => evaluate(page, expression)
    const wait = (expression, reason, timeout) => retry(() => run(expression), reason, timeout)
    await wait("location.pathname === '/robots.txt' && document.readyState === 'complete'", '試験ページ')
    await run(`void (${prepare.toString()})(${JSON.stringify(relayOrigin)}).catch(error => { window.setupFailure = error.name })`)
    await wait("window.setupFailure || !!window.flow?.doc()?.querySelector('.unlock-card')", '試験金庫の準備', 60_000)
    assert.equal(await run('!window.setupFailure'), true)
    await run('flow.unlock()')
    await wait(`!!flow.treeRow(${JSON.stringify(TITLE)})`, '解錠の後の木', 60_000)
    await run(`flow.treeRow(${JSON.stringify(TITLE)}).click()`)
    await wait(`flow.detailTitle() === ${JSON.stringify(TITLE)}`, '詳細')

    await run("flow.button('リンクで渡す').click()")
    await wait('!!flow.dialog()', 'リンクで渡すの窓')
    assert.equal(await run("(() => { const box = flow.dialog().getBoundingClientRect(); const win = flow.doc().defaultView; return box.left >= 0 && box.top >= 0 && box.right <= win.innerWidth && box.bottom <= win.innerHeight })()"), true, '1180x820 で窓からはみ出さない')
    assert.deepEqual(await run("[...flow.dialog().querySelectorAll('input[type=checkbox]')].filter(node => node.checked).map(node => node.name)"),
      ['share-field-username', 'share-field-password', 'share-field-url'], '既定はユーザー名・パスワード・URL')
    assert.equal(await run('flow.dialog().querySelector("details").open'), false)
    await run('flow.dialog().querySelector("details summary").click()')
    assert.match(await run('flow.dialog().querySelector("details[open] p").textContent'), /運営者を信頼/u)
    await run(`Promise.allSettled(flow.dialog().parentElement.getAnimations({ subtree: true })
      .filter(animation => Number.isFinite(animation.effect.getComputedTiming().endTime))
      .map(animation => animation.finished)).then(() => true)`)
    await captureWidths(page, 'sender-details')
    await run('flow.setPassphrase()')
    await run("flow.button('リンクを作る', flow.dialog()).click()")
    await wait("flow.link().includes('#')", 'リンクができる', 30_000)
    const link = await run('flow.link()')
    assert.ok(link.startsWith(`${relayOrigin}/s/`), link)
    await wait("flow.rows().some(text => text.includes('残り 1 回'))", '作ったリンクの一覧に残り 1 回で出る', 10_000)

    const receiver = await attach(await openTarget(browser.debugPort, link), clients)
    const look = expression => evaluate(receiver, expression)
    const see = (expression, reason, timeout) => retry(() => look(expression), reason, timeout)
    await receiver.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })
    await see("!document.querySelector('#share-pass-row').hidden && !document.querySelector('button[type=submit]').disabled", '受け手の頁が合言葉を求める', 20_000)
    assert.equal(await look("document.querySelector('details').open"), false)
    await look("document.querySelector('details summary').click()")
    assert.match(await look("document.querySelector('details[open] p').textContent"), /運営者を信頼/u)
    await capture(receiver, 'receiver-details-1180')

    const id = new URL(link).pathname.split('/').at(-1)
    for (const expected of [403, 429]) {
      const failed = await fetch(`${relayOrigin}/api/shares/${id}`, {
        headers: { 'x-access-token': randomBytes(32).toString('base64url') },
      })
      assert.equal(failed.status, expected)
    }
    const pausedPage = await attach(await openTarget(browser.debugPort, 'about:blank'), clients, ['Runtime', 'Network'])
    const metaStatuses = []
    pausedPage.on('Network.responseReceived', ({ response }) => {
      if (response.url.endsWith(`/api/shares/${id}/meta`)) metaStatuses.push(response.status)
    })
    const paused = expression => evaluate(pausedPage, expression)
    await pausedPage.send('Page.navigate', { url: link })
    await pausedPage.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: false })
    const statusText = "document.querySelector('#share-status')?.textContent"
    const countdown = `${statusText}?.match(/(\\d+) 秒後/u)?.[1]`
    await retry(() => paused(countdown), '停止中の初回表示')
    assert.equal(await paused("document.querySelector('button[type=submit]').disabled"), true)
    assert.equal(await paused("document.querySelector('#share-pass-row').hidden"), false)
    assert.equal(await paused("document.querySelector('#share-status').classList.contains('share-cooldown')"), true)
    await paused("document.querySelector('details summary').click()")
    await capture(pausedPage, 'receiver-cooldown-before-entry-390')

    const passphrase = await run('flow.linkPassphrase')
    await look(`(() => { const input = document.querySelector('input[name=passphrase]'); input.value = ${JSON.stringify(passphrase)}; document.querySelector('button[type=submit]').click() })()`)
    await see(countdown, '送信後の一時停止')
    const firstSeconds = Number(await look(countdown))
    assert.match(await look(statusText), /^鍵ハブ: 受け取りを一時的に止めています。\d+ 秒後にもう一度開いてください$/u)
    await see(`Number(${countdown}) < ${firstSeconds}`, '秒数が減る')
    assert.equal(await look("document.querySelector('button[type=submit]').disabled"), true)
    assert.equal(await look("document.querySelector('#share-status').classList.contains('share-cooldown')"), true)
    assert.equal(await look("document.querySelector('input[name=passphrase]').value") === passphrase, true)
    await captureWidths(receiver, 'receiver-cooldown-details')
    await retry(() => metaStatuses.some(code => code === 200 || code === 404), '初回照会の自動再試行', 75_000)
    assert.equal(metaStatuses[0], 429)
    await retry(() => paused(`${statusText}?.includes('期限:') || document.querySelector('[role=alert]')?.textContent.includes('開けません')`), '初回照会の再試行結果')
    await see("document.querySelectorAll('.share-item').length === 3", '押し直さずに中身が出る', 70_000)
    const password = await run('flow.password')
    assert.deepEqual(await look("[...document.querySelectorAll('.share-item .share-value')].map(node => node.textContent)"),
      ['link-user', password, 'https://example.com/login'])
    assert.equal(await look("document.querySelector('h1').textContent"), TITLE)
    assert.deepEqual(await look("performance.getEntriesByType('resource').map(entry => new URL(entry.name).origin).filter(o => o !== location.origin)"), [], '外の源を読まない')

    await look('location.reload()')
    await see("document.readyState === 'complete' && !!document.querySelector('[role=alert]')", '使い切った後', 20_000)
    assert.match(await look("document.querySelector('[role=alert]').textContent"), /開けません/u)
    await run("flow.button('状況を更新', flow.dialog()).click()")
    await wait('flow.rows().length === 0', '使い切ったリンクは一覧から消える', 15_000)
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close(); await relay.close() }
  }
})
