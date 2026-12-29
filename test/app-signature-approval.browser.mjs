import assert from 'node:assert/strict'
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

/* global root */
function render(selection, again) {
  if (!again) {
    window.picked = []
    root = createRoot(document.querySelector('main'))
  }
  root.render(createElement(AppHandoffSelectionDialog, {
    selection, onSelect: id => window.picked.push(id), onDismiss: () => root.unmount(),
  }))
}

test('the signature window shows the whole text and signs only on its own button', { timeout: 60_000 }, async () => {
  const port = await freePort()
  const setup = 'app-signature-approval'
  const server = await createServer({
    logLevel: 'error',
    server: { host: '127.0.0.1', port, strictPort: true, hmr: false },
    plugins: [{
      name: setup,
      resolveId: id => id === setup ? '\0' + setup : null,
      load: id => id === '\0' + setup ? `
        import { createElement } from 'react'
        import { createRoot } from 'react-dom/client'
        import { AppHandoffSelectionDialog } from '/src/components/AppHandoffSelectionDialog.tsx'
        import '/src/index.css'
        import '/src/App.css'
        let root
        export ${render.toString()}
      ` : null,
    }],
  })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-app-signature-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
    const run = expression => evaluate(page, expression)
    await retry(() => run("location.pathname === '/robots.txt' && document.readyState === 'complete'"), '試験ページ')
    const long = `<b>注文</b> 42 を確定する\n${'明細の行\n'.repeat(120)}最後の行: 合計 1,200 円`
    for (const [name, message, width, height] of [['short', '注文 42 を確定する', 1366, 768], ['long', long, 830, 700], ['narrow', 'x'.repeat(600), 420, 700]]) {
      await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
      const selection = {
        handoffId: 'h', selectionId: name, displayName: 'サンプル', expiresAt: Date.now() + 30_000, changedAfterDisplay: false,
        signature: { appId: 'sample-app', message, executable: name === 'short' ? null : 'C:/Program Files/Sample/sample.exe' }, candidates: [{ id: 'app-signature', title: 'アプリの署名', path: '' }],
      }
      await run(`document.body.replaceChildren(document.createElement('main')); import('/@id/${setup}').then(module => module.render(${JSON.stringify(selection)}))`)
      await retry(() => run("!!document.querySelector('[role=dialog]')"), '承認画面')
      const shown = await run(`(() => {
        const dialog = document.querySelector('[role=dialog]')
        const text = dialog.querySelector('.signature-message')
        const sign = dialog.querySelector('.primary').getBoundingClientRect()
        return { text: text.textContent, all: dialog.textContent, marked: text.children.length, reachable: text.scrollHeight <= text.clientHeight || getComputedStyle(text).overflowY === 'auto',
          sideways: text.scrollWidth > text.clientWidth, fits: sign.bottom <= innerHeight && sign.right <= innerWidth,
          ready: !dialog.querySelector('.primary').disabled,
          focus: document.activeElement.textContent, picked: window.picked.length }
      })()`)
      assert.equal(shown.text, message)
      assert.equal(shown.marked, 0)
      assert.equal(shown.reachable, true)
      assert.equal(shown.sideways, false)
      assert.equal(shown.fits, true, name)
      assert.ok(shown.all.includes('sample-app'))
      assert.ok(shown.all.includes(name === 'short' ? '実行ファイルを確認できませんでした' : 'C:/Program Files/Sample/sample.exe'))
      assert.ok(shown.all.includes(`全部で ${message.split('\n').length} 行`))
      // Enter on an unexpected window must not sign.
      assert.equal(shown.focus, '署名しないで閉じる')
      assert.equal(shown.picked, 0)
      if (process.env.KV_SIGNATURE_SCREENSHOTS) {
        await mkdir(process.env.KV_SIGNATURE_SCREENSHOTS, { recursive: true })
        const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
        await writeFile(join(process.env.KV_SIGNATURE_SCREENSHOTS, `${name}.png`), Buffer.from(data, 'base64'))
      }
      // A click aimed at the previous window must not land here.
      assert.equal(shown.ready, false)
      await run("document.querySelector('.primary').click()")
      assert.deepEqual(await run('window.picked'), [])
      await retry(() => run("!document.querySelector('.primary').disabled"), '押せるようになる')
      if (name === 'long') {
        await run("document.querySelector('.signature-message').scrollTop = 9999")
        const next = { ...selection, selectionId: 'next', signature: { ...selection.signature, message: `次の依頼\n${long}` } }
        await run(`import('/@id/${setup}').then(module => module.render(${JSON.stringify(next)}, true))`)
        await retry(() => run("document.querySelector('.signature-message').textContent.startsWith('次の依頼')"), '次の依頼')
        assert.deepEqual(await run("[document.querySelector('.signature-message').scrollTop, document.querySelector('.primary').disabled]"), [0, true])
        await retry(() => run("!document.querySelector('.primary').disabled"), '押せるようになる')
      }
      await run("document.querySelector('.primary').click()")
      assert.deepEqual(await run('window.picked'), ['app-signature'])
      await run("document.querySelector('.secondary').click()")
      await retry(() => run("!document.querySelector('[role=dialog]')"), '画面を閉じる')
      assert.deepEqual(await run('window.picked'), ['app-signature'])
    }
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})
