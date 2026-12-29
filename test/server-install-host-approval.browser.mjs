import assert from 'node:assert/strict'
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

function render(selection) {
  const root = createRoot(document.querySelector('main'))
  root.render(createElement(AppHandoffSelectionDialog, { selection, onDismiss: () => root.unmount() }))
}

function renderMigrated(destination) {
  const root = createRoot(document.querySelector('main'))
  root.render(createElement(VaultStatusNotice, { message: serverInstallSuccessNotice(destination, '配置トークン', true) }))
}

test('server host key approval presents the destination, changed fingerprint and required Hello action', { timeout: 60_000 }, async () => {
  const port = await freePort()
  const setup = 'server-install-host-approval'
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
        import { VaultStatusNotice } from '/src/components/VaultStatusNotice.tsx'
        import { serverInstallSuccessNotice } from '/src/features/appGrants/installHostPins.ts'
        import '/src/index.css'
        import '/src/App.css'
        export ${render.toString()}
        export ${renderMigrated.toString()}
      ` : null,
    }],
  })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-server-host-approval-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
    const run = expression => evaluate(page, expression)
    await retry(() => run("location.pathname === '/robots.txt' && document.readyState === 'complete'"), '試験ページ')
    const fingerprint = 'SHA256:uZ7r2E36evz805w/o3OC08xrWlSmb5axE9JNHQwSpm4'
    const previous = 'SHA256:EKqJNVuJSIfvuz/Mj2ccZ6jrzi3M3d9J0y7IiFRYD/k'
    const destination = 'deploy@release.example.test:/srv/service/config/api_token'
    const screenshotDir = process.env.KV_INSTALL_HOST_SCREENSHOTS
    if (screenshotDir) await mkdir(screenshotDir, { recursive: true })
    const capture = async (state, width, height) => {
      if (!screenshotDir) return
      await run('Promise.all([document.fonts.ready, ...document.getAnimations().map(animation => animation.finished)])')
      const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
      await writeFile(join(screenshotDir, `${state}-${width}x${height}.png`), Buffer.from(data, 'base64'))
    }
    for (const [width, height, changed] of [[1366, 768, false], [1180, 820, true], [1000, 760, false], [830, 700, true]]) {
      await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
      await retry(() => run(`innerWidth === ${width} && innerHeight === ${height}`), '指定の画面サイズ')
      const selection = {
        handoffId: 'browser-test', selectionId: String(width), displayName: 'Code:Rei',
        expiresAt: Date.now() + 30_000, changedAfterDisplay: false, destination,
        installHost: { fingerprint, changed, previouslyPinned: changed, previousFingerprints: changed ? [previous] : [] },
        candidates: [{ id: 'one', title: '配置トークン', path: '個人 / 配置トークン' }],
      }
      await run(`document.body.replaceChildren(document.createElement('main')); import('/@id/${setup}').then(module => module.render(${JSON.stringify(selection)}))`)
      await retry(() => run("!!document.querySelector('[role=dialog]')"), '承認画面')
      const shown = await run(`(() => {
        const dialog = document.querySelector('[role=dialog]')
        const button = dialog.querySelector('.primary').getBoundingClientRect()
        const fingerprints = Array.from(dialog.querySelectorAll('.host-key-fingerprint'))
        const alert = dialog.querySelector('[role=alert]')
        return {
          content: dialog.textContent,
          fits: button.bottom <= innerHeight && fingerprints.every(node => node.getBoundingClientRect().right <= innerWidth),
          alert: Boolean(alert && alert.classList.contains('danger-callout')),
          focus: document.activeElement.textContent,
          primary: dialog.querySelector('.primary').textContent,
        }
      })()`)
      assert.equal(shown.fits, true)
      assert.ok(shown.content.includes(destination))
      assert.ok(shown.content.includes(fingerprint))
      assert.match(shown.content, changed ? /SSH ホスト鍵が変わりました/u : /SSH ホスト鍵を初めて固定/u)
      if (changed) {
        assert.match(shown.content, /Windows Hello が必要/u)
        assert.ok(shown.content.includes(previous))
        assert.match(shown.content, /固定済みの指紋.*今回の指紋/u)
        assert.equal(shown.alert, true)
        assert.equal(shown.focus, '閉じる')
        assert.equal(shown.primary, '閉じる')
      } else {
        assert.match(shown.primary, /Windows Hello で鍵を固定して配置/u)
      }
      await capture(changed ? 'changed' : 'first', width, height)
      await run("document.querySelector('.modal-actions button').click()")
      await retry(() => run("!document.querySelector('[role=dialog]')"), '画面を閉じる')
    }
    for (const [width, height] of [[1366, 768], [830, 700]]) {
      await page.send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false })
      await retry(() => run(`innerWidth === ${width} && innerHeight === ${height}`), '自動移行の画面サイズ')
      await run(`document.body.replaceChildren(document.createElement('main')); import('/@id/${setup}').then(module => module.renderMigrated(${JSON.stringify(destination)}))`)
      await retry(() => run("!!document.querySelector('.notice-toast')"), '実アプリの自動移行通知')
      const notice = await run("document.querySelector('.notice-toast').textContent")
      assert.match(notice, /既知の SSH ホスト鍵を金庫に自動で固定/u)
      assert.ok(notice.includes(destination))
      assert.equal(await run("document.querySelectorAll('button, [role=dialog]').length"), 0)
      await capture('migrated', width, height)
    }
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})
