import assert from 'node:assert/strict'
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

const source = String.raw`C:\Program Files\Example Client\bin\ssh.exe`
const longSource = source.replace('ssh.exe', `${'deep-folder-'.repeat(9)}\u005cexample-ssh.exe`)

function renderApproval(request) {
  document.body.replaceChildren(document.createElement('main'))
  const root = createRoot(document.querySelector('main'))
  root.render(createElement(SshAgentApprovalDialog, {
    request, onAllow: () => root.unmount(), onDeny: () => root.unmount(),
  }))
}

test('SSH 承認画面は接続元のフルパスを収め、署名状態を表示する', { timeout: 60_000 }, async () => {
  const port = await freePort()
  const setupModule = 'ssh-agent-approval-setup'
  const server = await createServer({
    logLevel: 'error',
    server: { host: '127.0.0.1', port, strictPort: true, hmr: false },
    plugins: [{
      name: setupModule,
      resolveId: id => id === setupModule ? '\0' + setupModule : null,
      load: id => id === '\0' + setupModule ? `
        import { createElement } from 'react'
        import { createRoot } from 'react-dom/client'
        import { SshAgentApprovalDialog } from '/src/components/SshAgentDialog.tsx'
        import '/src/index.css'
        import '/src/App.css'
        export ${renderApproval.toString()}
      ` : null,
    }],
  })
  const clients = []
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-ssh-approval-', clients, headless: true, withExtension: false })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/robots.txt`), clients)
    const run = expression => evaluate(page, expression)
    await retry(() => run("location.pathname === '/robots.txt' && document.readyState === 'complete'"), '試験ページ')
    const show = async (overrides = {}) => {
      await run(`import('/@id/${setupModule}').then(module => module.renderApproval(${JSON.stringify({
        requestId: 'ssh-agent-1', keyId: 'test-key', keyTitle: '作業鍵', dataBase64: '',
        processName: 'ssh.exe', processPath: source, processSignature: 'valid', ...overrides,
      })}))`)
      await retry(() => run("!!document.querySelector('dialog[open]')"), '署名の承認画面')
    }
    const close = async () => {
      await run("document.querySelector('dialog button.secondary').click()")
      await retry(() => run("!document.querySelector('dialog')"), '使用を断る')
    }
    await show()
    assert.match(await run("document.querySelector('dialog').textContent"), /署名を確認済み/u)
    const screenshots = process.env.KV_SSH_APPROVAL_SCREENSHOTS
    if (screenshots) await mkdir(screenshots, { recursive: true })
    const inspect = async (width, name, path, { wrapped = false } = {}) => {
      await page.send('Emulation.setDeviceMetricsOverride', { width, height: 820, deviceScaleFactor: 1, mobile: false })
      await retry(() => run(`innerWidth === ${width}`), '写真の幅')
      const result = await run(`(() => {
        const dialog = document.querySelector('dialog')
        const code = dialog.querySelector('code')
        const range = document.createRange()
        range.selectNodeContents(code)
        const status = dialog.querySelector('.ssh-approval-signature')
        const lines = range.getClientRects()
        return {
          source: code.textContent,
          fits: dialog.scrollWidth <= dialog.clientWidth,
          aligned: Math.abs(lines[0].left - status.getBoundingClientRect().left) < 1,
          wraps: lines.length > 1,
          color: getComputedStyle(status).color,
        }
      })()`)
      assert.deepEqual({ source: result.source, fits: result.fits, aligned: result.aligned, wraps: result.wraps },
        { source: path, fits: true, aligned: true, wraps: wrapped })
      if (screenshots) {
        await run('new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true))))')
        const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
        await writeFile(join(screenshots, `ssh-approval-${name}${width}.png`), Buffer.from(data, 'base64'))
      }
      return result.color
    }
    const colors = new Set()
    for (const width of [830, 1000, 1180, 1366]) colors.add(await inspect(width, '', source))
    await close()
    for (const [status, label] of [['unsigned', '署名なし'], ['unverified', '署名を検証できません']]) {
      await show({ processSignature: status })
      assert.equal(await run("document.querySelector('.ssh-approval-signature').textContent"), label)
      for (const width of [830, 1366]) colors.add(await inspect(width, `${status}-`, source))
      await close()
    }
    assert.equal(colors.size, 3, '3つの署名状態を異なる色で示す')
    await show({ processPath: longSource })
    await inspect(830, 'long-path-', longSource, { wrapped: true })
    await close()
    await show({ processName: '不明なアプリ', processPath: null, processSignature: 'unavailable' })
    assert.match(await run("document.querySelector('dialog').textContent"), /取得できません.*署名の状態は不明/u)
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})
