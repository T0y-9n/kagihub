import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { createServer, type ViteDevServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry, type Cdp } from '../../extension/e2e/harness.mjs'

describe('Wi-Fi connection QR detail', () => {
  let server: ViteDevServer
  let browser: Awaited<ReturnType<typeof launchChromium>>
  let page: Cdp
  const clients: Cdp[] = []

  const run = <T = unknown,>(expression: string) => evaluate<T>(page, expression)
  const wait = (expression: string, message: string, timeout = 20_000) => retry(() => run(expression), message, timeout)

  beforeAll(async () => {
    const port = await freePort()
    server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-wifi-connection-qr-', clients, headless: true, withExtension: false })
    page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/test/wifi-connection-qr.html`), clients)
    await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })
    await wait('!!window.wifiConnectionQrTest', 'Wi-Fi QR の試験部品')
  }, 60_000)

  afterAll(async () => {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server?.close() }
  }, 60_000)

  it('reveals only after the button, fits 1180x820, and disappears after 30 real seconds', { timeout: 50_000 }, async () => {
    expect(await run("document.querySelector('[aria-label=\"Wi-Fi接続用QR\"]')")).toBeNull()
    await run("document.querySelector('button[data-wifi-qr-reveal]').click()")
    await wait("!!document.querySelector('[aria-label=\"Wi-Fi接続用QR\"]')", 'QR の表示')
    expect(await run("window.wifiConnectionQrTest.outside()" )).toEqual([])
    await wait("!document.querySelector('[aria-label=\"Wi-Fi接続用QR\"]')", '30秒後のQRの破棄', 35_000)
  })

  it('removes the revealed QR immediately when its unlocked detail tree is unmounted', async () => {
    await run('window.wifiConnectionQrTest.unlock()')
    await wait("!!document.querySelector('button[data-wifi-qr-reveal]')", 'Wi-Fi QR の入口')
    await run("document.querySelector('button[data-wifi-qr-reveal]').click()")
    await wait("!!document.querySelector('[aria-label=\"Wi-Fi接続用QR\"]')", 'QR の再表示')
    await run('window.wifiConnectionQrTest.lock()')
    await wait("!document.querySelector('[aria-label=\"Wi-Fi接続用QR\"]')", '施錠時のQRの破棄')
  })

  it('removes the revealed QR when its referenced password becomes unavailable', async () => {
    await run('window.wifiConnectionQrTest.unlock()')
    await wait("!!document.querySelector('button[data-wifi-qr-reveal]')", 'Wi-Fi QR の入口')
    await run("document.querySelector('button[data-wifi-qr-reveal]').click()")
    await wait("!!document.querySelector('[aria-label=\"Wi-Fi接続用QR\"]')", 'QR の再表示')
    await run('window.wifiConnectionQrTest.revoke()')
    await wait("!document.querySelector('[aria-label=\"Wi-Fi接続用QR\"]')", '参照利用拒否時のQRの破棄')
  })

  it('shows the Enterprise refusal without a reveal button', async () => {
    await run('window.wifiConnectionQrTest.enterprise()')
    await wait("document.body.textContent.includes('この方式は QR で接続できません')", 'Enterprise の案内')
    expect(await run("document.querySelector('button[data-wifi-qr-reveal]')")).toBeNull()
  })
})
