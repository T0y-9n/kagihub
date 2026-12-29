import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'
import { createServer, type ViteDevServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry, type Cdp } from '../../extension/e2e/harness.mjs'

describe('QuickActionGroup', () => {
  let server: ViteDevServer
  let browser: Awaited<ReturnType<typeof launchChromium>>
  let page: Cdp
  const clients: Cdp[] = []

  const run = <T = unknown,>(expression: string) => evaluate<T>(page, expression)
  const wait = (expression: string, message: string) => retry(() => run(expression), message, 20_000)

  beforeAll(async () => {
    const port = await freePort()
    server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-quick-action-group-', clients, headless: true, withExtension: false })
    page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/test/quick-action-group.html`), clients)
    await wait("!!window.quickActionGroupTest && !!document.querySelector('[aria-haspopup=menu]')", '試験部品の表示')
  }, 60_000)

  beforeEach(async () => {
    await run('window.quickActionGroupTest.reset()')
    await wait("document.querySelector('[aria-haspopup=menu]')?.getAttribute('aria-expanded') === 'false'", '試験部品の初期化')
  })

  afterAll(async () => {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server?.close() }
  }, 60_000)

  it('opens the menu and focuses its first item', async () => {
    await run("document.querySelector('[aria-haspopup=menu]').click()")
    await wait("document.querySelector('[role=menu]') && document.activeElement?.textContent === '一番目'", '一覧を開いて最初の項目へ移動')
    expect(await run("document.querySelector('[aria-haspopup=menu]').getAttribute('aria-expanded')")).toBe('true')
  })

  it('moves through items with arrows, Home, and End', async () => {
    await run("document.querySelector('[aria-haspopup=menu]').click()")
    await wait("document.activeElement?.textContent === '一番目'", '最初の項目へ移動')
    await run("document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }))")
    expect(await run('document.activeElement?.textContent')).toBe('二番目')
    await run("document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: 'End', bubbles: true }))")
    expect(await run('document.activeElement?.textContent')).toBe('三番目')
    await run("document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowUp', bubbles: true }))")
    expect(await run('document.activeElement?.textContent')).toBe('二番目')
    await run("document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: 'Home', bubbles: true }))")
    expect(await run('document.activeElement?.textContent')).toBe('一番目')
  })

  it('closes with Escape and returns focus to the group button', async () => {
    await run("document.querySelector('[aria-haspopup=menu]').click()")
    await wait("document.activeElement?.textContent === '一番目'", '最初の項目へ移動')
    await run("document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))")
    expect(await run("!document.querySelector('[role=menu]') && document.activeElement?.textContent === '操作'")).toBe(true)
  })

  it('runs an item and closes the menu', async () => {
    await run("document.querySelector('[aria-haspopup=menu]').click()")
    await wait("document.activeElement?.textContent === '一番目'", '最初の項目へ移動')
    await run('document.activeElement.click()')
    expect(await run("document.querySelector('#called').textContent")).toBe('1')
    expect(await run("document.querySelector('[role=menu]')")).toBeNull()
  })

  it('closes on an outside press and returns focus to the group button', async () => {
    await run("document.querySelector('[aria-haspopup=menu]').click()")
    await wait("document.activeElement?.textContent === '一番目'", '最初の項目へ移動')
    await run("document.querySelector('#outside').dispatchEvent(new PointerEvent('pointerdown', { bubbles: true }))")
    expect(await run("!document.querySelector('[role=menu]') && document.activeElement?.textContent === '操作'")).toBe(true)
  })

})
