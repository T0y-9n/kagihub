import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'
import { createShareRelay } from '../share-relay/relay.mjs'

// Opens a link made by the vault's own code in an English browser. Every secret is made by the test, and the relay
// runs on a free loopback port in this process.
const JAPANESE = /[\u3040-\u30ff\u3400-\u9fff\uff01-\uff60]/u
const READ = `[document.title, document.body.innerText, ...[...document.querySelectorAll('[aria-label]')].map(node => node.getAttribute('aria-label'))].join('\\n')`

test('the receiving page speaks English in an English browser', { timeout: 180_000 }, async () => {
  const clients = []
  const relay = createShareRelay({})
  const origin = `http://127.0.0.1:${await relay.listen(0, '127.0.0.1')}`
  const vite = await createServer({ server: { middlewareMode: true, hmr: false, watch: null }, appType: 'custom', logLevel: 'error' })
  let browser
  try {
    const { createShareLink } = await vite.ssrLoadModule('/src/features/sharing/shareLink.ts')
    const { draftToEntry } = await vite.ssrLoadModule('/src/features/vault/entryDraft.ts')
    const password = randomUUID()
    const passphrase = randomUUID()
    const entry = draftToEntry({ kind: 'login', title: 'Link test', url: 'https://example.com/login', username: 'link-user', password,
      parentId: null, space: 'shared', tags: '', description: '', environment: 'other', ownerLabel: '', favorite: false })
    const { link } = await createShareLink({ relayUrl: origin, entry, fields: ['username', 'password', 'url'], expiresInSeconds: 3600, maxViews: 1, passphrase })

    browser = await launchChromium({ clients, profilePrefix: 'kv-receiver-en-', headless: true, withExtension: false, language: 'en-US' })
    const page = await attach(await openTarget(browser.debugPort, link), clients)
    const look = expression => evaluate(page, expression)
    const shot = async name => {
      if (!process.env.KV_ENGLISH_SCREENSHOTS) return
      await mkdir(process.env.KV_ENGLISH_SCREENSHOTS, { recursive: true })
      const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
      await writeFile(join(process.env.KV_ENGLISH_SCREENSHOTS, `${name}.png`), Buffer.from(data, 'base64'))
    }
    const english = async reason => assert.doesNotMatch(await look(READ), JAPANESE, reason)
    const submit = value => look(`(() => { document.querySelector('input[name=passphrase]').value = ${JSON.stringify(value)}; document.querySelector('button[type=submit]').click() })()`)

    await page.send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: false })
    await retry(() => look("!document.querySelector('button[type=submit]').disabled"), 'the page asks for the passphrase', 20_000)
    await look("document.querySelector('details summary').click()")
    assert.equal(await look('document.documentElement.lang'), 'en')
    assert.match(await look(READ), /Expires:[\s\S]*Passphrase/u)
    await english('before opening')
    await shot('receiver-before')

    await submit('')
    await retry(() => look("!!document.querySelector('[role=alert]')"), 'an empty passphrase is refused', 20_000)
    assert.equal(await look("document.querySelector('[role=alert]').textContent"), 'Enter the passphrase')
    await english('after an empty passphrase')

    await submit(passphrase)
    await retry(() => look("document.querySelectorAll('.share-item').length === 3"), 'the content opens', 60_000)
    assert.deepEqual(await look("[...document.querySelectorAll('.share-item .share-value')].map(node => node.textContent)"), ['link-user', password, 'https://example.com/login'])
    await english('after opening')
    assert.equal(await look('document.documentElement.scrollWidth <= innerWidth'), true)
    await shot('receiver-opened')

    await page.send('Page.navigate', { url: `${link}` })
    await page.send('Page.reload')
    await retry(() => look("document.readyState === 'complete' && !!document.querySelector('[role=alert]')"), 'a used-up link is refused', 20_000)
    await english('after the link is used up')
  } finally {
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await vite.close(); await relay.close() }
  }
})
