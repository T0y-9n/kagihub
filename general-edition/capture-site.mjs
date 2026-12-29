// Takes the pictures for the public page from the real app, in English, with a new vault and made-up entries.
//   node general-edition/capture-site.mjs [folder]     default: docs/images
import { randomUUID } from 'node:crypto'
import { mkdir, readdir, writeFile } from 'node:fs/promises'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

const here = dirname(fileURLToPath(import.meta.url))
const output = resolve(process.argv[2] ?? join(here, 'site', 'images'))
const login = (folderId, name, host, username, extra = {}) => ({
  id: randomUUID(), folderId, type: 1, name, notes: '', favorite: false,
  login: { uris: [{ uri: `https://${host}.example/` }], username, password: randomUUID(), ...extra },
})
const vault = {
  encrypted: false,
  folders: ['Home', 'Work', 'Shopping', 'Travel'].map(name => ({ id: name, name })),
  items: [
    { ...login('Home', 'Maple Bank', 'maple-bank', 'alex', { totp: 'JBSWY3DPEHPK3PXP' }), favorite: true },
    login('Home', 'Harbor Electric', 'harbor-electric', 'alex@mail.example'),
    { ...login('Home', 'Birch Mail', 'birch-mail', 'alex@mail.example', { totp: 'JBSWY3DPEHPK3PXP' }), favorite: true },
    login('Work', 'Team Calendar', 'calendar', 'alex.rivers'),
    login('Work', 'Cedar Code Hosting', 'cedar-code', 'arivers', { totp: 'JBSWY3DPEHPK3PXP' }),
    login('Shopping', 'Corner Books', 'corner-books', 'alex@mail.example'),
    login('Shopping', 'Green Grocer', 'green-grocer', 'alex@mail.example'),
    login('Travel', 'Northern Rail', 'northern-rail', 'alex.r'),
    { id: randomUUID(), folderId: 'Home', type: 2, name: 'Home Wi-Fi', notes: 'The router is on the shelf in the hall.', favorite: false, secureNote: { type: 0 } },
  ],
}

const port = await freePort()
const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true, hmr: false } })
const clients = []
let browser
try {
  await server.listen()
  await mkdir(output, { recursive: true })
  browser = await launchChromium({ profilePrefix: 'kv-site-', clients, headless: true, withExtension: false, language: 'en-US' })
  const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/`), clients)
  const run = expression => evaluate(page, expression)
  const wait = (expression, message) => retry(() => run(expression), message, 20_000)
  const settle = () => new Promise(done => setTimeout(done, 400))
  await page.send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 2, mobile: false })
  const shoot = async name => {
    await settle()
    const { data } = await page.send('Page.captureScreenshot', { format: 'webp', quality: 88 })
    await writeFile(join(output, `${name}.webp`), Buffer.from(data, 'base64'))
    console.log(name)
  }
  const press = selector => run(`document.querySelector(${JSON.stringify(selector)}).click()`)
  const named = (text, within = 'document') => `[...${within}.querySelectorAll('button, [role=menuitem]')].find(node => ${text}.test((node.getAttribute('aria-label') ?? '') + ' ' + node.textContent) && node.getClientRects().length > 0)`
  const pressNamed = async (text, within) => { await wait(`!!${named(text, within)}`, `button ${text}`); await run(`${named(text, within)}.click()`); await settle() }
  const choose = async (selector, file) => {
    const { result } = await page.send('Runtime.evaluate', { expression: `document.querySelector(${JSON.stringify(selector)})` })
    await page.send('DOM.setFileInputFiles', { objectId: result.objectId, files: [file] })
  }

  await wait("!!document.querySelector('.setup-start-card')", 'the first choice')
  await shoot('start')
  await press('.setup-choice')
  await wait("!!document.querySelector('.setup-create-card')", 'the create screen')
  await run(`(() => {
    const value = crypto.randomUUID()
    for (const input of document.querySelectorAll('.setup-create-card [autocomplete=new-password]')) {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, value)
      input.dispatchEvent(new Event('input', { bubbles: true }))
    }
    document.querySelector('.setup-create-card canvas').dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }))
  })()`)
  const downloads = join(browser.profileDirectory, 'site-downloads')
  await mkdir(downloads)
  await page.send('Page.setDownloadBehavior', { behavior: 'allow', downloadPath: downloads })
  await press('.setup-key-button')
  const keyFile = await retry(async () => (await readdir(downloads)).find(name => name.endsWith('.kvkey')), 'the saved key file')
  await wait("!!document.querySelector('.setup-verify input')", 'the key file field')
  await choose('.setup-verify input', join(downloads, keyFile))
  await wait("!document.querySelector('.setup-create-card [type=submit]').disabled", 'the create button')
  await press('.setup-create-card [type=submit]')
  await wait("!!document.querySelector('.topbar')", 'the new vault opens')
  await run("[...document.querySelectorAll('.space-switch button')].find(node => /personal/i.test(node.textContent)).click()")
  await wait("!!document.querySelector('.list-pane button.primary')", 'the personal vault')

  // The entries go in through the real import window.
  const source = join(browser.profileDirectory, 'vault.json')
  await writeFile(source, JSON.stringify(vault))
  await pressNamed('/import from/i')
  await wait("!!document.querySelector('.import-dialog input[type=file]')", 'the import window')
  await choose('.import-dialog input[type=file]', source)
  await wait("document.querySelectorAll('.import-dialog tbody tr').length > 5", 'the rows to import')
  await shoot('import')
  await run("document.querySelector('.import-dialog button.primary').click()")
  await wait("!document.querySelector('.import-dialog tbody') && document.body.innerText.includes('Maple Bank')", 'the entries are in the list')
  await run("(node => node?.click())([...document.querySelectorAll('.import-dialog button')].find(node => /close|done/i.test((node.getAttribute('aria-label') ?? '') + node.textContent)))")
  await settle()
  await run("[...document.querySelectorAll('.list-pane *')].filter(node => node.textContent.trim() === 'Maple Bank').at(-1).click()")
  await wait("!document.body.innerText.includes('Imported 9 items')", 'the notice to go away')
  await shoot('vault')

  await press('.list-pane button.primary')
  await wait("!!document.querySelector('.entry-dialog')", 'the entry window')
  await shoot('new-entry')
  await run("document.querySelector('.entry-dialog .lucide-wand-sparkles').closest('button').click()")
  await wait("!!document.querySelector('.password-generator .generated-value code')?.textContent", 'the password generator')
  await run("document.querySelector('.password-generator').scrollIntoView({ block: 'center' })")
  await shoot('generator')
  const closeTop = async () => {
    for (let tries = 0; tries < 6 && await run("!!document.querySelector('[role=dialog], dialog[open], [aria-modal=true]')"); tries += 1) {
      await run("(node => node?.click())([...[...document.querySelectorAll('[role=dialog], dialog[open], [aria-modal=true]')].at(-1).querySelectorAll('button')].find(node => /^(close|cancel)/i.test((node.getAttribute('aria-label') ?? node.textContent).trim())))")
      await settle()
    }
  }
  await closeTop()
  await pressNamed('/security check/i', "document.querySelector('.topbar')")
  await shoot('security-check')
  await closeTop()
  await run("[...document.querySelectorAll('.topbar button')].find(node => (node.getAttribute('aria-label') ?? node.textContent).trim() === 'Lock').click()")
  await wait("!!document.querySelector('.unlock-card')", 'the locked screen')
  await shoot('locked')
} finally {
  for (const client of clients) client.close()
  try { await browser?.shutdown() } finally { await server.close() }
}
