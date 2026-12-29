import assert from 'node:assert/strict'
import { mkdir, readdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'
import { createServer } from 'vite'
import { attach, evaluate, freePort, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

// Walks the real app in an English browser with a brand-new vault: every window the tool groups open, every
// settings section, and what each button inside them leads to. Any Japanese left on the way is named with its place.
// The desktop-only parts and the texts of rare failures are covered by src/i18n/untranslated.test.ts instead.
const JAPANESE = /[\u3040-\u30ff\u3400-\u9fff\uff01-\uff60]/u
const OWN_NAME_OF_THE_LANGUAGE = '日本語'

test('no Japanese is left on the screens of an English browser', { timeout: 570_000 }, async () => {
  const port = await freePort()
  const server = await createServer({ logLevel: 'error', server: { host: '127.0.0.1', port, strictPort: true } })
  const clients = []
  const shots = process.env.KV_ENGLISH_SCREENSHOTS
  const left = new Map()
  const seen = new Set()
  const openedBy = {}
  let browser
  try {
    await server.listen()
    browser = await launchChromium({ profilePrefix: 'kv-english-', clients, headless: true, withExtension: false, language: 'en-US' })
    const page = await attach(await openTarget(browser.debugPort, `http://127.0.0.1:${port}/`), clients)
    const run = expression => evaluate(page, expression)
    const wait = (expression, message) => retry(() => run(expression), message, 20_000)
    const settle = () => new Promise(resolve => setTimeout(resolve, 150))
    await page.send('Emulation.setDeviceMetricsOverride', { width: 1180, height: 820, deviceScaleFactor: 1, mobile: false })

    /** Every text and spoken label in the document, folded parts and list choices included. */
    const look = async (place, picture = false) => {
      const lines = await run(`(() => {
        const parts = [document.title]
        const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT)
        while (walker.nextNode()) if (!['SCRIPT', 'STYLE'].includes(walker.currentNode.parentElement.tagName)) parts.push(walker.currentNode.data)
        for (const node of document.querySelectorAll('*')) for (const name of ['aria-label', 'aria-description', 'aria-valuetext', 'title', 'placeholder', 'alt'])
          if (node.hasAttribute(name)) parts.push(node.getAttribute(name))
        return parts.map(part => part.trim()).filter(Boolean)
      })()`)
      for (const line of lines) {
        seen.add(line)
        if (JAPANESE.test(line) && line !== OWN_NAME_OF_THE_LANGUAGE && !left.has(line)) left.set(line, place)
      }
      if (!shots || !picture) return
      await mkdir(shots, { recursive: true })
      const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
      await writeFile(join(shots, `${place.replace(/[^a-z0-9-]+/giu, '_').slice(0, 80)}.png`), Buffer.from(data, 'base64'))
    }
    const fill = (selector, value) => run(`(() => {
      for (const input of document.querySelectorAll(${JSON.stringify(selector)})) {
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(input, ${value})
        input.dispatchEvent(new Event('input', { bubbles: true }))
      }
    })()`)
    const press = selector => run(`document.querySelector(${JSON.stringify(selector)}).click()`)

    await wait("!!document.querySelector('.setup-start-card')", 'the first choice')
    assert.equal(await run('document.documentElement.lang'), 'en')
    await look('01 start', true)
    await press('.setup-choice')
    await run('void (window.testPassphrase = crypto.randomUUID())')
    await wait("!!document.querySelector('.setup-create-card')", 'the create screen')
    await fill('.setup-create-card [autocomplete=new-password]', 'window.testPassphrase')
    await run("document.querySelector('.setup-create-card canvas').dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }))")
    await look('02 create', true)
    const downloads = join(browser.profileDirectory, 'english-downloads')
    await mkdir(downloads)
    await page.send('Page.setDownloadBehavior', { behavior: 'allow', downloadPath: downloads })
    await press('.setup-key-button')
    const keyFile = await retry(async () => (await readdir(downloads)).find(name => name.endsWith('.kvkey')), 'the saved key file')
    assert.doesNotMatch(keyFile, JAPANESE)
    await wait("!!document.querySelector('.setup-verify input')", 'the key file field')
    const { result } = await page.send('Runtime.evaluate', { expression: "document.querySelector('.setup-verify input')" })
    await page.send('DOM.setFileInputFiles', { objectId: result.objectId, files: [join(downloads, keyFile)] })
    await wait("!document.querySelector('.setup-create-card [type=submit]').disabled", 'the create button')
    await press('.setup-create-card [type=submit]')
    await wait("!!document.querySelector('.topbar')", 'the new vault opens')
    await look('03 empty shared', true)

    // The personal vault with one entry, so the list and the detail pane have something to show.
    await run("[...document.querySelectorAll('.space-switch button')].find(node => /personal/i.test(node.textContent)).click()")
    await wait("!!document.querySelector('.list-pane button.primary')", 'the personal vault')
    await look('04 personal', true)
    await press('.list-pane button.primary')
    await wait("!!document.querySelector('.entry-dialog')", 'the entry window')
    await look('05 entry', true)
    await fill('.entry-dialog input[required]', "'First entry'")
    await run("document.querySelector('.entry-dialog').requestSubmit()")
    await wait("!document.querySelector('.entry-dialog') && document.body.innerText.includes('First entry')", 'the entry is in the list')
    await run("[...document.querySelectorAll('.list-pane *')].filter(node => node.textContent.trim() === 'First entry').at(-1).click()")
    await settle()
    await look('06 saved', true)

    // The topmost window, or undefined.
    const dialog = "[...document.querySelectorAll('[role=dialog], dialog[open], [aria-modal=true], .modal')].filter(node => node.getClientRects().length > 0).at(-1)"
    const closeAll = async () => {
      for (let tries = 0; tries < 8 && await run(`!!${dialog}`); tries += 1) {
        await run(`(() => {
          const top = ${dialog}
          const close = [...top.querySelectorAll('button')].find(node => /^(close|cancel|back)/i.test((node.getAttribute('aria-label') ?? node.textContent).trim()) && !node.disabled)
          if (close) close.click()
          else top.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))
        })()`)
        await settle()
      }
      return !await run(`!!${dialog}`)
    }
    // Presses each button of the open window (or of `part` of it) once and reads what follows. A press that closes it reopens it.
    const explore = async (place, reopen, part = dialog) => {
      const name = "(node => (node.getAttribute('aria-label') ?? node.textContent).trim().slice(0, 60))"
      const buttons = `[...(${part} ?? document.createElement('i')).querySelectorAll('button, [role=tab], summary')]`
      const names = [...new Set(await run(`${buttons}.map(${name})`))]
      let pressed = 0
      for (const label of names) {
        if (!label || /^(close|cancel|lock)/i.test(label)) continue
        if (!await run(`!!${part}`)) await reopen()
        const hit = await run(`(() => { const node = ${buttons}.find(node => ${name}(node) === ${JSON.stringify(label)}); if (!node || node.disabled) return false; node.click(); return true })()`)
        if (!hit) continue
        pressed += 1
        await settle()
        await look(`${place} > ${label}`)
        assert.ok(await run("!!document.querySelector('.topbar')"), `${place} > ${label} keeps the vault open`)
      }
      openedBy[place] = pressed
    }

    const inGroup = group => `[...document.getElementById(${JSON.stringify(group)}).querySelectorAll('button')]`
    const groups = await run("[...document.querySelectorAll('#vault-quick-actions [aria-controls]')].map(node => node.getAttribute('aria-controls'))")
    assert.ok(groups.length >= 4, `tool groups: ${groups}`)
    for (const group of groups) {
      const head = `[aria-controls=${JSON.stringify(group)}]`
      const openGroup = async () => {
        if (await run(`document.querySelector(${JSON.stringify(head)}).getAttribute('aria-expanded') !== 'true'`)) { await press(head); await settle() }
      }
      await openGroup()
      const items = await run(`${inGroup(group)}.map(node => node.textContent.trim())`)
      assert.ok(items.length > 0, `${group} has buttons`)
      for (const item of items) {
        const reopen = async () => {
          await openGroup()
          await run(`(() => { const node = ${inGroup(group)}.find(node => node.textContent.trim() === ${JSON.stringify(item)}); if (node && !node.disabled) node.click() })()`)
          await settle()
        }
        await reopen()
        const place = `${group} > ${item}`
        await look(place, true)
        if (await run(`!!${dialog}`)) await explore(place, reopen)
        assert.ok(await closeAll(), `${place} closes`)
      }
    }

    const topButtons = "[...document.querySelectorAll('.topbar button')]"
    const topName = "(node => node.getAttribute('aria-label') ?? node.textContent.trim())"
    const pressTop = async label => { await run(`${topButtons}.find(node => ${topName}(node) === ${JSON.stringify(label)})?.click()`); await settle() }
    await pressTop('Settings')
    await wait("!!document.querySelector('.settings-section-nav')", 'settings')
    const sections = await run("[...document.querySelectorAll('.settings-section-nav [aria-controls]')].map(node => node.getAttribute('aria-controls'))")
    assert.ok(sections.length > 3)
    for (const id of sections) {
      const openSection = async () => {
        await closeAll()
        await pressTop('Settings')
        await run(`document.querySelector('.settings-section-nav [aria-controls=${id}]').click()`)
        await settle()
      }
      await openSection()
      await look(`settings > ${id}`, true)
      // A window opened from the section covers it, so the section counts as gone until it is on top again.
      await explore(`settings > ${id}`, openSection, `(node => node && ${dialog}?.contains(node) ? node : undefined)(document.getElementById('${id}'))`)
    }
    await closeAll()
    for (const label of await run(`${topButtons}.map(${topName})`)) {
      if (/^(lock|settings)$/i.test(label)) continue
      await pressTop(label)
      await look(`top bar > ${label}`, true)
      if (await run(`!!${dialog}`)) await explore(`top bar > ${label}`, () => pressTop(label))
      await closeAll()
    }

    await pressTop('Lock')
    await wait("!!document.querySelector('.unlock-card')", 'the locked screen')
    await look('09 locked', true)
    const visited = Object.keys(openedBy).length
    assert.ok(visited >= 15, `${visited} windows were explored`)
    assert.deepEqual([...left].map(([line, place]) => `${place}: ${line}`), [], 'Japanese on an English screen')
  } finally {
    const report = process.env.KV_ENGLISH_REPORT
    if (report) await writeFile(report, JSON.stringify({ left: [...left], openedBy, seen: [...seen] }, null, 1))
    for (const client of clients) client.close()
    try { await browser?.shutdown() } finally { await server.close() }
  }
})
