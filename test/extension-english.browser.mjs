import assert from 'node:assert/strict'
import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import test from 'node:test'
import { attach, evaluate, launchChromium, openTarget, retry } from '../extension/e2e/harness.mjs'

// Opens the real extension in a throwaway browser profile and reads its popup and its settings page, before and
// after pressing every button. The extension follows the browser language, so English and Japanese each get a run.
const JAPANESE = /[\u3040-\u30ff\u3400-\u9fff\uff01-\uff60]/u

const READ = `(() => {
  const parts = [document.title]
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT)
  while (walker.nextNode()) if (!['SCRIPT', 'STYLE'].includes(walker.currentNode.parentElement.tagName)) parts.push(walker.currentNode.data)
  for (const node of document.querySelectorAll('*')) for (const name of ['aria-label', 'aria-description', 'title', 'placeholder', 'alt'])
    if (node.hasAttribute(name)) parts.push(node.getAttribute(name))
  return parts.map(part => part.trim()).filter(Boolean)
})()`

for (const [language, htmlLang, japanese] of [['en-US', 'en', false], ['ja', 'ja', true]]) {
  test(`the extension speaks the language of a ${language} browser`, { timeout: 180_000 }, async () => {
    const clients = []
    const browser = await launchChromium({ clients, profilePrefix: `kv-extension-${htmlLang}-`, headless: true, language })
    try {
      await retry(() => evaluate(browser.worker, 'Boolean(globalThis.chrome?.storage?.local)'), 'the extension starts')
      const manifest = await evaluate(browser.worker, '(({ name, description, action, commands }) => ({ name, description, title: action.default_title, commands: Object.values(commands).map(command => command.description ?? "") }))(chrome.runtime.getManifest())')
      const manifestText = [manifest.name, manifest.description, manifest.title, ...manifest.commands].join('\n')
      assert.equal(JAPANESE.test(manifestText), japanese, manifestText)
      assert.doesNotMatch(manifestText, /__MSG_/u)

      for (const name of ['popup.html', 'options.html']) {
        const page = await attach(await openTarget(browser.debugPort, `chrome-extension://${browser.extensionId}/${name}`), clients, ['Page', 'Runtime'])
        await page.send('Emulation.setDeviceMetricsOverride', { width: name === 'popup.html' ? 400 : 1000, height: 850, deviceScaleFactor: 1, mobile: false })
        await retry(() => evaluate(page, 'document.readyState === "complete" && document.body.innerText.trim().length > 20'), `${name} is drawn`)
        assert.equal(await evaluate(page, 'document.documentElement.lang'), htmlLang)
        const lines = new Set(await evaluate(page, READ))
        const count = await evaluate(page, 'document.querySelectorAll("button").length')
        for (let index = 0; index < count; index += 1) {
          await evaluate(page, `document.querySelectorAll("button")[${index}]?.click()`)
          await new Promise(done => setTimeout(done, 200))
          for (const line of await evaluate(page, READ)) lines.add(line)
        }
        assert.ok(lines.size > 5, `${name} has text`)
        assert.equal(await evaluate(page, 'document.documentElement.scrollWidth <= innerWidth'), true, `${name} fits its width`)
        const left = [...lines].filter(line => JAPANESE.test(line))
        if (japanese) assert.ok(left.length > 5, `${name} is Japanese`)
        else assert.deepEqual(left, [], `Japanese left in the English ${name}`)
        const pictures = process.env.KV_ENGLISH_SCREENSHOTS
        if (pictures) {
          await mkdir(pictures, { recursive: true })
          const { data } = await page.send('Page.captureScreenshot', { format: 'png' })
          await writeFile(join(pictures, `extension-${htmlLang}-${name}.png`), Buffer.from(data, 'base64'))
        }
      }
    } finally {
      for (const client of clients) client.close()
      await browser.shutdown()
    }
  })
}
