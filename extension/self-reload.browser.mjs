import assert from 'node:assert/strict'
import { appendFile, cp, mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { attach, evaluate, launchChromium, retry, targets } from './e2e/harness.mjs'

// A user installed a new Key-Vault (which replaced the unpacked extension's files) while
// Chrome stayed open since the night before, and the passkey fix in passkey-page.js never ran
// (2026-12-04 11:0x): an unpacked extension keeps the files it loaded until it is reloaded.
// The extension must notice its own files changed on disk and reload itself.
// This loads a copy of the extension in a real headless browser, changes a file of the copy and
// watches the service worker: chrome.storage.session is cleared only when the extension reloads.

// One CDP session per worker target: a second session on the same worker sees no chrome API.
const sessions = new Map()
async function worker(browser, clients) {
  const target = await retry(async () => (await targets(browser.debugPort))
    .find(item => item.type === 'service_worker' && item.url === `chrome-extension://${browser.extensionId}/background.js`), '拡張の裏方が起きる')
  if (!sessions.size) sessions.set(target.id, browser.worker)
  if (!sessions.has(target.id)) sessions.set(target.id, await attach(target, clients))
  return { id: target.id, client: sessions.get(target.id) }
}

const probe = client => evaluate(client, "chrome.storage.session.get('kvReloadProbe').then(value => value.kvReloadProbe ?? null)")

test('the unpacked extension reloads itself when its files on disk change, and not before', { timeout: 300_000 }, async t => {
  const extensionPath = await mkdtemp(join(tmpdir(), 'kv-self-reload-'))
  t.after(() => rm(extensionPath, { recursive: true, force: true }))
  await cp(fileURLToPath(new URL('./', import.meta.url)), extensionPath, { recursive: true,
    filter: source => !/[\\/](e2e|node_modules)([\\/]|$)/u.test(source.slice(fileURLToPath(new URL('./', import.meta.url)).length - 1)) })
  const clients = []
  const browser = await launchChromium({ profilePrefix: 'kv-self-reload-', clients, headless: true, extensionPath })
  t.after(async () => { for (const client of clients) client.close?.(); await browser.shutdown() })

  const first = await worker(browser, clients)
  await evaluate(first.client, "chrome.storage.session.set({ kvReloadProbe: 'before' })")
  assert.equal(await probe(first.client), 'before')

  // Files unchanged: the poll runs (every 30 s) and must not reload.
  await new Promise(resolve => setTimeout(resolve, 45_000))
  const steady = await worker(browser, clients)
  assert.equal(await probe(steady.client), 'before', 'ファイルが同じ間は読み込み直さない')

  // Replace a file the way the setup does.
  await appendFile(join(extensionPath, 'passkey-page.js'), '\n// replaced by a newer KagiHub setup\n')
  await retry(async () => {
    const now = await worker(browser, clients).catch(() => null)
    return now && (await probe(now.client).catch(() => 'unknown')) === null
  }, 'ファイルが入れ替わったら拡張が自分で読み込み直す', 120_000)
})
