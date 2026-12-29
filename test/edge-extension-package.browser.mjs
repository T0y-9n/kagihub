import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { copyFile, mkdir, mkdtemp, readFile, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import test from 'node:test'
import { evaluate, launchChromium, retry } from '../extension/e2e/harness.mjs'
import { extensionRuntimeFiles } from '../scripts/desktop/extension-runtime.mjs'

// Build-KeyVaultWindowsPackage.ps1 copies only the files extensionRuntimeFiles lists. A file the
// manifest names but the list leaves out makes Edge refuse the whole unpacked extension, which no
// source-only test notices. This copies exactly that list, loads it into Edge with a throwaway
// profile. The harness removes the manifest key so the test cannot contact the installed native
// host. The Windows package checks cover the public key and the fixed ID of the shipped extension.
const PINNED_ID = 'ldpehloghmdpjckjofcmliembdjnhmkb'
const edgeCandidates = [
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
]
const edge = edgeCandidates.find(candidate => existsSync(candidate))

test('Edge が Windows の包みの拡張を試験用プロファイルで起動する', { skip: !edge && 'Edge is not installed' }, async t => {
  const extensionPath = await mkdtemp(join(tmpdir(), 'kv-edge-package-extension-'))
  t.after(() => rm(extensionPath, { recursive: true, force: true }))
  const source = fileURLToPath(new URL('../extension/', import.meta.url))
  for (const relative of extensionRuntimeFiles(source)) {
    const destination = join(extensionPath, relative)
    await mkdir(dirname(destination), { recursive: true })
    await copyFile(join(source, relative), destination)
  }

  const clients = []
  const browser = await launchChromium({ clients, profilePrefix: 'kv-edge-package-profile-', executable: edge, extensionPath, headless: true })
  t.after(async () => { for (const client of clients) client.close(); await browser.shutdown() })

  assert.notEqual(browser.extensionId, PINNED_ID)
  // Right after attaching, Edge can evaluate in the worker before its extension bindings exist
  // ("chrome is not defined", 1 run in 3 measured 2026-12-02); wait for them, then read the id.
  await retry(() => evaluate(browser.worker, 'typeof chrome === "object" && typeof chrome.runtime?.id === "string"'), 'extension bindings in the Edge worker')
  assert.equal(await evaluate(browser.worker, 'chrome.runtime.id'), browser.extensionId)
  assert.equal(await evaluate(browser.worker, 'navigator.userAgent.includes("Edg/")'), true, 'the browser under test must be Edge')
  // The native host manifest names this origin; Edge passes it as argv[1] when it starts the host.
  const hostManifest = JSON.parse(await readFile(new URL('../broker/native-messaging/link.ryuko.keyvault.fill.json', import.meta.url), 'utf8'))
  assert.deepEqual(hostManifest.allowed_origins, [`chrome-extension://${PINNED_ID}/`])
  // Every page script the manifest injects must be inside the loaded package, not only in the repo.
  const missing = await evaluate(browser.worker, `Promise.all(chrome.runtime.getManifest().content_scripts.flatMap(script => script.js)
    .map(file => fetch(chrome.runtime.getURL(file)).then(response => response.ok ? null : file, () => file))).then(list => list.filter(Boolean))`)
  assert.deepEqual(missing, [])
})
