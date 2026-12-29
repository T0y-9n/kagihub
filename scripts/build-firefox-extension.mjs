#!/usr/bin/env node
// Builds the Firefox copy of the Key Vault extension from the one extension source (extension/).
//
// The code is shared; only the manifest differs:
// - Firefox MV3 has no extension service worker, so the background module runs as `background.scripts`.
// - Firefox needs `browser_specific_settings.gecko.id`. The native host names this id in `allowed_extensions`
//   (src-tauri/src/native_fill_host.rs FIREFOX_EXTENSION_ID), and the broker token comes over that host
//   because Firefox's per-install moz-extension UUID cannot be pinned by the broker's HTTP bootstrap.
// - `world: "MAIN"` content scripts need Firefox 128, so that is the floor.
// - Chromium-only keys (`key`, `minimum_chrome_version`, `externally_connectable`) are dropped, and
//   `options_page` becomes `options_ui`, which is the form Firefox documents.
//
// Usage: node scripts/build-firefox-extension.mjs [output directory]
// Default output: artifacts/firefox-extension/ (git-ignored). The folder can be loaded as a temporary add-on;
// a signed .xpi for permanent install needs Mozilla's signing (AMO), which is the user's decision.
import { cp, mkdir, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { dirname, join, resolve, sep } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { extensionRuntimeFiles } from './desktop/extension-runtime.mjs'

export const FIREFOX_EXTENSION_ID = '{6f1c2a4e-9d3b-4c7e-8a15-2b9e0d4f7c31}'
export const FIREFOX_MIN_VERSION = '128.0'
const BUILD_MARKER = '.key-vault-firefox-build'

const appRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..')
export const extensionRoot = join(appRoot, 'extension')

/** Returns the Firefox manifest for a Chromium manifest object. The input is not changed. */
export function firefoxManifest(chromium) {
  const manifest = structuredClone(chromium)
  delete manifest.key
  delete manifest.minimum_chrome_version
  delete manifest.externally_connectable
  const worker = manifest.background?.service_worker
  if (typeof worker !== 'string') throw new Error('the Chromium manifest has no background service worker')
  manifest.background = { scripts: [worker], ...(manifest.background.type ? { type: manifest.background.type } : {}) }
  if (typeof manifest.options_page === 'string') {
    manifest.options_ui = { page: manifest.options_page, open_in_tab: true }
    delete manifest.options_page
  }
  manifest.browser_specific_settings = { gecko: { id: FIREFOX_EXTENSION_ID, strict_min_version: FIREFOX_MIN_VERSION } }
  return manifest
}

export async function buildFirefoxExtension(outputDirectory) {
  const output = resolve(outputDirectory)
  if (output === extensionRoot || output.startsWith(extensionRoot + sep)) throw new Error('refusing to build into the extension source')
  // Start clean so a removed source file cannot linger, but only wipe a folder this script made before
  // (it carries BUILD_MARKER). Any other non-empty folder is refused, so a mistyped path deletes nothing.
  const existing = await readdir(output).catch(() => null)
  if (existing && existing.length > 0) {
    if (!existing.includes(BUILD_MARKER)) throw new Error(`refusing to replace a folder this script did not build: ${output}`)
    await rm(output, { recursive: true, force: true })
  }
  await mkdir(output, { recursive: true })
  await writeFile(join(output, BUILD_MARKER), 'Built by scripts/build-firefox-extension.mjs; the whole folder is replaced on the next build.\n')
  const files = extensionRuntimeFiles(extensionRoot).filter(file => file !== 'manifest.json')
  for (const file of files) {
    await mkdir(dirname(join(output, file)), { recursive: true })
    await cp(join(extensionRoot, file), join(output, file))
  }
  const chromium = JSON.parse(await readFile(join(extensionRoot, 'manifest.json'), 'utf8'))
  await writeFile(join(output, 'manifest.json'), `${JSON.stringify(firefoxManifest(chromium), null, 2)}\n`)
  return { output, files: [...files, 'manifest.json'] }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const target = process.argv[2] ?? join(appRoot, 'artifacts', 'firefox-extension')
  const { output, files } = await buildFirefoxExtension(target)
  process.stdout.write(`Firefox extension: ${files.length} files in ${output}\n`)
}
