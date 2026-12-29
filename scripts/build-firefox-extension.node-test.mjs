import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtemp, readFile, readdir, rm, writeFile, access } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, join, posix } from 'node:path'
import { extensionRuntimeFiles } from './desktop/extension-runtime.mjs'
import { buildFirefoxExtension, extensionRoot, firefoxManifest, FIREFOX_EXTENSION_ID } from './build-firefox-extension.mjs'

test('the Firefox folder carries the same files as the desktop setup, with the password rules', async () => {
  const output = await mkdtemp(join(tmpdir(), 'kv-firefox-files-'))
  try {
    const { files } = await buildFirefoxExtension(output)
    assert.ok(files.includes('resources/password-rules/password-rules.json'))
    assert.deepEqual([...files].sort(), extensionRuntimeFiles(extensionRoot))
  } finally { await rm(output, { recursive: true, force: true }) }
})

const chromium = JSON.parse(await readFile(join(extensionRoot, 'manifest.json'), 'utf8'))

test('the Firefox manifest runs the background module as a script and names the gecko id', () => {
  const firefox = firefoxManifest(chromium)
  assert.deepEqual(firefox.background, { scripts: ['background.js'], type: 'module' })
  assert.deepEqual(firefox.browser_specific_settings, { gecko: { id: FIREFOX_EXTENSION_ID, strict_min_version: '128.0' } })
  assert.deepEqual(firefox.options_ui, { page: 'options.html', open_in_tab: true })
  for (const chromiumOnly of ['key', 'minimum_chrome_version', 'externally_connectable', 'options_page']) {
    assert.equal(chromiumOnly in firefox, false, chromiumOnly)
  }
  // Everything that decides what the extension may touch is carried over unchanged.
  for (const kept of ['permissions', 'optional_permissions', 'host_permissions', 'optional_host_permissions', 'content_scripts', 'web_accessible_resources', 'commands', 'version']) {
    assert.deepEqual(firefox[kept], chromium[kept], kept)
  }
  assert.equal(chromium.key !== undefined, true, 'the source manifest must stay untouched')
})

test('the built folder holds every file the manifest and the code refer to', async () => {
  const output = await mkdtemp(join(tmpdir(), 'kv-firefox-build-'))
  try {
    await buildFirefoxExtension(output)
    const manifest = JSON.parse(await readFile(join(output, 'manifest.json'), 'utf8'))
    const referenced = new Set([
      ...manifest.background.scripts,
      ...manifest.content_scripts.flatMap((script) => script.js ?? []),
      manifest.action.default_popup, manifest.options_ui.page,
      ...Object.values(manifest.icons), ...Object.values(manifest.action.default_icon),
      ...manifest.web_accessible_resources.flatMap((entry) => entry.resources),
    ])
    // Follow relative imports and page scripts, so a module the build left behind fails here, not in Firefox.
    const queue = [...referenced]
    while (queue.length > 0) {
      const file = queue.pop()
      await access(join(output, file)).catch(() => assert.fail(`missing from the Firefox build: ${file}`))
      if (!/\.(js|html)$/u.test(file)) continue
      const text = await readFile(join(output, file), 'utf8')
      const pattern = file.endsWith('.html') ? /<(?:script|link)[^>]+(?:src|href)="(\.{0,2}\/?[^":]+)"/gu : /(?:import|from)\s*\(?\s*["'](\.{1,2}\/[^"']+)["']/gu
      for (const match of text.matchAll(pattern)) {
        const target = posix.normalize(posix.join(posix.dirname(file), match[1]))
        if (!referenced.has(target)) { referenced.add(target); queue.push(target) }
      }
    }
    const built = await readdir(output, { recursive: true })
    assert.equal(built.some((name) => name.endsWith('.node-test.mjs') || name.startsWith('e2e')), false, 'tests must not ship')
  } finally {
    await rm(output, { recursive: true, force: true })
  }
})

test('the build refuses to replace a folder it did not make', async () => {
  const foreign = await mkdtemp(join(tmpdir(), 'kv-firefox-foreign-'))
  try {
    await writeFile(join(foreign, 'keep.txt'), 'not a build')
    await assert.rejects(buildFirefoxExtension(foreign), /did not build/u)
    assert.equal(await readFile(join(foreign, 'keep.txt'), 'utf8'), 'not a build')
    // A folder it built before is replaced.
    const own = join(foreign, 'own')
    await buildFirefoxExtension(own)
    await buildFirefoxExtension(own)
    await access(join(dirname(own), 'own', 'manifest.json'))
  } finally {
    await rm(foreign, { recursive: true, force: true })
  }
})
