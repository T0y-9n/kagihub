// The setup ships the browser extension next to the app (C:\Program Files\Key-Vault\extension) so the
// user loads it once from a folder that every app update refreshes, instead of from a developer checkout.
// These tests read the real extension folder: the shipped set must be loadable on its own and carry no tests.
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, posix, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { extensionRuntimeFiles } from './extension-runtime.mjs'

const extensionDir = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', 'extension')
const files = extensionRuntimeFiles(extensionDir)
const shipped = new Set(files)

test('the shipped extension carries no tests, e2e harness or developer notes', () => {
  assert.ok(files.length > 10)
  for (const file of files) {
    assert.doesNotMatch(file, /\.node-test\.mjs$/)
    // Tests that drive a real Chromium (passkey-page, self-reload) sit next to the code they test.
    assert.doesNotMatch(file, /\.browser\.mjs$/)
    assert.doesNotMatch(file, /^e2e\//)
    assert.doesNotMatch(file, /(^|\/)README\.md$/)
    assert.doesNotMatch(file, /\.d\.ts$/)
    assert.doesNotMatch(file, /\.ps1$/)
    assert.doesNotMatch(file, /-fixtures\.json$/)
  }
})

test('every file the manifest names is shipped', () => {
  const manifest = JSON.parse(readFileSync(join(extensionDir, 'manifest.json'), 'utf8'))
  const named = new Set(['manifest.json', manifest.background.service_worker, manifest.action.default_popup, manifest.options_page])
  for (const icon of Object.values(manifest.icons ?? {})) named.add(icon)
  for (const icon of Object.values(manifest.action.default_icon ?? {})) named.add(icon)
  for (const script of manifest.content_scripts ?? []) {
    for (const js of script.js ?? []) named.add(js)
    for (const css of script.css ?? []) named.add(css)
  }
  for (const entry of manifest.web_accessible_resources ?? []) for (const resource of entry.resources) named.add(resource)
  for (const file of named) assert.ok(shipped.has(file), `manifest names ${file} but it is not shipped`)
})

test('every relative import, script and stylesheet inside the shipped files resolves inside the shipped set', () => {
  const references = /(?:import\s[^'"]*?from\s*|import\s*\(\s*|importScripts\(\s*|<script[^>]*\bsrc=|<link[^>]*\bhref=)['"](\.{0,2}\/?[^'":]+?\.(?:js|mjs|css))['"]/g
  let checked = 0
  for (const file of files.filter((name) => /\.(js|mjs|html)$/.test(name))) {
    const text = readFileSync(join(extensionDir, file), 'utf8')
    for (const match of text.matchAll(references)) {
      const target = posix.normalize(posix.join(posix.dirname(file), match[1].replace(/^\//, '')))
      assert.ok(shipped.has(target), `${file} refers to ${match[1]} (${target}) which is not shipped`)
      checked += 1
    }
  }
  assert.ok(checked > 10, `only ${checked} references were checked`)
})

test('the bundled Apple password rules ship with their MIT notice', () => {
  // The desktop window also bundles password-rules.json into its JavaScript, where the notice does not survive;
  // the setup's extension folder is what carries the licence text next to the data (MIT: include the notice).
  assert.ok(shipped.has('resources/password-rules/password-rules.json'))
  assert.ok(shipped.has('resources/password-rules/LICENSE.md'))
  assert.match(readFileSync(join(extensionDir, 'resources/password-rules/LICENSE.md'), 'utf8'), /Copyright 2020 - 2026 Apple Inc\.[\s\S]+Permission is hereby granted/u)
})
