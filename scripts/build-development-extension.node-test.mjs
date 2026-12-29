import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { extensionRuntimeFiles } from './desktop/extension-runtime.mjs'

const script = fileURLToPath(new URL('./build-development-extension.mjs', import.meta.url))
const extension = fileURLToPath(new URL('../extension', import.meta.url))
const build = (output) => spawnSync(process.execPath, [script, output], { encoding: 'utf8', windowsHide: true })

test('the development extension goes into an empty folder, and a folder with files is left as it was', (t) => {
  const root = mkdtempSync(join(tmpdir(), 'kv-development-extension-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))

  const empty = join(root, 'empty')
  mkdirSync(empty)
  const built = build(empty)
  assert.equal(built.status, 0, built.stderr)
  for (const file of extensionRuntimeFiles(extension)) assert.ok(readFileSync(join(empty, file)).length > 0, file)

  const used = join(root, 'used')
  mkdirSync(used)
  writeFileSync(join(used, 'notes.txt'), 'mine')
  const refused = build(used)
  assert.equal(refused.status, 1)
  assert.match(refused.stderr, /The output folder already has files in it/u)
  assert.match(refused.stderr, /出力先のフォルダーには、すでにファイルがあります/u)
  assert.doesNotMatch(refused.stderr, /EEXIST|\n\s+at /u)
  assert.deepEqual(readdirSync(used), ['notes.txt'])
})

test('building into the extension source is refused in English and Japanese', () => {
  const refused = build(extension)
  assert.equal(refused.status, 1)
  assert.match(refused.stderr, /outside the extension source/u)
  assert.match(refused.stderr, /拡張のソースの外/u)
})
