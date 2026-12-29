import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const script = fileURLToPath(new URL('keepass-vault-diff.mjs', import.meta.url))

test('--out writes the report in both spellings', () => {
  const folder = mkdtempSync(join(tmpdir(), 'kv-keepass-diff-'))
  try {
    const xml = join(folder, 'keepass.xml')
    const outline = join(folder, 'outline.json')
    writeFileSync(xml, '<?xml version="1.0"?><KeePassFile><Root><Group><Name>Root</Name><Entry><String><Key>Title</Key><Value>Example</Value></String><String><Key>URL</Key><Value>https://example.test</Value></String></Entry></Group></Root></KeePassFile>')
    writeFileSync(outline, JSON.stringify({ entries: [] }))
    for (const [name, option] of [['a.md', (path) => ['--out', path]], ['b.md', (path) => [`--out=${path}`]]]) {
      const report = join(folder, name)
      const run = spawnSync(process.execPath, [script, xml, outline, ...option(report)], { encoding: 'utf8', windowsHide: true })
      assert.equal(run.status, 0, run.stderr)
      assert.match(readFileSync(report, 'utf8'), /Example/u)
    }
  } finally { rmSync(folder, { recursive: true, force: true }) }
})
