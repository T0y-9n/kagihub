import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import { ensureNodeRuntime, NODE_RUNTIME, sha256 } from './node-runtime.mjs'

test('downloads the pinned Node.js from nodejs.org, and refuses another file', async () => {
  const work = mkdtempSync(join(tmpdir(), 'kv-node-runtime-'))
  try {
    const refused = join(work, 'refused', 'runtime')
    await assert.rejects(ensureNodeRuntime(refused, { ...NODE_RUNTIME, archive: '0'.repeat(64) }), /pinned hash/)
    assert.equal(existsSync(join(refused, 'node.exe')), false)

    const { node, license } = await ensureNodeRuntime(join(work, 'good', 'runtime'))
    assert.equal(sha256(readFileSync(node)), NODE_RUNTIME.node)
    assert.match(readFileSync(license, 'utf8'), /Node\.js is licensed for use/)
  } finally {
    rmSync(work, { recursive: true, force: true })
  }
})
