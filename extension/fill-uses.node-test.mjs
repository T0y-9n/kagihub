import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { FILL_USES_LIMIT, appendFillUse } from './fill-uses.js'

const at = (index) => new Date(Date.UTC(2026, 0, 1) + index * 60_000).toISOString()
const background = readFileSync(new URL('./background.js', import.meta.url), 'utf8')

test('keeps one use per item, the later instant winning, newest first', () => {
  let list = appendFillUse([], 'a', at(2))
  list = appendFillUse(list, 'b', at(3))
  list = appendFillUse(list, 'a', at(1))
  assert.deepEqual(list, [{ id: 'b', at: at(3) }, { id: 'a', at: at(2) }])
  list = appendFillUse(list, 'a', at(5))
  assert.deepEqual(list, [{ id: 'a', at: at(5) }, { id: 'b', at: at(3) }])
})

test('keeps at most the limit and drops the oldest', () => {
  let list = []
  for (let index = 0; index < FILL_USES_LIMIT + 2; index += 1) list = appendFillUse(list, `id-${index}`, at(index))
  assert.equal(FILL_USES_LIMIT, 500)
  assert.equal(list.length, FILL_USES_LIMIT)
  assert.equal(list.some((item) => item.id === 'id-0' || item.id === 'id-1'), false)
  assert.equal(list[0].id, `id-${FILL_USES_LIMIT + 1}`)
})

test('ignores malformed input instead of storing it', () => {
  assert.deepEqual(appendFillUse('broken', 'a', at(1)), [{ id: 'a', at: at(1) }])
  assert.deepEqual(appendFillUse([{ id: '', at: at(1) }, { id: 'x', at: 'later' }], 'a', at(2)), [{ id: 'a', at: at(2) }])
  assert.deepEqual(appendFillUse([], '', at(1)), [])
})

test('the worker records a use after a fill and an Auto-Type start, and hands the queue to the vault app once', () => {
  assert.match(background, /from "\.\/fill-uses\.js"/)
  // KV_FILL hands the request to fillCredential(), which records the use once the page took the credential.
  assert.match(background, /if \(request\?\.type === "KV_FILL"\) \{[\s\S]{0,200}sendResponse\(await fillCredential\(request\)\)/)
  const fillStart = background.indexOf('async function fillCredential(request) {')
  const fill = background.slice(fillStart, background.indexOf('\n}\n', fillStart))
  assert.match(fill, /if \(result\?\.ok \|\| extraFilled > 0\) await recordFillUse\(credential\.id\)/)
  const item = background.slice(background.indexOf('if (request?.type === "KV_FILL_ITEM") {'))
  assert.match(item, /await recordFillUse\(item\.id\);\s*\n\s*sendResponse\(\{ ok: true, requiresSecurityCode \}\)/)
  assert.match(background, /executionId: crypto\.randomUUID\(\), credentialId: credential\.id[\s\S]{0,400}await recordFillUse\(credential\.id\)/)
  assert.match(background, /if \(request\?\.type === "KV_FILL_USES"\) \{ sendResponse\(await takeFillUses\(\)\); return \}/)
  assert.match(background, /async function takeFillUses\(\) \{\s*\n\s*return navigator\.locks\.request\(FILL_USES_LOCK/)
})
