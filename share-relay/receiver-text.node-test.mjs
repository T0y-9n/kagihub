import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import test from 'node:test'
import { promisify } from 'node:util'
import { text } from './public/receiver-text.js'

const run = promisify(execFile)

test('writes one and many apart with {name|one|many}', () => {
  assert.equal(text('Opens left: {count|time|times}', { count: 1 }), 'Opens left: 1 time')
  assert.equal(text('Opens left: {count|time|times}', { count: 3 }), 'Opens left: 3 times')
  assert.equal(text('{label} {missing|time|times}', { label: 'A' }), 'A {missing|time|times}')
})

test('is English where the language is unknown', async () => {
  const script = "const { locale } = await import('./public/receiver-text.js'); process.stdout.write(`${typeof navigator} ${locale}`)"
  const { stdout } = await run(process.execPath, ['--no-experimental-global-navigator', '--input-type=module', '-e', script],
    { cwd: import.meta.dirname, windowsHide: true })
  assert.equal(stdout, 'undefined en')
})
