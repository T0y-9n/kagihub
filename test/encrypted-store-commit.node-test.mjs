import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'

// The transaction can still abort after an individual request has succeeded.
test('single-record writes resolve only when the IndexedDB transaction has committed', async () => {
  const code = await readFile(new URL('../src/storage/encryptedVaultStore.ts', import.meta.url), 'utf8')
  const singleRecordOperations = code.slice(code.indexOf('async function run<'), code.indexOf('async function replaceAll('))
  assert.doesNotMatch(singleRecordOperations, /\.onsuccess\s*=\s*\(\)\s*=>\s*resolve\(/)
  assert.match(singleRecordOperations, /transaction\.oncomplete\s*=\s*\(\)\s*=>\s*\{[^}]*resolve\(/)
  assert.match(singleRecordOperations, /transaction\.onabort\s*=/)
})
