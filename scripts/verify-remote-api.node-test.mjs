import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import test from 'node:test'
import { fileURLToPath } from 'node:url'

const script = fileURLToPath(new URL('./verify-remote-api.mjs', import.meta.url))
const token = randomBytes(32).toString('base64url')

// Each of these stops before anything is sent.
for (const [name, env, english, japanese] of [
  ['no settings', {}, /Set KV_VERIFY_BASE_URL and KV_VERIFY_TOKEN/u, /設定してください/u],
  ['plain HTTP to another host', { KV_VERIFY_BASE_URL: 'http://vault.example.com', KV_VERIFY_TOKEN: token }, /needs an HTTPS URL/u, /HTTPS URLが必要/u],
  ['a query in the URL', { KV_VERIFY_BASE_URL: 'https://vault.example.com/?a=1', KV_VERIFY_TOKEN: token }, /must not contain credentials/u, /含めないでください/u],
  ['a short token', { KV_VERIFY_BASE_URL: 'https://vault.example.com', KV_VERIFY_TOKEN: 'short' }, /device token is too short/u, /短すぎます/u],
]) {
  test(`the remote API check explains ${name} in English and Japanese`, () => {
    const inherited = { ...process.env }
    delete inherited.KV_VERIFY_BASE_URL
    delete inherited.KV_VERIFY_TOKEN
    const result = spawnSync(process.execPath, [script], { encoding: 'utf8', windowsHide: true, env: { ...inherited, ...env } })
    assert.equal(result.status, 2)
    assert.match(result.stderr, english)
    assert.match(result.stderr, japanese)
    assert.ok(!result.stderr.includes(token))
  })
}
