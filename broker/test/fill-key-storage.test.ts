import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, it } from 'vitest'
import { generateFillKeyPair } from '../src/fill-crypto.js'
import { fillHostHome, fillKeyPath, loadOrCreateFillKey, readFillSession, writeFillSessionFile } from '../src/fill-host.js'

let home = ''
beforeEach(async () => { home = await mkdtemp(join(tmpdir(), 'kv-fill-key-')) })
afterEach(async () => { await rm(home, { recursive: true, force: true }) })

it.runIf(process.platform === 'win32')('gives every host that starts at the same time the one key that stays on the disk', async () => {
  const keys = await Promise.all(Array.from({ length: 4 }, () => loadOrCreateFillKey(home)))
  const stored = JSON.parse(await readFile(fillKeyPath(home), 'utf8')) as { device_fill_key_id: string }
  expect(new Set(keys.map(key => key.deviceFillKeyId))).toEqual(new Set([stored.device_fill_key_id]))
  expect(new Set(keys.map(key => key.privateKey.toString('hex'))).size).toBe(1)
  expect(await readdir(fillHostHome(home))).toEqual(['device-fill-key.json'])
}, 60_000)

it.runIf(process.platform === 'win32')('seals an old clear key file and a session without leaving other files', async () => {
  const old = generateFillKeyPair('44444444-4444-4444-8444-444444444444')
  await mkdir(fillHostHome(home), { recursive: true })
  await writeFile(fillKeyPath(home), JSON.stringify({ device_fill_key_id: old.deviceFillKeyId,
    private_key_base64url: old.privateKey.toString('base64url'), public_key_base64url: old.publicKeyUncompressed.toString('base64url') }))
  expect((await loadOrCreateFillKey(home)).privateKey.equals(old.privateKey)).toBe(true)
  expect(await readFile(fillKeyPath(home), 'utf8')).not.toContain('private_key_base64url')
  expect((await loadOrCreateFillKey(home)).privateKey.equals(old.privateKey)).toBe(true)
  const session = { schema_version: 1 as const, device_id: 'device', user_id: 'user', sync_base_url: 'https://vault.example.test/api',
    device_token: 'made-by-the-test', expires_at: '2099-01-01T00:00:00.000Z' }
  await writeFillSessionFile(session, home)
  expect((await readFillSession(home))?.device_token).toBe(session.device_token)
  expect((await readdir(fillHostHome(home))).sort()).toEqual(['device-fill-key.json', 'use-only-fill-session.json'])
}, 60_000)
