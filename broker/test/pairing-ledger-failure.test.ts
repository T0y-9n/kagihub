import { mkdir, mkdtemp, readFile, rename, rm, rmdir } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, beforeEach, expect, test } from 'vitest'
import { AppPairingStore } from '../src/app-pairing.js'

let workspace = ''
let statePath = ''
beforeEach(async () => { workspace = await mkdtemp(join(tmpdir(), 'kv-ledger-failure-')); statePath = join(workspace, 'paired-apps.json') })
afterEach(async () => { await rm(workspace, { recursive: true, force: true }) })

const app = (appId: string, digit: string) => ({ appId, displayName: appId, identity: { path: `C:/Apps/${appId}.exe`, sha256: digit.repeat(64) } })

async function approve(store: AppPairingStore, input: ReturnType<typeof app>): Promise<boolean> {
  const requested = store.request(input)
  await store.prepareTokenKey(true)
  return store.report(requested.pairingId, 'approve').persisted
}

// A folder in the place of the ledger makes the real write (and the real read) fail.
async function blockLedger(): Promise<void> { await rename(statePath, `${statePath}.aside`); await mkdir(statePath) }
async function unblockLedger(): Promise<void> { await rmdir(statePath); await rename(`${statePath}.aside`, statePath) }

test('a revocation that cannot be written is an error, stays in force, and can be tried again', async () => {
  const store = new AppPairingStore(statePath)
  expect(await approve(store, app('fax', 'a'))).toBe(true)
  await blockLedger()
  expect(() => store.revoke('fax')).toThrow('PAIRING_KEY_UNAVAILABLE')
  expect(store.tokenFor('fax')).toBeNull()
  await unblockLedger()
  expect(store.revoke('fax').appId).toBe('fax')
  expect(() => store.revoke('fax')).toThrow('APP_NOT_PAIRED')
  const restarted = new AppPairingStore(statePath)
  await restarted.prepareTokenKey(false)
  expect(restarted.tokenFor('fax')).toBeNull()
  expect(restarted.pairedApps()[0]?.revokedAt).toBeTypeOf('number')
}, 60_000)

test('a ledger that could not be read at start is not overwritten by the next approval', async () => {
  expect(await approve(new AppPairingStore(statePath), app('fax', 'a'))).toBe(true)
  const before = await readFile(statePath, 'utf8')
  await blockLedger()
  const store = new AppPairingStore(statePath)
  await unblockLedger()
  expect(await approve(store, app('other', 'b'))).toBe(false)
  expect(await readFile(statePath, 'utf8')).toBe(before)
}, 60_000)
