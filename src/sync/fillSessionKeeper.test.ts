import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { afterEach, beforeEach, expect, it } from 'vitest'
import { FillSessionKeeper } from './fillSessionKeeper'

let directory: string
let file: string
let keeper: FillSessionKeeper<{ token: string }>

beforeEach(async () => {
  directory = await mkdtemp(join(tmpdir(), 'key-vault-fill-session-'))
  file = join(directory, 'session.json')
  keeper = new FillSessionKeeper(async (value, expiresAt) => {
    await writeFile(file, JSON.stringify({ ...value, expiresAt }))
  }, 100, 5_000)
})

afterEach(async () => {
  keeper.stop()
  await sleep(120)
  await rm(directory, { recursive: true, force: true })
})

async function stored(): Promise<{ token: string; expiresAt: string } | null> {
  return readFile(file, 'utf8').then((text) => JSON.parse(text), () => null)
}

it('moves the expiry forward for as long as the vault stays unlocked', async () => {
  expect(await keeper.start(async () => ({ token: 'a' }))).toBe(true)
  const first = (await stored())!.expiresAt
  await sleep(500)
  // Stopped before reading, so the file is not caught half written.
  keeper.stop()
  await sleep(100)
  const later = (await stored())!.expiresAt
  expect(Date.parse(later)).toBeGreaterThan(Date.parse(first) + 100)
})

it('picks up a changed token and survives a failed read', async () => {
  let reads = 0
  await keeper.start(async () => {
    reads += 1
    if (reads === 2) throw new Error('storage busy')
    return { token: reads === 1 ? 'old' : 'new' }
  })
  await sleep(600)
  keeper.stop()
  await sleep(100)
  expect(reads).toBeGreaterThan(2)
  expect((await stored())!.token).toBe('new')
})

it('writes nothing after the vault is locked, not even from a read already under way', async () => {
  await keeper.start(async () => ({ token: 'a' }))
  keeper.stop()
  await rm(file)
  await sleep(250)
  expect(await stored()).toBeNull()

  const starting = keeper.start(async () => { await sleep(50); return { token: 'late' } })
  keeper.stop()
  expect(await starting).toBe(false)
  await sleep(200)
  expect(await stored()).toBeNull()
})
