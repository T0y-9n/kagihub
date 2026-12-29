import { randomBytes, randomUUID } from 'node:crypto'
import { copyFileSync, linkSync, unlinkSync, utimesSync } from 'node:fs'
import { mkdtemp, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, expect, test } from 'vitest'
import {
  SIGNING_PRODUCER_APP_ID, SigningQueue, SigningQueueError, type SigningQueueErrorCode,
} from '../src/signing-queue.js'

// Finished signing records must not pile up forever. A record may be removed only once
// its own deadline plus the retention window has passed: by then the same binding can
// only ever be refused as EXPIRED (the deadline is part of the binding), so dropping
// the tombstone cannot let an old request be signed again.

const workspaces: string[] = []
const hashA = 'a'.repeat(64)
const keyId = 'code-rei-ipc-1'
const signature = randomBytes(64).toString('base64')
const portable = {
  platform: 'linux' as const,
  syncDirectory: () => undefined,
  renameFile: (from: string, to: string, mode: 'create' | 'replace') => {
    if (mode === 'create') linkSync(from, to)
    else copyFileSync(from, to)
    unlinkSync(from)
  },
}
const DEADLINE = Date.parse('2026-12-03T00:00:00.000Z')
const RETENTION_MS = 10 * 60 * 1000

async function workspace(): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), 'kv-signing-retention-'))
  workspaces.push(directory)
  return directory
}

function binding(overrides: Partial<Parameters<SigningQueue['bind']>[0]> = {}) {
  return {
    correlationId: randomUUID(), canonicalSha256: hashA, ownerAppId: SIGNING_PRODUCER_APP_ID,
    signingKeyId: keyId, challengeEpoch: 7, deadlineUnixMs: DEADLINE, ...overrides,
  }
}

function at(iso: string) {
  return { ...portable, now: () => new Date(iso) }
}

function expectCode(action: () => unknown, code: SigningQueueErrorCode): void {
  try { action(); throw new Error(`expected ${code}`) }
  catch (error) {
    expect(error).toBeInstanceOf(SigningQueueError)
    expect((error as SigningQueueError).code).toBe(code)
  }
}

/** Writes one acked record through the real queue, the way the broker does. */
function ackedRecord(directory: string, input: ReturnType<typeof binding>): void {
  const queue = new SigningQueue(directory, at('2026-12-02T23:59:30.000Z'))
  queue.bind(input)
  queue.submitSigned({ ...input, signatureB64: signature, signedByKeyId: keyId, signedAtEpoch: 7 })
  queue.ack(input)
}

afterEach(async () => {
  await Promise.all(workspaces.splice(0).map((directory) => rm(directory, { recursive: true, force: true })))
})

test('restart removes finished records whose deadline plus retention has passed', async () => {
  const directory = await workspace()
  const acked = binding()
  ackedRecord(directory, acked)
  const refused = binding()
  const writer = new SigningQueue(directory, at('2026-12-02T23:59:30.000Z'))
  writer.bind(refused)
  writer.submitRefused({ ...refused, refusal: 'LOCKED' })
  const signedOnly = binding()
  writer.bind(signedOnly)
  writer.submitSigned({ ...signedOnly, signatureB64: signature, signedByKeyId: keyId, signedAtEpoch: 7 })
  const stalePending = binding()
  writer.bind(stalePending)
  expect((await readdir(directory)).sort()).toHaveLength(4)

  const restarted = new SigningQueue(directory, at('2026-12-03T00:10:00.001Z'))
  expect(await readdir(directory)).toEqual([])
  for (const input of [acked, refused, signedOnly, stalePending]) {
    expectCode(() => restarted.result(input), 'CORRELATION_NOT_FOUND')
  }
})

test('records inside the retention window keep their tombstone across restart', async () => {
  const directory = await workspace()
  const acked = binding()
  ackedRecord(directory, acked)
  const live = binding({ deadlineUnixMs: Date.parse('2026-12-03T00:20:00.000Z') })
  new SigningQueue(directory, at('2026-12-03T00:00:00.000Z')).bind(live)

  const restarted = new SigningQueue(directory, at('2026-12-03T00:10:00.000Z'))
  expect((await readdir(directory)).sort()).toEqual([acked.correlationId, live.correlationId].sort())
  expect(restarted.ack(acked)).toMatchObject({ created: false, record: { state: 'acked' } })
  expect(restarted.pending(7).map((record) => record.correlation_id)).toEqual([live.correlationId])
})

test('a pending request before its deadline is never removed however old it is', async () => {
  const directory = await workspace()
  const input = binding({ deadlineUnixMs: Date.parse('2026-12-10T00:00:00.000Z') })
  new SigningQueue(directory, at('2026-09-01T00:00:00.000Z')).bind(input)
  const restarted = new SigningQueue(directory, at('2026-12-09T23:59:59.000Z'))
  expect(await readdir(directory)).toEqual([input.correlationId])
  expect(restarted.pending(7)).toHaveLength(1)
})

test('after removal the same request can only be refused as EXPIRED, never signed again', async () => {
  const directory = await workspace()
  const input = binding()
  ackedRecord(directory, input)
  const restarted = new SigningQueue(directory, at('2026-12-03T00:10:00.001Z'))
  expect(await readdir(directory)).toEqual([])

  expect(restarted.bind(input)).toMatchObject({ created: true, record: { state: 'refused', refusal: 'EXPIRED' } })
  expect(restarted.pending(7)).toEqual([])
  expectCode(() => restarted.submitSigned({ ...input, signatureB64: signature,
    signedByKeyId: keyId, signedAtEpoch: 7 }), 'INVALID_STATE_TRANSITION')
})

test('poisoned records are left on disk for a person to look at', async () => {
  const directory = await workspace()
  const poisoned = randomUUID()
  await writeFile(join(directory, poisoned), '{partial', 'utf8')
  const restarted = new SigningQueue(directory, at('2027-01-01T00:00:00.000Z'))
  expect(await readdir(directory)).toEqual([poisoned])
  expectCode(() => restarted.bind(binding({ correlationId: poisoned })), 'CORRELATION_POISONED')
})

test('a long-running broker sweeps finished records when new work arrives', async () => {
  const directory = await workspace()
  let now = new Date('2026-12-02T23:59:30.000Z')
  const queue = new SigningQueue(directory, { ...portable, now: () => now })
  const first = binding()
  queue.bind(first)
  queue.submitSigned({ ...first, signatureB64: signature, signedByKeyId: keyId, signedAtEpoch: 7 })
  queue.ack(first)

  now = new Date('2026-12-03T00:11:00.000Z')
  const second = binding({ deadlineUnixMs: Date.parse('2026-12-03T00:12:00.000Z') })
  queue.bind(second)
  expect(await readdir(directory)).toEqual([second.correlationId])
  expectCode(() => queue.result(first), 'CORRELATION_NOT_FOUND')
  expect(queue.result(second)).toBeNull()
})

test('restart removes write temp files left by a crash once they are older than the window', async () => {
  const directory = await workspace()
  const stale = `.${randomUUID()}.72840.${randomBytes(8).toString('hex')}.tmp`
  const recent = `.${randomUUID()}.72841.${randomBytes(8).toString('hex')}.tmp`
  const other = 'not-a-queue-file.txt'
  for (const name of [stale, recent, other]) await writeFile(join(directory, name), '{}', 'utf8')
  const old = new Date('2026-12-02T23:00:00.000Z')
  utimesSync(join(directory, stale), old, old)
  const fresh = new Date('2026-12-03T00:09:00.000Z')
  utimesSync(join(directory, recent), fresh, fresh)

  new SigningQueue(directory, at('2026-12-03T00:10:00.000Z'))
  expect((await readdir(directory)).sort()).toEqual([recent, other].sort())
})

test('the retention window can be set by the caller', async () => {
  const directory = await workspace()
  const input = binding()
  ackedRecord(directory, input)
  const kept = new SigningQueue(directory, { ...at('2026-12-03T00:10:00.001Z'), finishedRetentionMs: RETENTION_MS * 6 })
  expect(await readdir(directory)).toEqual([input.correlationId])
  expect(kept.ack(input).created).toBe(false)
})
