import { randomBytes, randomUUID } from 'node:crypto'
import { copyFileSync, linkSync, renameSync, unlinkSync, writeFileSync } from 'node:fs'
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, expect, test } from 'vitest'
import {
  SIGNING_PRODUCER_APP_ID, SigningQueue, SigningQueueError, type SigningQueueErrorCode,
} from '../src/signing-queue.js'

const workspaces: string[] = []
const hashA = 'a'.repeat(64)
const hashB = 'b'.repeat(64)
const keyId = 'code-rei-ipc-1'
const signature = randomBytes(64).toString('base64')
const directorySync = () => undefined
// The production Windows path is exercised through the Rust helper. Keep the unit seam
// independent of Windows rename-over-existing interference from filesystem scanners.
const portable = {
  platform: 'linux' as const,
  syncDirectory: directorySync,
  renameFile: (from: string, to: string, mode: 'create' | 'replace') => {
    if (mode === 'create') linkSync(from, to)
    else copyFileSync(from, to)
    unlinkSync(from)
  },
}
const DEFAULT_FUTURE_DEADLINE_UNIX_MS = 4_102_444_800_000 // 2100-01-01T00:00:00.000Z

async function workspace(): Promise<string> {
  const directory = await mkdtemp(join(tmpdir(), 'kv-signing-queue-'))
  workspaces.push(directory)
  return directory
}

function binding(overrides: Partial<Parameters<SigningQueue['bind']>[0]> = {}) {
  return {
    correlationId: randomUUID(), canonicalSha256: hashA, ownerAppId: SIGNING_PRODUCER_APP_ID,
    signingKeyId: keyId, challengeEpoch: 7, deadlineUnixMs: DEFAULT_FUTURE_DEADLINE_UNIX_MS, ...overrides,
  }
}

function expectCode(action: () => unknown, code: SigningQueueErrorCode): void {
  try { action(); throw new Error(`expected ${code}`) }
  catch (error) {
    expect(error).toBeInstanceOf(SigningQueueError)
    expect((error as SigningQueueError).code).toBe(code)
  }
}

afterEach(async () => {
  await Promise.all(workspaces.splice(0).map((directory) => rm(directory, { recursive: true, force: true })))
})

test('pending is durable before bind returns and same binding is idempotent', async () => {
  const directory = await workspace()
  const queue = new SigningQueue(directory, portable)
  const input = binding()
  expect(queue.bind({ ...input, canonicalBytesB64: 'must-not-persist', token: 'must-not-persist',
    privateKey: 'must-not-persist' } as typeof input).created).toBe(true)
  const file = join(directory, input.correlationId)
  const saved = await readFile(file, 'utf8')
  expect(JSON.parse(saved)).toMatchObject({
    correlation_id: input.correlationId, canonical_sha256: hashA, owner_app_id: 'code-rei-adapter-host',
    signing_key_id: keyId, challenge_epoch: 7,
    deadline_unix_ms: DEFAULT_FUTURE_DEADLINE_UNIX_MS, state: 'pending',
  })
  expect(saved).not.toContain('canonical_bytes')
  expect(saved).not.toContain('must-not-persist')
  expect(await readdir(directory)).toEqual([input.correlationId])
  expect(queue.bind(input)).toMatchObject({ created: false, record: { state: 'pending' } })
})

test('different hash on a bound correlation is terminal across restart', async () => {
  const directory = await workspace()
  const input = binding()
  new SigningQueue(directory, portable).bind(input)
  const restarted = new SigningQueue(directory, portable)
  expectCode(() => restarted.bind({ ...input, canonicalSha256: hashB }), 'CORRELATION_CONFLICT')
  expectCode(() => new SigningQueue(directory, portable)
    .bind({ ...input, canonicalSha256: hashB }), 'CORRELATION_CONFLICT')
  expect((await readFile(join(directory, input.correlationId), 'utf8'))).toContain(hashA)
})

test('a concurrent first-bind winner is never overwritten and exact retry converges', async () => {
  const directory = await workspace()
  const input = binding()
  const queue = new SigningQueue(directory, {
    ...portable,
    renameFile: (from, to, mode) => {
      expect(mode).toBe('create')
      renameSync(from, to)
      throw new SigningQueueError('CORRELATION_CONFLICT')
    },
  })
  expect(queue.bind(input)).toMatchObject({ created: false, record: { state: 'pending' } })
  expect(JSON.parse(await readFile(join(directory, input.correlationId), 'utf8')))
    .toMatchObject({ canonical_sha256: hashA, state: 'pending' })
})

test('a concurrent different first binding wins without being overwritten', async () => {
  const directory = await workspace()
  const attempted = binding({ canonicalSha256: hashB })
  const winner = { ...attempted, canonicalSha256: hashA }
  const queue = new SigningQueue(directory, {
    ...portable,
    renameFile: (_from, to, mode) => {
      expect(mode).toBe('create')
      writeFileSync(to, JSON.stringify({
        record_version: 1,
        correlation_id: winner.correlationId,
        canonical_sha256: winner.canonicalSha256,
        owner_app_id: SIGNING_PRODUCER_APP_ID,
        signing_key_id: winner.signingKeyId,
        challenge_epoch: winner.challengeEpoch,
        deadline_unix_ms: winner.deadlineUnixMs,
        state: 'pending',
        created_at: '2026-09-08T00:00:00.000Z',
      }), 'utf8')
      throw new SigningQueueError('CORRELATION_CONFLICT')
    },
  })
  expectCode(() => queue.bind(attempted), 'CORRELATION_CONFLICT')
  expect(JSON.parse(await readFile(join(directory, attempted.correlationId), 'utf8')))
    .toMatchObject({ canonical_sha256: hashA, state: 'pending' })
})

test('deadline is part of the first durable binding', async () => {
  const directory = await workspace()
  const input = binding()
  const queue = new SigningQueue(directory, portable)
  queue.bind(input)
  expectCode(() => queue.bind({ ...input, deadlineUnixMs: input.deadlineUnixMs + 1 }), 'CORRELATION_CONFLICT')
  expectCode(() => new SigningQueue(directory, portable)
    .result({ ...input, deadlineUnixMs: input.deadlineUnixMs + 1 }), 'CORRELATION_CONFLICT')
})

test('producer owner is fixed to paired code-rei-adapter-host', async () => {
  const queue = new SigningQueue(await workspace(), portable)
  expectCode(() => queue.bind(binding({ ownerAppId: 'code-rei-kernel' })), 'OWNER_MISMATCH')
})

test('signed and refused results survive restart without re-signing', async () => {
  const directory = await workspace()
  const signedInput = binding()
  const refusedInput = binding()
  const queue = new SigningQueue(directory, portable)
  queue.bind(signedInput)
  queue.bind(refusedInput)
  expect(queue.submitSigned({ ...signedInput, signatureB64: signature,
    signedByKeyId: keyId, signedAtEpoch: 7 }).created).toBe(true)
  expect(queue.submitRefused({ ...refusedInput, refusal: 'LOCKED' }).created).toBe(true)

  const restarted = new SigningQueue(directory, portable)
  expect(restarted.result(signedInput)).toMatchObject({ state: 'signed', signature_b64: signature })
  expect(restarted.result(refusedInput)).toMatchObject({ state: 'refused', refusal: 'LOCKED' })
  expect(restarted.submitSigned({ ...signedInput, signatureB64: signature,
    signedByKeyId: keyId, signedAtEpoch: 7 }).created).toBe(false)
})

test('signed result must use the key and epoch bound by the request', async () => {
  const directory = await workspace()
  const input = binding()
  const queue = new SigningQueue(directory, portable)
  queue.bind(input)
  expectCode(() => queue.submitSigned({ ...input, signatureB64: signature,
    signedByKeyId: 'different-key', signedAtEpoch: 7 }), 'CORRELATION_CONFLICT')
  expectCode(() => queue.submitSigned({ ...input, signatureB64: signature,
    signedByKeyId: keyId, signedAtEpoch: 8 }), 'CORRELATION_CONFLICT')
  expect(queue.result(input)).toBeNull()
})

test('caller cannot submit EXPIRED before the broker clock owns expiry', async () => {
  const directory = await workspace()
  const input = binding()
  const queue = new SigningQueue(directory, portable)
  queue.bind(input)
  expectCode(() => queue.submitRefused({ ...input, refusal: 'EXPIRED' }), 'INVALID_INPUT')
  expect(queue.result(input)).toBeNull()
})

test('deleting a durable row is never masked by the process cache', async () => {
  const directory = await workspace()
  const input = binding()
  const queue = new SigningQueue(directory, portable)
  queue.bind(input)
  await rm(join(directory, input.correlationId))
  expectCode(() => queue.result(input), 'STATE_UNAVAILABLE')
  expectCode(() => queue.bind(input), 'STATE_UNAVAILABLE')
})

test('authenticated ACK erases signature but keeps an idempotent tombstone', async () => {
  const directory = await workspace()
  const input = binding()
  const queue = new SigningQueue(directory, {
    ...portable, now: () => new Date('2026-09-06T12:00:00.000Z'),
  })
  queue.bind(input)
  queue.submitSigned({ ...input, signatureB64: signature, signedByKeyId: keyId, signedAtEpoch: 7 })
  expect(queue.ack(input)).toMatchObject({ created: true, record: { state: 'acked' } })
  const saved = await readFile(join(directory, input.correlationId), 'utf8')
  expect(saved).not.toContain(signature)
  expect(saved).not.toContain('signature_b64')

  const restarted = new SigningQueue(directory, portable)
  expect(restarted.result(input)).toMatchObject({ state: 'acked', acked_at: '2026-09-06T12:00:00.000Z' })
  expect(restarted.ack(input).created).toBe(false)
})

test('corrupt correlation file is poisoned and never recreated', async () => {
  const directory = await workspace()
  const input = binding()
  const path = join(directory, input.correlationId)
  await writeFile(path, '{partial', 'utf8')
  const queue = new SigningQueue(directory, portable)
  expectCode(() => queue.bind(input), 'CORRELATION_POISONED')
  expectCode(() => queue.result(input), 'CORRELATION_POISONED')
  expect(await readFile(path, 'utf8')).toBe('{partial')
  expectCode(() => new SigningQueue(directory, portable).bind(input), 'CORRELATION_POISONED')
})

test('current epoch failure emits no pending; older pending becomes durable refusal', async () => {
  const directory = await workspace()
  const input = binding({ challengeEpoch: 6 })
  const queue = new SigningQueue(directory, portable)
  queue.bind(input)
  expect(queue.pending(null)).toEqual([])
  expect(queue.result(input)).toBeNull()
  expect(queue.pending(7)).toEqual([])
  expect(new SigningQueue(directory, portable).result(input))
    .toMatchObject({ state: 'refused', refusal: 'STALE_EPOCH' })
})

test('expired pending becomes durable EXPIRED and is never re-presented after restart', async () => {
  const directory = await workspace()
  const input = binding({ deadlineUnixMs: Date.parse('2026-09-06T12:00:00.000Z') })
  const queue = new SigningQueue(directory, {
    ...portable, now: () => new Date('2026-09-06T12:00:00.001Z'),
  })
  queue.bind(input)
  expect(queue.pending(7)).toEqual([])
  expect(queue.result(input)).toMatchObject({ state: 'refused', refusal: 'EXPIRED' })
  const restarted = new SigningQueue(directory, {
    ...portable, now: () => new Date('2026-09-06T12:10:00.000Z'),
  })
  expect(restarted.pending(7)).toEqual([])
  expect(restarted.result(input)).toMatchObject({ state: 'refused', refusal: 'EXPIRED' })
})

test('expired pending becomes durable EXPIRED even while current epoch is unavailable', async () => {
  const directory = await workspace()
  const input = binding({ deadlineUnixMs: Date.parse('2026-09-06T12:00:00.000Z') })
  const queue = new SigningQueue(directory, {
    ...portable, now: () => new Date('2026-09-06T12:00:00.001Z'),
  })
  queue.bind(input)
  expect(queue.pending(null)).toEqual([])
  // Restart inside the finished-record retention window; after it the record is swept
  // (see signing-queue-retention.test.ts).
  expect(new SigningQueue(directory, {
    ...portable, now: () => new Date('2026-09-06T12:05:00.000Z'),
  }).result(input)).toMatchObject({ state: 'refused', refusal: 'EXPIRED' })
})

test('the exact deadline remains eligible but signing after it expires is refused', async () => {
  const directory = await workspace()
  let now = new Date('2026-09-06T12:00:00.000Z')
  const input = binding({ deadlineUnixMs: now.getTime() })
  const queue = new SigningQueue(directory, { ...portable, now: () => now })
  queue.bind(input)
  expect(queue.pending(7)).toHaveLength(1)
  now = new Date('2026-09-06T12:00:00.001Z')
  expectCode(() => queue.submitSigned({ ...input, signatureB64: signature,
    signedByKeyId: keyId, signedAtEpoch: 7 }), 'INVALID_STATE_TRANSITION')
  expect(queue.result(input)).toMatchObject({ state: 'refused', refusal: 'EXPIRED' })
})

test('parent-directory fsync failure is explicit and never reports acceptance', async () => {
  const directory = await workspace()
  const queue = new SigningQueue(directory, {
    syncDirectory: () => { throw new Error('directory fsync unavailable') },
  })
  expectCode(() => queue.bind(binding()), 'DIRECTORY_FSYNC_UNAVAILABLE')
})

test('read-only idempotent and result paths do not require another directory fsync', async () => {
  const directory = await workspace()
  const input = binding()
  const writer = new SigningQueue(directory, portable)
  writer.bind(input)
  writer.submitRefused({ ...input, refusal: 'LOCKED' })
  const reader = new SigningQueue(directory, {
    syncDirectory: () => { throw new Error('must not run for a read') },
  })
  expect(reader.bind(input)).toMatchObject({ created: false, record: { state: 'refused' } })
  expect(reader.result(input)).toMatchObject({ state: 'refused', refusal: 'LOCKED' })
  expect(reader.submitRefused({ ...input, refusal: 'LOCKED' })).toMatchObject({ created: false })
})

test('failed rename leaves the previous durable record intact', async () => {
  const directory = await workspace()
  const input = binding()
  new SigningQueue(directory, portable).bind(input)
  const before = await readFile(join(directory, input.correlationId), 'utf8')
  const queue = new SigningQueue(directory, {
    syncDirectory: directorySync,
    renameFile: () => { throw new Error('simulated rename failure') },
  })
  expectCode(() => queue.submitRefused({ ...input, refusal: 'LOCKED' }), 'STATE_UNAVAILABLE')
  expect(await readFile(join(directory, input.correlationId), 'utf8')).toBe(before)
  expect(new SigningQueue(directory, portable).result(input)).toBeNull()
})
