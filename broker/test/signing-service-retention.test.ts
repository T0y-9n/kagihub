import { createHash, randomUUID } from 'node:crypto'
import { copyFileSync, linkSync, mkdtempSync, readdirSync, rmSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, expect, test } from 'vitest'
import type { KeyVaultSigningRequestV1 } from '../src/signing-contract.js'
import { SigningBrokerService } from '../src/signing-service.js'
import { SigningQueue } from '../src/signing-queue.js'

// A long-running broker keeps every request it has seen in memory. Once the queue sweeps a
// finished record, the service must forget that request too; otherwise listing pending work
// asks the queue about a record that no longer exists and the whole listing fails.

const workspaces: string[] = []
const portable = {
  platform: 'linux' as const,
  syncDirectory: () => undefined,
  renameFile: (from: string, to: string, mode: 'create' | 'replace') => {
    if (mode === 'create') linkSync(from, to)
    else copyFileSync(from, to)
    unlinkSync(from)
  },
}

function sha256(value: Uint8Array): string {
  return createHash('sha256').update(value).digest('hex')
}

function request(deadlineUnixMs: number): KeyVaultSigningRequestV1 {
  const requestId = randomUUID()
  const raw = Buffer.from(JSON.stringify({ request_id: requestId, operation: 'pull' }), 'utf8')
  const canonical = Buffer.from(`code-rei-ipc-request-v1\0${requestId}`, 'utf8')
  return {
    schema_version: 1,
    kind: 'key_vault.signing.request',
    signer_session_id: '11111111-1111-4111-8111-111111111111',
    lease_session_id: '22222222-2222-4222-8222-222222222222',
    unlock_epoch: 1,
    signer_binding_revision: 1,
    signer_binding_sha256: '1'.repeat(64),
    ipc_schema_version: 1,
    request_id: requestId,
    client_id: '44444444-4444-4444-8444-444444444444',
    key_id: 'device-ed25519',
    nonce: 'nonce-0123456789abcdef',
    issued_at_unix_ms: deadlineUnixMs - 60_000,
    expires_at_unix_ms: deadlineUnixMs,
    method: 'POST',
    path: '/v2/mailbox/pull-work',
    body_sha256: sha256(raw),
    canonical_request_sha256: sha256(canonical),
    kernel_instance_id: '55555555-5555-4555-8555-555555555555',
    kernel_generation: 1,
    deadline_unix_ms: deadlineUnixMs,
    request_body_bytes_base64url: raw.toString('base64url'),
    canonical_request_bytes_base64url: canonical.toString('base64url'),
  } satisfies KeyVaultSigningRequestV1
}

afterEach(() => {
  for (const directory of workspaces.splice(0)) rmSync(directory, { recursive: true, force: true })
})

test('pending work still lists after an old request was swept from the queue', () => {
  const directory = mkdtempSync(join(tmpdir(), 'kv-signing-service-retention-'))
  workspaces.push(directory)
  let now = Date.parse('2026-12-03T00:00:00.000Z')
  const service = new SigningBrokerService(new SigningQueue(directory, { ...portable, now: () => new Date(now) }))

  const old = request(now + 60_000)
  service.enqueue(old)
  expect(service.pending().map((item) => item.request_id)).toEqual([old.request_id])

  now += 60_000 + 11 * 60_000
  const fresh = request(now + 60_000)
  service.enqueue(fresh)
  expect(readdirSync(directory)).toEqual([fresh.request_id])
  expect(service.pending().map((item) => item.request_id)).toEqual([fresh.request_id])
})

// The desktop asks for pending work every 750 ms. A broker that had seen ~240 requests read
// every one of their files on each poll, ~1,600 file operations a second (2026-12-13), and
// kept doing so after the producer stopped, because the queue only swept when new work arrived.

test('the pending poll does not read a finished record from disk again', () => {
  const directory = mkdtempSync(join(tmpdir(), 'kv-signing-service-retention-'))
  workspaces.push(directory)
  let now = Date.parse('2026-12-03T00:00:00.000Z')
  const service = new SigningBrokerService(new SigningQueue(directory, { ...portable, now: () => new Date(now) }))

  const finished = request(now + 60_000)
  service.enqueue(finished)
  now += 61_000
  expect(service.pending()).toEqual([])
  // The record is now a durable EXPIRED refusal. Replacing its file with bytes the queue cannot
  // parse shows whether the next poll opens it: a read would poison the row and fail the listing.
  writeFileSync(join(directory, finished.request_id), 'not a record')
  expect(service.pending()).toEqual([])
})

test('the pending poll sweeps finished records even when no new work arrives', () => {
  const directory = mkdtempSync(join(tmpdir(), 'kv-signing-service-retention-'))
  workspaces.push(directory)
  let now = Date.parse('2026-12-03T00:00:00.000Z')
  const service = new SigningBrokerService(new SigningQueue(directory, { ...portable, now: () => new Date(now) }))

  const old = request(now + 60_000)
  service.enqueue(old)
  now += 60_000 + 11 * 60_000
  expect(service.pending()).toEqual([])
  expect(readdirSync(directory)).toEqual([])
})
