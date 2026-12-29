import { createHash, randomBytes } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import {
  closeSync, constants, existsSync, fsyncSync, mkdirSync, openSync, readFileSync, readdirSync,
  linkSync, lstatSync, renameSync, statSync, unlinkSync, writeFileSync,
} from 'node:fs'
import { dirname, isAbsolute, join } from 'node:path'

export const SIGNING_PRODUCER_APP_ID = 'code-rei-adapter-host' as const

export type SigningRefusal =
  | 'LOCKED'
  | 'STALE_EPOCH'
  | 'DEVICE_REVOKED'
  | 'KEY_REVOKED'
  | 'EPOCH_BELOW_MINIMUM'
  | 'EXPIRED'

interface RecordBase {
  record_version: 1
  correlation_id: string
  canonical_sha256: string
  owner_app_id: typeof SIGNING_PRODUCER_APP_ID
  signing_key_id: string
  challenge_epoch: number
  deadline_unix_ms: number
  created_at: string
}

export interface PendingSigningRecord extends RecordBase { state: 'pending' }
export interface SignedSigningRecord extends RecordBase {
  state: 'signed'
  signature_b64: string
  signed_by_key_id: string
  signed_at_epoch: number
}
export interface RefusedSigningRecord extends RecordBase { state: 'refused'; refusal: SigningRefusal }
export interface AckedSigningRecord extends RecordBase { state: 'acked'; acked_at: string }
export type SigningRecord = PendingSigningRecord | SignedSigningRecord | RefusedSigningRecord | AckedSigningRecord

export type SigningQueueErrorCode =
  | 'INVALID_INPUT'
  | 'OWNER_MISMATCH'
  | 'CORRELATION_NOT_FOUND'
  | 'CORRELATION_CONFLICT'
  | 'CORRELATION_POISONED'
  | 'INVALID_STATE_TRANSITION'
  | 'STATE_UNAVAILABLE'
  | 'DIRECTORY_FSYNC_UNAVAILABLE'

export class SigningQueueError extends Error {
  constructor(readonly code: SigningQueueErrorCode) {
    super(code)
    this.name = 'SigningQueueError'
  }
}

export interface SigningQueueOptions {
  now?: () => Date
  /** Test/portable seam. Production default attempts a real parent-directory fsync. */
  syncDirectory?: (directory: string) => void
  /** Fault-injection seam used to prove that a failed pre-rename write preserves the old record. */
  renameFile?: (from: string, to: string, mode: 'create' | 'replace') => void
  /** Manifest-verified helper. Required for production writes on Windows. */
  atomicReplaceHelper?: { path: string; sha256: string }
  /** Test seam only. */
  platform?: NodeJS.Platform
  /**
   * How long a record is kept after its own deadline. Once deadline + retention has passed,
   * the same binding can only be refused as EXPIRED (the deadline is part of the binding),
   * so removing the record cannot let the request be signed again.
   */
  finishedRetentionMs?: number
}

/** Producers set deadlines about 60 s ahead; ten minutes of slack keeps retries idempotent. */
export const DEFAULT_FINISHED_RETENTION_MS = 10 * 60 * 1000
/** A long-running broker sweeps at most this often, and only when new work is bound. */
const SWEEP_INTERVAL_MS = 60 * 1000

type LoadedRecord = SigningRecord | { state: 'poisoned'; correlation_id: string }

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u
/** The temporary name write() uses: .<correlation>.<pid>.<16 hex>.tmp */
const WRITE_TEMP = /^\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.\d+\.[0-9a-f]{16}\.tmp$/u
const SHA256 = /^[0-9a-f]{64}$/u
const KEY_ID = /^[a-z0-9-]{1,64}$/u
const REFUSALS = new Set<SigningRefusal>([
  'LOCKED', 'STALE_EPOCH', 'DEVICE_REVOKED', 'KEY_REVOKED', 'EPOCH_BELOW_MINIMUM', 'EXPIRED',
])

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function exactKeys(value: Record<string, unknown>, keys: readonly string[]): boolean {
  const actual = Object.keys(value).sort()
  const expected = [...keys].sort()
  return actual.length === expected.length && actual.every((key, index) => key === expected[index])
}

function validUuid(value: unknown): value is string {
  return typeof value === 'string' && UUID.test(value) && value !== '00000000-0000-0000-0000-000000000000'
}

function validSafeInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 0
}

function validIso(value: unknown): value is string {
  if (typeof value !== 'string') return false
  try { return new Date(value).toISOString() === value } catch { return false }
}

function validBase64Bytes(value: unknown, bytes: number): value is string {
  if (typeof value !== 'string' || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u.test(value)) return false
  const decoded = Buffer.from(value, 'base64')
  return decoded.length === bytes && decoded.toString('base64') === value
}

function parseRecord(value: unknown): SigningRecord | null {
  if (!isRecord(value)) return null
  const baseKeys = [
    'record_version', 'correlation_id', 'canonical_sha256', 'owner_app_id', 'signing_key_id',
    'challenge_epoch', 'deadline_unix_ms', 'state', 'created_at',
  ] as const
  if (value.record_version !== 1 || !validUuid(value.correlation_id) ||
      typeof value.canonical_sha256 !== 'string' || !SHA256.test(value.canonical_sha256) ||
      value.owner_app_id !== SIGNING_PRODUCER_APP_ID ||
      typeof value.signing_key_id !== 'string' || !KEY_ID.test(value.signing_key_id) ||
      !validSafeInteger(value.challenge_epoch) || !validSafeInteger(value.deadline_unix_ms) ||
      !validIso(value.created_at)) return null
  const base: RecordBase = {
    record_version: 1, correlation_id: value.correlation_id, canonical_sha256: value.canonical_sha256,
    owner_app_id: SIGNING_PRODUCER_APP_ID, signing_key_id: value.signing_key_id,
    challenge_epoch: value.challenge_epoch, deadline_unix_ms: value.deadline_unix_ms,
    created_at: value.created_at,
  }
  if (value.state === 'pending' && exactKeys(value, baseKeys)) return { ...base, state: 'pending' }
  if (value.state === 'signed' && exactKeys(value, [...baseKeys, 'signature_b64', 'signed_by_key_id', 'signed_at_epoch']) &&
      validBase64Bytes(value.signature_b64, 64) && typeof value.signed_by_key_id === 'string' &&
      KEY_ID.test(value.signed_by_key_id) && validSafeInteger(value.signed_at_epoch)) {
    return { ...base, state: 'signed', signature_b64: value.signature_b64,
      signed_by_key_id: value.signed_by_key_id, signed_at_epoch: value.signed_at_epoch }
  }
  if (value.state === 'refused' && exactKeys(value, [...baseKeys, 'refusal']) &&
      typeof value.refusal === 'string' && REFUSALS.has(value.refusal as SigningRefusal)) {
    return { ...base, state: 'refused', refusal: value.refusal as SigningRefusal }
  }
  if (value.state === 'acked' && exactKeys(value, [...baseKeys, 'acked_at']) && validIso(value.acked_at)) {
    return { ...base, state: 'acked', acked_at: value.acked_at }
  }
  return null
}

function defaultSyncDirectory(directory: string): void {
  let descriptor: number | undefined
  try {
    descriptor = openSync(directory, constants.O_RDONLY)
    fsyncSync(descriptor)
  } finally {
    if (descriptor !== undefined) closeSync(descriptor)
  }
}

function copyRecord(record: SigningRecord): SigningRecord {
  return { ...record }
}

function runAtomicReplaceHelper(helper: { path: string; sha256: string }, stateDirectory: string,
  source: string, target: string, mode: 'create' | 'replace'): void {
  if (!isAbsolute(helper.path) || !SHA256.test(helper.sha256)) {
    throw new SigningQueueError('STATE_UNAVAILABLE')
  }
  const metadata = lstatSync(helper.path)
  if (!metadata.isFile() || metadata.isSymbolicLink() ||
      createHash('sha256').update(readFileSync(helper.path)).digest('hex') !== helper.sha256) {
    throw new SigningQueueError('STATE_UNAVAILABLE')
  }
  const cleanEnvironment: NodeJS.ProcessEnv = {}
  if (process.env.SystemRoot) cleanEnvironment.SystemRoot = process.env.SystemRoot
  if (process.env.WINDIR) cleanEnvironment.WINDIR = process.env.WINDIR
  const result = spawnSync(helper.path, [
    '--state-root', stateDirectory, '--source', source, '--target', target, '--mode', mode,
  ], { env: cleanEnvironment, shell: false, windowsHide: true, stdio: 'ignore' })
  if (!result.error && result.status === 3 && mode === 'create') {
    throw new SigningQueueError('CORRELATION_CONFLICT')
  }
  if (result.error || result.status !== 0) throw new SigningQueueError('STATE_UNAVAILABLE')
}

/**
 * Durable signer queue only. Authentication and HTTP status mapping belong to http-bridge.
 * Persistent records are deliberately allowlisted and never receive canonical bytes, tokens, or keys.
 */
export class SigningQueue {
  private readonly records = new Map<string, LoadedRecord>()
  private readonly now: () => Date
  private readonly syncDirectory: (directory: string) => void
  private readonly renameFile: (from: string, to: string, mode: 'create' | 'replace') => void
  private readonly replaceProvidesDirectoryDurability: boolean
  private stateReadable = true
  private readonly finishedRetentionMs: number
  private lastSweepUnixMs = Number.NEGATIVE_INFINITY

  constructor(readonly stateDirectory: string, options: SigningQueueOptions = {}) {
    this.now = options.now ?? (() => new Date())
    const retention = options.finishedRetentionMs ?? DEFAULT_FINISHED_RETENTION_MS
    if (!validSafeInteger(retention)) throw new SigningQueueError('INVALID_INPUT')
    this.finishedRetentionMs = retention
    this.syncDirectory = options.syncDirectory ?? defaultSyncDirectory
    const platform = options.platform ?? process.platform
    if (options.renameFile) {
      this.renameFile = options.renameFile
      this.replaceProvidesDirectoryDurability = false
    } else if (platform === 'win32') {
      this.renameFile = options.atomicReplaceHelper
        ? (from, to, mode) => runAtomicReplaceHelper(
            options.atomicReplaceHelper!, this.stateDirectory, from, to, mode)
        : () => { throw new SigningQueueError('DIRECTORY_FSYNC_UNAVAILABLE') }
      this.replaceProvidesDirectoryDurability = true
    } else {
      this.renameFile = (from, to, mode) => {
        if (mode === 'replace') {
          if (!existsSync(to)) throw new SigningQueueError('STATE_UNAVAILABLE')
          renameSync(from, to)
          return
        }
        try {
          linkSync(from, to)
          unlinkSync(from)
        } catch (error) {
          if (isRecord(error) && error.code === 'EEXIST') {
            throw new SigningQueueError('CORRELATION_CONFLICT')
          }
          throw error
        }
      }
      this.replaceProvidesDirectoryDurability = false
    }
    this.load()
  }

  private load(): void {
    if (!existsSync(this.stateDirectory)) return
    try {
      if (!statSync(this.stateDirectory).isDirectory()) throw new Error('not a directory')
      for (const name of readdirSync(this.stateDirectory)) {
        if (WRITE_TEMP.test(name)) { this.removeStaleTemp(name); continue }
        if (!validUuid(name)) continue
        this.readOne(name)
      }
    } catch {
      this.stateReadable = false
      return
    }
    this.sweepFinished()
  }

  /**
   * Removes records whose deadline + retention has passed, from disk and from the cache together
   * (a cache entry without its file would read as STATE_UNAVAILABLE). Poisoned records stay for
   * a person to inspect. Removal is best effort: a file that cannot be removed is kept and retried
   * on the next sweep, and a crash between unlink and directory sync only brings back a record
   * the next sweep removes again.
   */
  private sweepFinished(): void {
    const nowUnixMs = this.now().getTime()
    this.lastSweepUnixMs = nowUnixMs
    let removed = false
    for (const [correlationId, record] of this.records) {
      if (record.state === 'poisoned') continue
      if (nowUnixMs <= record.deadline_unix_ms + this.finishedRetentionMs) continue
      try { unlinkSync(this.path(correlationId)) }
      catch (error) {
        if (!(isRecord(error) && error.code === 'ENOENT')) continue
      }
      this.records.delete(correlationId)
      removed = true
    }
    if (removed && !this.replaceProvidesDirectoryDurability) {
      try { this.syncDirectory(this.stateDirectory) } catch { /* next sweep or restart retries */ }
    }
  }

  /**
   * A crash between creating a write's temp file and renaming it leaves the temp behind, and
   * nothing else ever reads or removes it. Only temps older than the retention window are
   * removed, so a write still in flight is never touched. Best effort, like the record sweep.
   */
  private removeStaleTemp(name: string): void {
    const path = join(this.stateDirectory, name)
    try {
      if (this.now().getTime() - statSync(path).mtimeMs <= this.finishedRetentionMs) return
      unlinkSync(path)
    } catch { /* kept for the next start */ }
  }

  private sweepIfDue(): void {
    if (!this.stateReadable) return
    if (this.now().getTime() - this.lastSweepUnixMs < SWEEP_INTERVAL_MS) return
    this.sweepFinished()
  }

  private path(correlationId: string): string {
    if (!validUuid(correlationId)) throw new SigningQueueError('INVALID_INPUT')
    return join(this.stateDirectory, correlationId)
  }

  private readOne(correlationId: string): LoadedRecord | undefined {
    const path = this.path(correlationId)
    let raw: string
    try { raw = readFileSync(path, 'utf8') }
    catch (error) {
      if (isRecord(error) && error.code === 'ENOENT') {
        if (this.records.has(correlationId)) throw new SigningQueueError('STATE_UNAVAILABLE')
        return undefined
      }
      throw new SigningQueueError('STATE_UNAVAILABLE')
    }
    try {
      const parsed = parseRecord(JSON.parse(raw) as unknown)
      if (!parsed || parsed.correlation_id !== correlationId) throw new Error('invalid record')
      this.records.set(correlationId, parsed)
      return parsed
    } catch {
      const poisoned = { state: 'poisoned' as const, correlation_id: correlationId }
      this.records.set(correlationId, poisoned)
      return poisoned
    }
  }

  private current(correlationId: string): LoadedRecord | undefined {
    if (!this.stateReadable) throw new SigningQueueError('STATE_UNAVAILABLE')
    if (existsSync(this.path(correlationId))) return this.readOne(correlationId)
    if (this.records.has(correlationId)) throw new SigningQueueError('STATE_UNAVAILABLE')
    return undefined
  }

  private syncParent(): void {
    try { this.syncDirectory(this.stateDirectory) }
    catch { throw new SigningQueueError('DIRECTORY_FSYNC_UNAVAILABLE') }
  }

  private ensureDirectory(): void {
    if (existsSync(this.stateDirectory)) {
      if (!statSync(this.stateDirectory).isDirectory()) throw new SigningQueueError('STATE_UNAVAILABLE')
      return
    }
    try {
      mkdirSync(this.stateDirectory, { recursive: true })
      if (!this.replaceProvidesDirectoryDurability) {
        this.syncDirectory(dirname(this.stateDirectory))
        this.syncDirectory(this.stateDirectory)
      }
    } catch { throw new SigningQueueError('DIRECTORY_FSYNC_UNAVAILABLE') }
  }

  private write(record: SigningRecord, mode: 'create' | 'replace'): void {
    this.ensureDirectory()
    const target = this.path(record.correlation_id)
    const temporary = join(this.stateDirectory,
      `.${record.correlation_id}.${process.pid}.${randomBytes(8).toString('hex')}.tmp`)
    let descriptor: number | undefined
    try {
      descriptor = openSync(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600)
      writeFileSync(descriptor, JSON.stringify(record), { encoding: 'utf8' })
      fsyncSync(descriptor)
      closeSync(descriptor)
      descriptor = undefined
      this.renameFile(temporary, target, mode)
      if (!this.replaceProvidesDirectoryDurability) this.syncParent()
      this.records.set(record.correlation_id, record)
    } catch (error) {
      if (descriptor !== undefined) closeSync(descriptor)
      try { unlinkSync(temporary) } catch { /* temp may already have been renamed */ }
      if (existsSync(target)) this.readOne(record.correlation_id)
      if (error instanceof SigningQueueError) throw error
      throw new SigningQueueError('STATE_UNAVAILABLE')
    }
  }

  private assertBinding(record: LoadedRecord, input: {
    canonicalSha256: string; signingKeyId: string; challengeEpoch: number; deadlineUnixMs: number
  }): asserts record is SigningRecord {
    if (record.state === 'poisoned') throw new SigningQueueError('CORRELATION_POISONED')
    if (record.canonical_sha256 !== input.canonicalSha256 || record.signing_key_id !== input.signingKeyId ||
        record.challenge_epoch !== input.challengeEpoch || record.deadline_unix_ms !== input.deadlineUnixMs) {
      throw new SigningQueueError('CORRELATION_CONFLICT')
    }
  }

  private validateBindingInput(input: {
    correlationId: string; canonicalSha256: string; signingKeyId: string; challengeEpoch: number
    deadlineUnixMs: number
  }): void {
    if (!validUuid(input.correlationId) || !SHA256.test(input.canonicalSha256) ||
        !KEY_ID.test(input.signingKeyId) || !validSafeInteger(input.challengeEpoch) ||
        !validSafeInteger(input.deadlineUnixMs)) {
      throw new SigningQueueError('INVALID_INPUT')
    }
  }

  private expirePending(record: SigningRecord): SigningRecord {
    if (record.state !== 'pending' || this.now().getTime() <= record.deadline_unix_ms) return record
    const expired: RefusedSigningRecord = { ...record, state: 'refused', refusal: 'EXPIRED' }
    this.write(expired, 'replace')
    return expired
  }

  bind(input: {
    correlationId: string
    canonicalSha256: string
    ownerAppId: string
    signingKeyId: string
    challengeEpoch: number
    deadlineUnixMs: number
  }): { created: boolean; record: SigningRecord } {
    this.validateBindingInput(input)
    if (input.ownerAppId !== SIGNING_PRODUCER_APP_ID) throw new SigningQueueError('OWNER_MISMATCH')
    this.sweepIfDue()
    const existing = this.current(input.correlationId)
    if (existing) {
      this.assertBinding(existing, input)
      return { created: false, record: copyRecord(this.expirePending(existing)) }
    }
    const record: PendingSigningRecord = {
      record_version: 1, correlation_id: input.correlationId, canonical_sha256: input.canonicalSha256,
      owner_app_id: SIGNING_PRODUCER_APP_ID, signing_key_id: input.signingKeyId,
      challenge_epoch: input.challengeEpoch, deadline_unix_ms: input.deadlineUnixMs,
      state: 'pending', created_at: this.now().toISOString(),
    }
    const initial = this.now().getTime() > record.deadline_unix_ms
      ? { ...record, state: 'refused' as const, refusal: 'EXPIRED' as const }
      : record
    try {
      this.write(initial, 'create')
      return { created: true, record: copyRecord(initial) }
    } catch (error) {
      if (!(error instanceof SigningQueueError) || error.code !== 'CORRELATION_CONFLICT') throw error
      const winner = this.current(input.correlationId)
      if (!winner) throw new SigningQueueError('STATE_UNAVAILABLE')
      this.assertBinding(winner, input)
      return { created: false, record: copyRecord(this.expirePending(winner)) }
    }
  }

  pending(currentEpoch: number | null): PendingSigningRecord[] {
    if (currentEpoch !== null && !validSafeInteger(currentEpoch)) throw new SigningQueueError('INVALID_INPUT')
    const pending: PendingSigningRecord[] = []
    for (const loaded of this.records.values()) {
      if (loaded.state === 'poisoned') continue
      const record = this.expirePending(loaded)
      if (record.state !== 'pending') continue
      if (currentEpoch === null) continue
      if (record.challenge_epoch < currentEpoch) {
        this.write({ ...record, state: 'refused', refusal: 'STALE_EPOCH' }, 'replace')
      } else if (record.challenge_epoch === currentEpoch) pending.push(copyRecord(record) as PendingSigningRecord)
    }
    return pending.sort((left, right) => left.created_at.localeCompare(right.created_at) ||
      left.correlation_id.localeCompare(right.correlation_id))
  }

  submitSigned(input: {
    correlationId: string; canonicalSha256: string; signingKeyId: string; challengeEpoch: number
    deadlineUnixMs: number; signatureB64: string; signedByKeyId: string; signedAtEpoch: number
  }): { created: boolean; record: SignedSigningRecord } {
    this.validateBindingInput(input)
    if (!validBase64Bytes(input.signatureB64, 64) || !KEY_ID.test(input.signedByKeyId) ||
        !validSafeInteger(input.signedAtEpoch)) throw new SigningQueueError('INVALID_INPUT')
    const loaded = this.current(input.correlationId)
    if (!loaded) throw new SigningQueueError('CORRELATION_NOT_FOUND')
    this.assertBinding(loaded, input)
    const record = this.expirePending(loaded)
    if (input.signedByKeyId !== record.signing_key_id || input.signedAtEpoch !== record.challenge_epoch) {
      throw new SigningQueueError('CORRELATION_CONFLICT')
    }
    if (record.state === 'signed') {
      if (record.signature_b64 !== input.signatureB64 || record.signed_by_key_id !== input.signedByKeyId ||
          record.signed_at_epoch !== input.signedAtEpoch) throw new SigningQueueError('CORRELATION_CONFLICT')
      return { created: false, record: copyRecord(record) as SignedSigningRecord }
    }
    if (record.state !== 'pending') throw new SigningQueueError('INVALID_STATE_TRANSITION')
    const signed: SignedSigningRecord = { ...record, state: 'signed', signature_b64: input.signatureB64,
      signed_by_key_id: input.signedByKeyId, signed_at_epoch: input.signedAtEpoch }
    this.write(signed, 'replace')
    return { created: true, record: copyRecord(signed) as SignedSigningRecord }
  }

  submitRefused(input: {
    correlationId: string; canonicalSha256: string; signingKeyId: string; challengeEpoch: number
    deadlineUnixMs: number; refusal: SigningRefusal
  }): { created: boolean; record: RefusedSigningRecord } {
    this.validateBindingInput(input)
    if (!REFUSALS.has(input.refusal)) throw new SigningQueueError('INVALID_INPUT')
    if (input.refusal === 'EXPIRED') throw new SigningQueueError('INVALID_INPUT')
    const loaded = this.current(input.correlationId)
    if (!loaded) throw new SigningQueueError('CORRELATION_NOT_FOUND')
    this.assertBinding(loaded, input)
    const record = this.expirePending(loaded)
    if (record.state === 'refused') {
      if (record.refusal !== input.refusal) throw new SigningQueueError('CORRELATION_CONFLICT')
      return { created: false, record: copyRecord(record) as RefusedSigningRecord }
    }
    if (record.state !== 'pending') throw new SigningQueueError('INVALID_STATE_TRANSITION')
    const refused: RefusedSigningRecord = { ...record, state: 'refused', refusal: input.refusal }
    this.write(refused, 'replace')
    return { created: true, record: copyRecord(refused) as RefusedSigningRecord }
  }

  result(input: { correlationId: string; canonicalSha256: string; signingKeyId: string; challengeEpoch: number
    deadlineUnixMs: number }):
    SigningRecord | null {
    this.validateBindingInput(input)
    const loaded = this.current(input.correlationId)
    if (!loaded) throw new SigningQueueError('CORRELATION_NOT_FOUND')
    this.assertBinding(loaded, input)
    const record = this.expirePending(loaded)
    return record.state === 'pending' ? null : copyRecord(record)
  }

  /**
   * The answer for the desktop's pending poll (every 750 ms). A record this process already saw
   * signed, refused or acked can never be pending again, so the poll answers it from memory
   * instead of opening its file on every tick: with ~240 retained records the poll alone cost
   * ~1,600 file operations a second (2026-12-13). Records still pending are read from disk as in
   * result(), and result() itself keeps reading, so a deleted durable row is never masked there.
   * The poll also runs the sweep, so finished records age out after the producer goes quiet.
   */
  pendingResult(input: { correlationId: string; canonicalSha256: string; signingKeyId: string; challengeEpoch: number
    deadlineUnixMs: number }): SigningRecord | null {
    this.validateBindingInput(input)
    this.sweepIfDue()
    const known = this.records.get(input.correlationId)
    if (!known || known.state === 'pending' || known.state === 'poisoned') return this.result(input)
    this.assertBinding(known, input)
    return copyRecord(known)
  }

  ack(input: { correlationId: string; canonicalSha256: string; signingKeyId: string; challengeEpoch: number
    deadlineUnixMs: number }):
    { created: boolean; record: AckedSigningRecord } {
    this.validateBindingInput(input)
    const loaded = this.current(input.correlationId)
    if (!loaded) throw new SigningQueueError('CORRELATION_NOT_FOUND')
    this.assertBinding(loaded, input)
    const record = this.expirePending(loaded)
    if (record.state === 'acked') {
      return { created: false, record: copyRecord(record) as AckedSigningRecord }
    }
    if (record.state !== 'signed' && record.state !== 'refused') {
      throw new SigningQueueError('INVALID_STATE_TRANSITION')
    }
    const acked: AckedSigningRecord = {
      record_version: 1, correlation_id: record.correlation_id, canonical_sha256: record.canonical_sha256,
      owner_app_id: record.owner_app_id, signing_key_id: record.signing_key_id,
      challenge_epoch: record.challenge_epoch, deadline_unix_ms: record.deadline_unix_ms,
      state: 'acked', created_at: record.created_at,
      acked_at: this.now().toISOString(),
    }
    this.write(acked, 'replace')
    return { created: true, record: copyRecord(acked) as AckedSigningRecord }
  }
}
