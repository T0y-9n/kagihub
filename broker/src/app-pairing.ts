// How a local app gets its own broker credential after a person approves it.
//
// The broker's management token goes only to its owner and to the extension bootstrap, never to an app.
// Existing records retain their original credentials. New approvals use a separate
// key and a versioned derivation, independent from the management token.

import { createHmac, randomBytes, randomInt, timingSafeEqual } from 'node:crypto'
import { constants, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs'
import { link, mkdir, open as openFile, unlink, writeFile } from 'node:fs/promises'
import { dpapi } from './windows-dpapi.js'
import { describeFailure } from './failure-line.js'
import { dirname, join, win32 } from 'node:path'
import { homedir } from 'node:os'
import { canonicalAuth } from './challenge-auth.js'
import { BrokerError } from './store.js'
import type { AppIdentity } from './types.js'

/** Lifetime of a pending request: long enough to open the extension and approve, then it goes away. */
const PAIRING_TTL_MS = 5 * 60 * 1000
const DESKTOP_APP_ID = 'key-vault-desktop'
const ADAPTER_HOST_APP_ID = 'code-rei-adapter-host'
const CLI_APP_ID = 'key-vault-cli'
const CLI_ENGINE_NAME = 'key-vault-cli-engine.exe'
const DESKTOP_UPDATE_TTL_MS = 24 * 60 * 60 * 1000
const EXECUTABLE_SHA256 = /^[a-f0-9]{64}$/u
/** How long a final state (approved, denied, expired) is kept, so the app can still read the reason. */
const TERMINAL_RETENTION_MS = 5 * 60 * 1000
/** Overall cap that fits the desktop's approval list. One pending request per executable content. */
const MAX_PENDING_PAIRINGS = 5
const PAIR_REQUEST_WINDOW_MS = 60_000
const MAX_PAIR_REQUESTS_PER_MINUTE = 3
const MAX_TOTAL_PAIR_REQUESTS_PER_MINUTE = MAX_PENDING_PAIRINGS * MAX_PAIR_REQUESTS_PER_MINUTE
const SHARED_INTERPRETERS = /^(?:node(?:js)?|bun|deno|(?:pypy|python|pythonw)(?:\d+(?:\.\d+)*)?|pyw?|powershell(?:_ise)?|pwsh|cmd|[cw]script|mshta|javaw?|sh|bash|dash|zsh|fish|ksh|ruby|perl|php|lua(?:\d+(?:\.\d+)*)?|luajit)$/u

export function isSharedAppInterpreter(path: string): boolean {
  return SHARED_INTERPRETERS.test(win32.basename(path).toLowerCase().replace(/\.exe$/u, ''))
}
/**
 * For this long after the extension reports "locked", status queries answer LOCKED.
 * Longer than the extension's poll interval (once reports stop it falls back to PENDING_LOCAL_APPROVAL).
 */
const LOCKED_FRESHNESS_MS = 20 * 1000

export type PairingState = 'PENDING_LOCAL_APPROVAL' | 'LOCKED' | 'APPROVED' | 'DENIED' | 'EXPIRED'

interface Pairing {
  id: string
  appId: string
  displayName: string
  identity: AppIdentity
  createdAt: number
  expiresAt: number
  state: 'PENDING_LOCAL_APPROVAL' | 'APPROVED' | 'DENIED' | 'EXPIRED'
  lockedReportedAt?: number
  tokenTaken: boolean
  /** Six digits shown by the app and on the approval screen. Absent when the app cannot show them. */
  code?: string
  updateEpoch?: number
  terminalAt?: number
}

/** The ledger on disk. It holds no secret: tokens are derived from it with the separate pairing key. */
export interface PairedAppRecord {
  appId: string
  displayName: string
  binaryPath: string
  binarySha256: string
  pairedAt: number
  /**
   * Incremented on every revocation. It is mixed into token derivation, so old tokens stay invalid for good.
   */
  epoch: number
  revokedAt?: number
  tokenVersion?: 2
  desktopUpdate?: { sha256: string; expiresAt: number; path?: string }
}

/** The shape shown to the extension and PWA. It holds no secrets either. */
export interface PublicPairing {
  pairingId: string
  appId: string
  displayName: string
  binaryPath: string
  binarySha256: string
  createdAt: number
  expiresAt: number
  code?: string
}

export interface PublicPairedApp {
  appId: string
  displayName: string
  binaryPath: string
  binarySha256: string
  pairedAt: number
  revokedAt: number | null
  /**
   * false = the ledger could not be saved to disk. Tells the person a broker restart will need re-approval.
   */
  persisted: boolean
}

function opaqueId(): string {
  return randomBytes(32).toString('base64url')
}

function safeEqual(left: string, right: string): boolean {
  const leftBuffer = Buffer.from(left)
  const rightBuffer = Buffer.from(right)
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer)
}

function ledgerTag(key: Buffer, record: PairedAppRecord): string {
  return createHmac('sha256', key).update(canonicalAuth([
    'pairing-ledger:v2', record.appId, record.displayName, record.binaryPath, record.binarySha256,
    record.pairedAt, record.epoch, record.revokedAt ?? '', record.tokenVersion ?? 1,
    ...(record.desktopUpdate ? ['desktop-update', record.desktopUpdate.sha256, record.desktopUpdate.expiresAt] : []),
    ...(record.desktopUpdate?.path ? ['desktop-update-path', record.desktopUpdate.path] : []),
  ])).digest('base64url')
}

/** Default ledger location. It holds **no secrets**, so directly under the user's home is fine. */
export function defaultPairingStatePath(): string {
  return join(homedir(), '.key-vault-broker', 'paired-apps.json')
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function parseRecord(value: unknown): PairedAppRecord | null {
  if (!isRecord(value)) return null
  const { appId, displayName, binaryPath, binarySha256, pairedAt, epoch, revokedAt, tokenVersion, desktopUpdate } = value
  if (typeof appId !== 'string' || !/^[a-z0-9][a-z0-9-]{0,63}$/u.test(appId)) return null
  if (typeof displayName !== 'string' || displayName.length < 1 || displayName.length > 80) return null
  if (typeof binaryPath !== 'string' || binaryPath.length < 1 || binaryPath.length > 1024) return null
  if (typeof binarySha256 !== 'string' || !/^[a-f0-9]{64}$/u.test(binarySha256)) return null
  if (typeof pairedAt !== 'number' || !Number.isSafeInteger(pairedAt)) return null
  if (typeof epoch !== 'number' || !Number.isSafeInteger(epoch) || epoch < 0) return null
  if (revokedAt !== undefined && revokedAt !== null && (typeof revokedAt !== 'number' || !Number.isSafeInteger(revokedAt))) return null
  if (tokenVersion !== undefined && tokenVersion !== 2) return null
  let update: PairedAppRecord['desktopUpdate']
  if (desktopUpdate !== undefined) {
    if (!isRecord(desktopUpdate) || ![DESKTOP_APP_ID, CLI_APP_ID, ADAPTER_HOST_APP_ID].includes(appId)
      || typeof desktopUpdate.sha256 !== 'string' || !EXECUTABLE_SHA256.test(desktopUpdate.sha256)
      || typeof desktopUpdate.expiresAt !== 'number' || !Number.isSafeInteger(desktopUpdate.expiresAt)) return null
    const path = desktopUpdate.path
    if (appId === CLI_APP_ID
      ? typeof path !== 'string' || path.length > 1024 || win32.basename(path).toLowerCase() !== CLI_ENGINE_NAME
      : path !== undefined) return null
    update = { sha256: desktopUpdate.sha256, expiresAt: desktopUpdate.expiresAt, ...(typeof path === 'string' ? { path } : {}) }
  }
  return { appId, displayName, binaryPath, binarySha256, pairedAt, epoch, ...(update ? { desktopUpdate: update } : {}), ...(tokenVersion === 2 ? { tokenVersion } : {}), ...(typeof revokedAt === 'number' ? { revokedAt } : {}) }
}

export class AppPairingStore {
  private readonly pairings = new Map<string, Pairing>()
  private readonly paired = new Map<string, PairedAppRecord>()
  private readonly legacy = new Map<string, PairedAppRecord>()
  private readonly unverified = new Map<string, { record: PairedAppRecord; tag: string }>()
  private readonly requestTimes: { executable: string; at: number }[] = []
  /** Whether the ledger is being written to disk. A failure to write must not be silent. */
  private persisted = true
  /** The ledger exists but could not be read. Writing now would erase the approvals and revocations in it. */
  private unreadable = false
  private pairingKey?: Buffer
  private keyOperation: Promise<Buffer> | undefined
  private keyFailureReported = false

  constructor(
    private readonly statePath: string | null,
    private readonly now: () => number = Date.now,
  ) {
    this.load()
  }

  // ---------------------------------------------------------------- Ledger I/O

  private load(): void {
    if (!this.statePath) return
    let text: string
    try { text = readFileSync(this.statePath, 'utf8') }
    catch (error) {
      // No file is the normal first start. Any other failure starts with nobody paired and leaves the file alone.
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') { this.unreadable = true; this.persisted = false }
      return
    }
    try {
      const parsed: unknown = JSON.parse(text)
      if (!isRecord(parsed) || (parsed.version !== 1 && parsed.version !== 2) || !Array.isArray(parsed.apps)) return
      for (const item of parsed.apps) {
        const record = parseRecord(item)
        if (!record || !isRecord(item)) continue
        if (item.ledgerTag === undefined) this.legacy.set(record.appId, record)
        else if (parsed.version === 2 && typeof item.ledgerTag === 'string' && /^[A-Za-z0-9_-]{43}$/u.test(item.ledgerTag)) {
          this.unverified.set(record.appId, { record, tag: item.ledgerTag })
        }
      }
    } catch {
      // A corrupt ledger is treated as empty. Having a person re-approve is safer than trusting part of it.
    }
  }

  private save(): void {
    if (!this.statePath) return
    if (this.unreadable) { this.persisted = false; return }
    const key = this.pairingKey
    if (!key) throw new BrokerError('PAIRING_KEY_UNAVAILABLE')
    const apps = [
      ...this.legacy.values(),
      ...[...this.paired.values()].map(record => ({ ...record, ledgerTag: ledgerTag(key, record) })),
    ]
    const payload = JSON.stringify({ version: 2, apps })
    try {
      mkdirSync(dirname(this.statePath), { recursive: true })
      // Write into the same directory, then rename, so a crash never leaves a half-written ledger.
      const temporary = `${this.statePath}.${process.pid}.tmp`
      writeFileSync(temporary, payload, { encoding: 'utf8', mode: 0o600 })
      renameSync(temporary, this.statePath)
      this.persisted = true
    } catch {
      this.persisted = false
    }
  }

  private async readTokenKey(path: string): Promise<Buffer> {
    const flags = process.platform === 'win32' ? 'r' : constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK
    const file = await openFile(path, flags)
    try {
      const info = await file.stat()
      if (!info.isFile() || info.size > 4096 || (process.platform !== 'win32'
        && ((info.mode & 0o077) !== 0 || info.uid !== process.getuid?.()))) throw new Error('PAIRING_KEY_UNAVAILABLE')
      const bytes = await file.readFile()
      const key = process.platform === 'win32' ? await dpapi('unprotect', bytes) : bytes
      if (key.length !== 32) throw new Error('PAIRING_KEY_UNAVAILABLE')
      return key
    } finally {
      await file.close()
    }
  }

  private async ensureTokenKey(create: boolean): Promise<Buffer> {
    if (!this.statePath) return randomBytes(32)
    const path = `${this.statePath}.key`
    try {
      return await this.readTokenKey(path)
    } catch (error) {
      if (!create || (error as NodeJS.ErrnoException).code !== 'ENOENT'
        || this.unreadable || this.unverified.size > 0
        || [...this.paired.values()].some(record => record.tokenVersion === 2)) throw error
    }
    await mkdir(dirname(path), { recursive: true, mode: 0o700 })
    const key = randomBytes(32)
    const sealed = process.platform === 'win32' ? await dpapi('protect', key) : key
    const temporary = `${path}.${opaqueId()}.tmp`
    try {
      await writeFile(temporary, sealed, { flag: 'wx', mode: 0o600, flush: true })
      try {
        await link(temporary, path)
        return key
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
        return await this.readTokenKey(path)
      }
    } finally {
      await unlink(temporary).catch(() => undefined)
    }
  }

  async prepareTokenKey(create: boolean, appId?: string): Promise<void> {
    if (this.pairingKey || (!create && this.unverified.size === 0 && (!appId || this.paired.get(appId)?.tokenVersion !== 2))) return
    this.keyOperation ??= this.ensureTokenKey(create)
    const operation = this.keyOperation
    try {
      const key = await operation
      this.pairingKey = key
      for (const [id, { record, tag }] of this.unverified) {
        if (!safeEqual(tag, ledgerTag(key, record))) continue
        if (record.tokenVersion !== 2) {
          this.legacy.set(id, record)
          continue
        }
        this.paired.set(id, record)
        this.legacy.delete(id)
      }
      this.unverified.clear()
    } catch (error) {
      if (!this.keyFailureReported) {
        this.keyFailureReported = true
        process.stderr.write(`KagiHub pairing key is unavailable: ${describeFailure(error)}\n`)
      }
      if (create) throw new BrokerError('PAIRING_KEY_UNAVAILABLE')
    } finally {
      if (this.keyOperation === operation) this.keyOperation = undefined
    }
  }

  private deriveToken(record: PairedAppRecord): string | null {
    if (record.tokenVersion !== 2 || !this.pairingKey) return null
    return createHmac('sha256', this.pairingKey)
      .update(canonicalAuth([record.tokenVersion, 'app-token', record.appId, record.epoch, record.binarySha256]))
      .digest('base64url')
  }

  tokenFor(appId: string): Buffer | null {
    const record = this.paired.get(appId)
    const token = record && record.revokedAt === undefined ? this.deriveToken(record) : null
    return token ? Buffer.from(token, 'base64url') : null
  }

  // ---------------------------------------------------------------- Creating and querying pending requests

  cleanup(): void {
    const now = this.now()
    for (const [id, pairing] of this.pairings) {
      if (pairing.state === 'PENDING_LOCAL_APPROVAL' && pairing.expiresAt <= now) {
        pairing.state = 'EXPIRED'
        pairing.terminalAt = now
      } else if (pairing.terminalAt !== undefined && pairing.terminalAt <= now - TERMINAL_RETENTION_MS) {
        this.pairings.delete(id)
      }
    }
  }

  /**
   * `identity` must be **the value observed from the connection** (never taken from the body).
   * Where it cannot be observed we never get here: the caller refuses with APP_IDENTITY_UNAVAILABLE.
   */
  identityMatches(appId: string, identity: AppIdentity | null): boolean {
    const record = this.paired.get(appId)
    return !!record && record.revokedAt === undefined && !!identity
      && safeEqual(identity.path, record.binaryPath) && safeEqual(identity.sha256, record.binarySha256)
  }

  hasDedicatedCli(): boolean {
    const record = this.paired.get(CLI_APP_ID)
    return !!record && win32.basename(record.binaryPath).toLowerCase() === CLI_ENGINE_NAME
  }

  reserveDesktopUpdate(identity: AppIdentity, nextSha256: string, cliSha256?: string, adapterSha256?: string): void {
    const record = this.paired.get(DESKTOP_APP_ID)
    if (!record || !this.identityMatches(DESKTOP_APP_ID, identity) || isSharedAppInterpreter(identity.path)
      || [nextSha256, cliSha256, adapterSha256].some(digest => digest !== undefined && !EXECUTABLE_SHA256.test(digest))) {
      throw new BrokerError('APP_IDENTITY_MISMATCH')
    }
    if (!this.statePath) throw new BrokerError('PAIRING_KEY_UNAVAILABLE')
    const expiresAt = this.now() + DESKTOP_UPDATE_TTL_MS
    const changes: [PairedAppRecord, PairedAppRecord][] = []
    if (nextSha256 !== record.binarySha256) {
      changes.push([record, { ...record, desktopUpdate: { sha256: nextSha256, expiresAt } }])
    }
    const cli = this.paired.get(CLI_APP_ID)
    if (cliSha256 && cli && cli.revokedAt === undefined) {
      const directory = win32.join(win32.dirname(record.binaryPath), 'cli')
      const path = win32.join(directory, CLI_ENGINE_NAME)
      const existing = win32.normalize(cli.binaryPath).toLowerCase()
      if ((existing === path.toLowerCase() || existing === win32.join(directory, 'key-vault-cli.exe').toLowerCase())
        && (cli.binarySha256 !== cliSha256 || existing !== path.toLowerCase())) {
        changes.push([cli, { ...cli, desktopUpdate: { sha256: cliSha256, expiresAt, path } }])
      }
    }
    const adapter = this.paired.get(ADAPTER_HOST_APP_ID)
    const adapterPath = win32.join(win32.dirname(record.binaryPath), 'connectors', 'code-rei-adapter-host.exe')
    if (adapterSha256 && adapter && adapter.revokedAt === undefined && adapter.binarySha256 !== adapterSha256
      && win32.normalize(adapter.binaryPath).toLowerCase() === adapterPath.toLowerCase()) {
      changes.push([adapter, { ...adapter, desktopUpdate: { sha256: adapterSha256, expiresAt } }])
    }
    if (changes.length) this.persistUpdate(changes)
  }

  cancelDesktopUpdate(identity: AppIdentity, sha256: string, cliSha256?: string, adapterSha256?: string): void {
    if (!this.identityMatches(DESKTOP_APP_ID, identity)) throw new BrokerError('APP_IDENTITY_MISMATCH')
    const changes: [PairedAppRecord, PairedAppRecord][] = []
    for (const [id, digest] of [[DESKTOP_APP_ID, sha256], [CLI_APP_ID, cliSha256], [ADAPTER_HOST_APP_ID, adapterSha256]] as const) {
      const record = this.paired.get(id)
      if (!digest || !record || record.desktopUpdate?.sha256 !== digest) continue
      const updated = { ...record }
      delete updated.desktopUpdate
      changes.push([record, updated])
    }
    if (changes.length) this.persistUpdate(changes)
  }

  private persistUpdate(changes: [PairedAppRecord, PairedAppRecord][]): void {
    for (const [, next] of changes) this.paired.set(next.appId, next)
    this.save()
    if (!this.persisted) {
      for (const [previous] of changes) this.paired.set(previous.appId, previous)
      throw new BrokerError('PAIRING_KEY_UNAVAILABLE')
    }
  }

  private matchesDesktopUpdate(record: PairedAppRecord, identity: AppIdentity): boolean {
    return record.revokedAt === undefined && record.desktopUpdate !== undefined
      && record.desktopUpdate.expiresAt > this.now()
      && safeEqual(record.desktopUpdate.path ?? record.binaryPath, identity.path)
      && safeEqual(record.desktopUpdate.sha256, identity.sha256)
  }

  /**
   * `managed`: the caller has checked that the executable is the one an installer registered under
   * HKLM ManagedApps. Such a request is approved here without a person (spec 82-84), unless a person
   * revoked the app, which still needs a person.
   */
  request(input: { appId: string; displayName: string; identity: AppIdentity }, options: { managed?: boolean; showsCode?: boolean } = {}): { pairingId: string; state: PairingState; expiresAt: number; code?: string } {
    this.cleanup()
    const now = this.now()
    const digest = input.identity.sha256
    const cutoff = now - PAIR_REQUEST_WINDOW_MS
    while (this.requestTimes[0] && this.requestTimes[0].at <= cutoff) this.requestTimes.shift()
    if (this.requestTimes.length >= MAX_TOTAL_PAIR_REQUESTS_PER_MINUTE
      || this.requestTimes.filter(item => item.executable === digest).length >= MAX_PAIR_REQUESTS_PER_MINUTE
      || [...this.pairings.values()].some(item => item.state === 'DENIED'
        && item.identity.sha256 === digest && (item.terminalAt ?? 0) > cutoff)) throw new BrokerError('RATE_LIMITED')
    this.requestTimes.push({ executable: digest, at: now })
    const registered = this.paired.get(input.appId)
    // The executable digest of a shared interpreter does not identify the script it is running.
    const resumesExisting = registered !== undefined
      && !isSharedAppInterpreter(input.identity.path)
      && registered.revokedAt === undefined
      && safeEqual(registered.displayName, input.displayName)
      && safeEqual(registered.binaryPath, input.identity.path)
      && safeEqual(registered.binarySha256, input.identity.sha256)
    const updatesDesktop = registered !== undefined
      && safeEqual(registered.displayName, input.displayName)
      && this.matchesDesktopUpdate(registered, input.identity)
    if (resumesExisting) {
      const existing = [...this.pairings.values()].find((item) =>
        item.state === 'PENDING_LOCAL_APPROVAL'
        && safeEqual(item.appId, input.appId)
        && safeEqual(item.displayName, input.displayName)
        && safeEqual(item.identity.path, input.identity.path)
        && safeEqual(item.identity.sha256, input.identity.sha256))
      if (existing) {
        existing.state = 'APPROVED'
        existing.terminalAt = now
        delete existing.lockedReportedAt
        return { pairingId: existing.id, state: existing.state, expiresAt: existing.expiresAt }
      }
    }
    const pending = [...this.pairings.values()].filter((item) => item.state === 'PENDING_LOCAL_APPROVAL')
    if (!resumesExisting && !updatesDesktop) {
      const previous = pending.find(item => item.identity.sha256 === digest)
      if (previous) {
        previous.state = 'EXPIRED'
        previous.terminalAt = now
      } else if (pending.length >= MAX_PENDING_PAIRINGS) {
        throw new BrokerError('PAIRING_QUEUE_FULL')
      }
    }
    const pairing: Pairing = {
      id: opaqueId(),
      appId: input.appId,
      displayName: input.displayName,
      identity: { path: input.identity.path, sha256: input.identity.sha256 },
      createdAt: now,
      expiresAt: now + PAIRING_TTL_MS,
      state: resumesExisting || updatesDesktop ? 'APPROVED' : 'PENDING_LOCAL_APPROVAL',
      tokenTaken: false,
      ...(resumesExisting || updatesDesktop ? { terminalAt: now } : {}),
      ...(updatesDesktop ? { updateEpoch: registered.epoch } : {}),
    }
    this.pairings.set(pairing.id, pairing)
    if (options.managed && pairing.state === 'PENDING_LOCAL_APPROVAL' && registered?.revokedAt === undefined) {
      this.report(pairing.id, 'approve')
    }
    if (options.showsCode && pairing.state === 'PENDING_LOCAL_APPROVAL') {
      const waiting = new Set(this.pending().map(item => item.code))
      do pairing.code = randomInt(1_000_000).toString().padStart(6, '0')
      while (waiting.has(pairing.code))
      return { pairingId: pairing.id, state: pairing.state, expiresAt: pairing.expiresAt, code: pairing.code }
    }
    return { pairingId: pairing.id, state: pairing.state, expiresAt: pairing.expiresAt }
  }

  /** Pending requests shown to the person. Read only by the extension (challenge-authenticated route). */
  pending(): PublicPairing[] {
    this.cleanup()
    return [...this.pairings.values()]
      .filter((pairing) => pairing.state === 'PENDING_LOCAL_APPROVAL')
      .sort((left, right) => left.createdAt - right.createdAt)
      .map((pairing) => ({
        pairingId: pairing.id,
        appId: pairing.appId,
        displayName: pairing.displayName,
        binaryPath: pairing.identity.path,
        binarySha256: pairing.identity.sha256,
        createdAt: pairing.createdAt,
        expiresAt: pairing.expiresAt,
        ...(pairing.code === undefined ? {} : { code: pairing.code }),
      }))
  }

  /**
   * Report from the extension.
   * - `locked`: the vault is locked, so no approval screen can be shown. **The request is not killed.**
   *   It only marks the status so the app sees LOCKED; it clears by itself after unlock, when reports stop.
   * - `approve` / `denied`: one action by a person. approve adds the app to the ledger, after which
   *   a token can be derived.
   */
  report(pairingId: string, status: 'approve' | 'denied' | 'locked'): { state: PairingState; persisted: boolean } {
    this.cleanup()
    const pairing = this.pairings.get(pairingId)
    if (!pairing) throw new BrokerError('PAIRING_NOT_FOUND')
    if (pairing.state !== 'PENDING_LOCAL_APPROVAL') throw new BrokerError('INVALID_STATE_TRANSITION')
    if (status === 'locked') {
      pairing.lockedReportedAt = this.now()
      return { state: 'LOCKED', persisted: this.persisted }
    }
    if (status === 'denied') {
      pairing.state = 'DENIED'
      pairing.terminalAt = this.now()
      return { state: 'DENIED', persisted: this.persisted }
    }
    const now = this.now()
    if (!this.pairingKey) {
      if (this.statePath) throw new BrokerError('PAIRING_KEY_UNAVAILABLE')
      this.pairingKey = randomBytes(32)
    }
    const previous = this.paired.get(pairing.appId) ?? this.legacy.get(pairing.appId)
    const epoch = (previous?.epoch ?? 0) + 1
    if (!Number.isSafeInteger(epoch)) throw new BrokerError('INVALID_STATE_TRANSITION')
    this.paired.set(pairing.appId, {
      appId: pairing.appId,
      displayName: pairing.displayName,
      binaryPath: pairing.identity.path,
      binarySha256: pairing.identity.sha256,
      pairedAt: now,
      // Advance the epoch on every re-approval, cutting off anyone still holding the previous token.
      epoch,
      tokenVersion: 2,
    })
    this.legacy.delete(pairing.appId)
    pairing.state = 'APPROVED'
    pairing.terminalAt = now
    this.save()
    return { state: 'APPROVED', persisted: this.persisted }
  }

  /**
   * Where the app checks its status. **Once approved, the token is returned exactly once.**
   *
   * `observed` is the identity of the process asking now. If it differs from the executable that was
   * approved,
   * nothing is handed out (so a process that stole the pairingId gets no token). Where identity cannot be
   * observed, pair-request cannot succeed in the first place, so we never get here.
   */
  /**
   * Reads the state without measuring the executable. It is measured again only when approved (hashing is not
   * done on every request), so http-bridge branches on this first.
   */
  appIdFor(pairingId: string): string | undefined {
    this.cleanup()
    return this.pairings.get(pairingId)?.appId
  }

  peekState(pairingId: string): PairingState {
    this.cleanup()
    const pairing = this.pairings.get(pairingId)
    if (!pairing) throw new BrokerError('PAIRING_NOT_FOUND')
    if (pairing.state !== 'PENDING_LOCAL_APPROVAL') return pairing.state
    return pairing.lockedReportedAt !== undefined && pairing.lockedReportedAt > this.now() - LOCKED_FRESHNESS_MS
      ? 'LOCKED' : 'PENDING_LOCAL_APPROVAL'
  }

  claim(pairingId: string, observed: AppIdentity | null): { state: PairingState; appId?: string; token?: string; expiresAt?: number } {
    this.cleanup()
    const pairing = this.pairings.get(pairingId)
    if (!pairing) throw new BrokerError('PAIRING_NOT_FOUND')
    if (pairing.state === 'PENDING_LOCAL_APPROVAL') {
      const locked = pairing.lockedReportedAt !== undefined && pairing.lockedReportedAt > this.now() - LOCKED_FRESHNESS_MS
      return { state: locked ? 'LOCKED' : 'PENDING_LOCAL_APPROVAL', expiresAt: pairing.expiresAt }
    }
    if (pairing.state === 'DENIED') return { state: 'DENIED' }
    if (pairing.state === 'EXPIRED') return { state: 'EXPIRED' }
    // APPROVED only from here on.
    if (pairing.tokenTaken) throw new BrokerError('TOKEN_ALREADY_TAKEN')
    if (!observed || !safeEqual(observed.sha256, pairing.identity.sha256) || !safeEqual(observed.path, pairing.identity.path)) {
      throw new BrokerError('APP_IDENTITY_MISMATCH')
    }
    let record = this.paired.get(pairing.appId)
    if (!record || record.revokedAt !== undefined) throw new BrokerError('APP_NOT_PAIRED')
    if (pairing.updateEpoch !== undefined) {
      if (record.epoch !== pairing.updateEpoch || !this.matchesDesktopUpdate(record, observed)) {
        throw new BrokerError('APP_IDENTITY_MISMATCH')
      }
      const updated = { ...record, binaryPath: observed.path, binarySha256: observed.sha256, epoch: record.epoch + 1 }
      delete updated.desktopUpdate
      this.persistUpdate([[record, updated]])
      record = updated
    }
    if (!safeEqual(record.binarySha256, pairing.identity.sha256) || !safeEqual(record.binaryPath, pairing.identity.path)) {
      throw new BrokerError('APP_IDENTITY_MISMATCH')
    }
    const token = this.deriveToken(record)
    if (!token) throw new BrokerError('PAIRING_KEY_UNAVAILABLE')
    pairing.tokenTaken = true
    return { state: 'APPROVED', appId: record.appId, token }
  }

  // ---------------------------------------------------------------- Listing and revoking ledger entries

  /** List for the PWA's screen of handoffs to apps. Revoked entries are kept as tombstones. */
  pairedApps(): PublicPairedApp[] {
    return [...this.paired.values()]
      .sort((left, right) => left.pairedAt - right.pairedAt)
      .map((record) => ({
        appId: record.appId,
        displayName: record.displayName,
        binaryPath: record.binaryPath,
        binarySha256: record.binarySha256,
        pairedAt: record.pairedAt,
        revokedAt: record.revokedAt ?? null,
        persisted: this.persisted,
      }))
  }

  /** Revoke. The epoch advances, so tokens already handed out stop matching at that moment. */
  revoke(appId: string): { appId: string; revokedAt: number } {
    const record = this.paired.get(appId)
    if (!record) throw new BrokerError('APP_NOT_PAIRED')
    if (record.revokedAt !== undefined) {
      // A revocation that never reached the disk may be sent again; a saved one is finished.
      if (this.persisted) throw new BrokerError('APP_NOT_PAIRED')
      this.saveRevocation()
      return { appId, revokedAt: record.revokedAt }
    }
    const revokedAt = this.now()
    this.paired.set(appId, { ...record, epoch: record.epoch + 1, revokedAt })
    // Also close pending requests that have not collected a revoked token yet: no token may come out
    // afterwards.
    for (const pairing of this.pairings.values()) {
      if (pairing.appId === appId && pairing.state === 'APPROVED' && !pairing.tokenTaken) pairing.tokenTaken = true
    }
    this.saveRevocation()
    return { appId, revokedAt }
  }

  /** The app is already refused in memory. An unsaved revocation would come back at the next start, so it is an error. */
  private saveRevocation(): void {
    this.save()
    if (!this.persisted) throw new BrokerError('PAIRING_KEY_UNAVAILABLE')
  }
}
