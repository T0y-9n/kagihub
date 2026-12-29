#!/usr/bin/env node
// Native Messaging host `link.ryuko.keyvault.fill`. Values never go to stdout as JSON fields.
import { createECDH, randomUUID } from 'node:crypto'
import { spawn } from 'node:child_process'
import { link, mkdir, readFile, rename, unlink, writeFile } from 'node:fs/promises'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  generateFillKeyPair, openUseOnlyCapsule, openUseOnlyCatalog,
  type FillKeyPair, type UseOnlyCapsuleFields, type UseOnlyCatalogEnvelope,
} from './fill-crypto.js'
import { refuseUnverifiedTyping } from './fill-inject.js'
import {
  FillOperationTable, FillProtocolError, parseCredentialUseRequest, receiptWithoutSecrets,
  type FillResultCode,
} from './fill-operation.js'
import { decideStandardLogin, type StandardLoginProbe } from './fill-standard-login.js'
import { dpapi } from './windows-dpapi.js'

export const FILL_HOST_NAME = 'link.ryuko.keyvault.fill'
export const OFFICIAL_EXTENSION_ID = 'ldpehloghmdpjckjofcmliembdjnhmkb'

export interface FillSessionFile {
  schema_version: 1
  device_id: string
  user_id: string
  sync_base_url: string
  device_token: string
  expires_at: string
}

export interface NativeFillMessage {
  type: string
  [key: string]: unknown
}

export interface FillHostDeps {
  now: () => number
  readSession: () => Promise<FillSessionFile | null>
  loadFillKey: () => Promise<FillKeyPair>
  lookupStatus: (session: FillSessionFile, shareId: string, entryRef: string) => Promise<{
    result_code: FillResultCode
    share_id: string
    allowed_origins: string[]
    catalog_share_id?: string
    revision?: number
  }>
  lookupCapsule: (session: FillSessionFile, shareId: string, entryRef: string) => Promise<UseOnlyCapsuleFields | null>
  lookupShareForEntry: (session: FillSessionFile, entryRef: string) => Promise<{ share_id: string; allowed_origins: string[]; revision?: number } | null>
  inject: (value: string) => Promise<void>
  passkeyRequest?: (message: NativeFillMessage) => Promise<Record<string, unknown>>
  vaultSessionRequest?: (message: NativeFillMessage) => Promise<Record<string, unknown>>
  passwordCaptureRequest?: (message: NativeFillMessage) => Promise<Record<string, unknown>>
  vaultSessionState?: () => Promise<Record<string, unknown>>
  /** Runs key-vault-desktop.exe --my-number-card with one request line (myNumberCardRequestLine). */
  myNumberCard?: (requestLine: string) => Promise<Record<string, unknown>>
  log: (line: string) => void
}

const SECRET_KEYS = new Set([
  'password', 'username', 'totp', 'ciphertext', 'value', 'kvkey', 'vault_password', 'private_key',
])

export function fillHostHome(home = homedir()): string {
  return join(home, 'AppData', 'Roaming', 'Key Vault')
}

export function fillSessionPath(home = homedir()): string {
  return join(fillHostHome(home), 'use-only-fill-session.json')
}

export function fillKeyPath(home = homedir()): string {
  return join(fillHostHome(home), 'device-fill-key.json')
}

export function nativeHostManifest(hostPath: string): Record<string, unknown> {
  return {
    name: FILL_HOST_NAME,
    description: 'Key Vault use_only fill',
    path: hostPath,
    type: 'stdio',
    allowed_origins: [`chrome-extension://${OFFICIAL_EXTENSION_ID}/`],
  }
}

export function encodeNativeMessage(message: unknown): Buffer {
  const json = Buffer.from(JSON.stringify(message), 'utf8')
  const header = Buffer.alloc(4)
  header.writeUInt32LE(json.length, 0)
  return Buffer.concat([header, json])
}

export function decodeNativeMessages(buffer: Buffer): { messages: unknown[]; rest: Buffer } {
  const messages: unknown[] = []
  let offset = 0
  while (offset + 4 <= buffer.length) {
    const size = buffer.readUInt32LE(offset)
    if (size > 1024 * 1024) throw new FillProtocolError('INVALID_REQUEST')
    if (offset + 4 + size > buffer.length) break
    const json = buffer.subarray(offset + 4, offset + 4 + size).toString('utf8')
    messages.push(JSON.parse(json))
    offset += 4 + size
  }
  return { messages, rest: buffer.subarray(offset) }
}

function assertNoSecretKeys(value: unknown): void {
  if (!value || typeof value !== 'object') return
  for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
    if (SECRET_KEYS.has(key.toLowerCase()) || key.toLowerCase().includes('password') || key.toLowerCase().includes('kvkey')) {
      throw new FillProtocolError('INVALID_REQUEST')
    }
    assertNoSecretKeys(child)
  }
}

const CAPTURE_ENVELOPE_FIELDS: Readonly<Record<string, 'string' | 'number'>> = {
  version: 'number', id: 'string', sessionId: 'string', expiresAt: 'number', origin: 'string', tabId: 'number',
  documentId: 'string', ephemeralPublicKey: 'string', iv: 'string', ciphertext: 'string',
}

/**
 * The envelope has to carry `ciphertext`, which assertNoSecretKeys refuses, so this message is held to its exact
 * shape instead: no other field, inside or outside the envelope, can bring a clear value to the disk.
 */
function assertPasswordCaptureShape(message: NativeFillMessage): void {
  const capsule = message.capsule
  if (Object.keys(message).sort().join(',') !== 'capsule,expires_at_ms,type' || typeof message.expires_at_ms !== 'number'
    || !capsule || typeof capsule !== 'object' || Array.isArray(capsule)) throw new FillProtocolError('INVALID_REQUEST')
  const fields = Object.entries(capsule as Record<string, unknown>)
  if (fields.length !== Object.keys(CAPTURE_ENVELOPE_FIELDS).length
    || fields.some(([key, value]) => !Object.hasOwn(CAPTURE_ENVELOPE_FIELDS, key) || typeof value !== CAPTURE_ENVELOPE_FIELDS[key])) {
    throw new FillProtocolError('INVALID_REQUEST')
  }
}

const BASE64URL = /^[A-Za-z0-9_-]+$/u
const MAX_CARD_MESSAGE_CHARS = 700

/**
 * The web vault's My Number card request, relayed by the extension. Only a certificate read or a Key Vault challenge
 * with the card's 4-digit PIN goes on; the executable also refuses any message that is not a Key Vault challenge.
 */
export function myNumberCardRequestLine(message: NativeFillMessage): string {
  const keys = Object.keys(message).sort().join(',')
  if (message.type === 'my_number_card.certificate' && keys === 'type') return JSON.stringify({ type: 'certificate' })
  if (message.type === 'my_number_card.device' && keys === 'request,type'
    && message.request && typeof message.request === 'object' && !Array.isArray(message.request)) {
    const line = JSON.stringify({ type: 'device', request: message.request })
    if (Buffer.byteLength(line, 'utf8') <= 8192) return line
  }
  if (message.type === 'my_number_card.sign' && keys === 'message,pin,type'
    && typeof message.message === 'string' && message.message.length <= MAX_CARD_MESSAGE_CHARS && BASE64URL.test(message.message)
    && typeof message.pin === 'string' && /^[0-9]{4}$/u.test(message.pin)) {
    return JSON.stringify({ type: 'sign', message: message.message, pin: message.pin })
  }
  throw new FillProtocolError('INVALID_REQUEST')
}

/** The executable's one answer line, passed on only in the shapes it promises. */
export function myNumberCardAnswer(stdout: string): Record<string, unknown> {
  const broken = { ok: false, error: 'CARD_ERROR:HOST' }
  let answer: unknown
  try { answer = JSON.parse(stdout) } catch { return broken }
  if (!answer || typeof answer !== 'object' || Array.isArray(answer)) return broken
  const value = answer as Record<string, unknown>
  if (value.ok === false) {
    return typeof value.error === 'string' && /^[A-Z_]{2,20}(:[A-Za-z0-9_]{1,12})?$/u.test(value.error) ? { ok: false, error: value.error } : broken
  }
  if (value.ok === true && typeof value.available === 'boolean') return { ok: true, available: value.available }
  if (value.ok === true && typeof value.userKey === 'string' && value.userKey.length === 43 && BASE64URL.test(value.userKey)) {
    return { ok: true, userKey: value.userKey }
  }
  if (value.ok === true && value.wrapped && typeof value.wrapped === 'object' && !Array.isArray(value.wrapped)) {
    const { deviceSecret, iv, wrappedKey } = value.wrapped as Record<string, unknown>
    if (typeof deviceSecret === 'string' && deviceSecret.length <= 4096 && /^[A-Za-z0-9+/]+={0,2}$/u.test(deviceSecret)
      && typeof iv === 'string' && iv.length === 16 && BASE64URL.test(iv)
      && typeof wrappedKey === 'string' && wrappedKey.length === 64 && BASE64URL.test(wrappedKey)) {
      return { ok: true, wrapped: { deviceSecret, iv, wrappedKey } }
    }
  }
  if (value.ok !== true || typeof value.certificate !== 'string' || !BASE64URL.test(value.certificate)) return broken
  if (value.signature === undefined) return { ok: true, certificate: value.certificate }
  return typeof value.signature === 'string' && BASE64URL.test(value.signature)
    ? { ok: true, signature: value.signature, certificate: value.certificate }
    : broken
}

/** key-vault-desktop.exe sets KEY_VAULT_DESKTOP_EXE when it starts this host (native_fill_host.rs run_bundled_host). */
async function relayMyNumberCard(requestLine: string): Promise<Record<string, unknown>> {
  const executable = process.env.KEY_VAULT_DESKTOP_EXE
  if (process.platform !== 'win32' || !executable) return { ok: false, error: 'UNSUPPORTED' }
  return await new Promise<Record<string, unknown>>((resolve) => {
    const child = spawn(executable, ['--my-number-card'], { stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true })
    const chunks: Buffer[] = []
    let length = 0
    // The PIN prompt is in the web page, so the card itself answers within seconds; a stuck reader must not hold the host.
    const timer = setTimeout(() => child.kill(), 60_000)
    child.stdout.on('data', (chunk: Buffer) => {
      length += chunk.length
      if (length <= 64 * 1024) chunks.push(chunk)
      else child.kill()
    })
    child.once('error', () => { clearTimeout(timer); resolve({ ok: false, error: 'UNSUPPORTED' }) })
    child.once('close', () => { clearTimeout(timer); resolve(myNumberCardAnswer(Buffer.concat(chunks).toString('utf8'))) })
    child.stdin.end(requestLine)
  })
}

export class UseOnlyFillHost {
  private readonly table = new FillOperationTable()
  private decrypted: {
    operationKey: string
    revision: number
    fields: Array<{ purpose: 'username' | 'password' | 'totp'; value: string }>
  } | null = null

  constructor(private readonly deps: FillHostDeps) {}

  async handle(raw: unknown): Promise<Record<string, unknown>> {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new FillProtocolError('INVALID_REQUEST')
    const message = raw as NativeFillMessage
    if (message.type === 'open_use_only_catalog') return this.openCatalog(message.rows)
    if (message.type === 'vault.password_capture') {
      assertPasswordCaptureShape(message)
      return this.deps.passwordCaptureRequest?.(message) ?? { status: 'locked' }
    }
    assertNoSecretKeys(raw)
    if (message.type === 'passkey.create' || message.type === 'passkey.get') {
      return this.deps.passkeyRequest?.(message) ?? { status: 'fallback' }
    }
    if (message.type === 'vault.session_request') {
      return this.deps.vaultSessionRequest?.(message) ?? { status: 'locked' }
    }
    if (message.type === 'vault.session_state') {
      if (Object.keys(message).length !== 1) throw new FillProtocolError('INVALID_REQUEST')
      return this.deps.vaultSessionState?.() ?? { status: 'locked' }
    }
    if (message.type === 'credential.read') {
      return { applied: false, result_code: 'ACCESS_MODE_FORBIDS_READ' }
    }
    if (message.type === 'credential.use') return this.use(message)
    if (message.type === 'standard_login_probe') return this.probe(message)
    if (message.type === 'focus_confirmed') return this.focusConfirmed(message)
    if (message.type === 'complete_confirmed') return this.completeConfirmed(message)
    if (message.type === 'operation_failed') return this.operationFailed(message)
    if (message.type === 'fill_key_public') return this.publicFillKey()
    if (message.type === 'my_number_card.certificate' || message.type === 'my_number_card.sign' || message.type === 'my_number_card.device') {
      const line = myNumberCardRequestLine(message)
      return this.deps.myNumberCard ? await this.deps.myNumberCard(line) : { ok: false, error: 'UNSUPPORTED' }
    }
    throw new FillProtocolError('INVALID_REQUEST')
  }

  private async publicFillKey(): Promise<Record<string, unknown>> {
    const key = await this.deps.loadFillKey()
    try {
      return {
        device_fill_key_id: key.deviceFillKeyId,
        algorithm: 'ECDH-P256',
        public_key_base64url: key.publicKeyUncompressed.toString('base64url'),
      }
    } finally {
      key.privateKey.fill(0)
    }
  }

  private async openCatalog(rows: unknown): Promise<Record<string, unknown>> {
    if (!Array.isArray(rows) || rows.length > 20) throw new FillProtocolError('INVALID_REQUEST')
    const session = await this.deps.readSession()
    if (!session || Date.parse(session.expires_at) <= this.deps.now()) return { rows: [] }
    const key = await this.deps.loadFillKey()
    try {
      return {
        rows: rows.map((row: { envelope?: UseOnlyCatalogEnvelope; context?: UseOnlyCatalogEnvelope } | null) => {
          if (!row?.envelope || row.context?.recipient_device_id !== session.device_id ||
            row.context.device_fill_key_id !== key.deviceFillKeyId) return null
          try { return openUseOnlyCatalog(row.envelope, key.privateKey, row.context) }
          catch { return null }
        }),
      }
    } finally {
      key.privateKey.fill(0)
    }
  }

  private async use(message: NativeFillMessage): Promise<Record<string, unknown>> {
    const request = parseCredentialUseRequest(message)
    const replay = this.table.replay(request, this.deps.now())
    if (replay) {
      return {
        applied: replay.phase === 'COMPLETED',
        result_code: replay.receipt.result_code,
        phase: replay.phase,
        replayed: true,
        ...this.result(request.operation_key),
      }
    }
    const operation = this.table.issue(request, this.deps.now())
    const session = await this.deps.readSession()
    if (!session || Date.parse(session.expires_at) <= this.deps.now()) {
      this.table.fail(request.operation_key, 'LOCKED', this.deps.now())
      return { applied: false, result_code: 'LOCKED', ...this.result(request.operation_key) }
    }
    const mapped = await this.deps.lookupShareForEntry(session, request.entry_ref)
    if (!mapped) {
      this.table.bindAuthority(request.operation_key, null, session.device_id)
      this.table.fail(request.operation_key, 'SHARE_REVOKED', this.deps.now())
      return { applied: false, result_code: 'SHARE_REVOKED', ...this.result(request.operation_key) }
    }
    this.table.bindAuthority(request.operation_key, mapped.share_id, session.device_id)
    if (!mapped.allowed_origins.includes(request.top_frame_origin)) {
      this.table.fail(request.operation_key, 'ORIGIN_MISMATCH', this.deps.now())
      return { applied: false, result_code: 'ORIGIN_MISMATCH', ...this.result(request.operation_key) }
    }
    const status = await this.deps.lookupStatus(session, mapped.share_id, request.entry_ref)
    if (status.result_code !== 'OK') {
      this.table.fail(request.operation_key, status.result_code, this.deps.now())
      return { applied: false, result_code: status.result_code }
    }
    if (mapped.revision !== undefined && mapped.revision !== status.revision) {
      this.table.fail(request.operation_key, 'CAPSULE_NOT_READY', this.deps.now())
      return { applied: false, result_code: 'CAPSULE_NOT_READY' }
    }
    const capsule = await this.deps.lookupCapsule(session, mapped.share_id, request.entry_ref)
    if (!capsule) {
      this.table.fail(operation.request.operation_key, 'CAPSULE_NOT_READY', this.deps.now())
      return { applied: false, result_code: 'CAPSULE_NOT_READY', ...this.result(operation.request.operation_key) }
    }
    const key = await this.deps.loadFillKey()
    if (capsule.share_id !== mapped.share_id || capsule.entry_ref !== request.entry_ref ||
      capsule.recipient_device_id !== session.device_id || capsule.device_fill_key_id !== key.deviceFillKeyId ||
      status.revision === undefined || capsule.capsule_revision !== status.revision) {
      key.privateKey.fill(0)
      this.table.fail(operation.request.operation_key, 'CAPSULE_NOT_READY', this.deps.now())
      return { applied: false, result_code: 'CAPSULE_NOT_READY', ...this.result(operation.request.operation_key) }
    }
    let plain
    try {
      plain = openUseOnlyCapsule(capsule, key.privateKey, mapped.allowed_origins)
    } catch {
      this.table.fail(operation.request.operation_key, 'CAPSULE_NOT_READY', this.deps.now())
      return { applied: false, result_code: 'CAPSULE_NOT_READY', ...this.result(operation.request.operation_key) }
    } finally {
      key.privateKey.fill(0)
    }
    this.wipePrevious()
    // The desktop fill host only types login fields; card fields from the
    // capsule are never held here.
    const loginFields: Array<{ purpose: 'username' | 'password' | 'totp'; value: string }> = []
    for (const field of plain.fields) {
      if (field.purpose === 'username' || field.purpose === 'password' || field.purpose === 'totp') {
        loginFields.push({ purpose: field.purpose, value: field.value })
      }
    }
    this.decrypted = { operationKey: request.operation_key, revision: status.revision, fields: loginFields }
    return {
      applied: false,
      result_code: null,
      phase: operation.phase,
      operation_id: request.operation_key,
      macro_id: plain.macro_id,
      ...this.result(request.operation_key),
    }
  }

  private probe(message: NativeFillMessage): Record<string, unknown> {
    const operationId = message.operation_id
    if (typeof operationId !== 'string') throw new FillProtocolError('INVALID_REQUEST')
    const operation = this.table.get(operationId, this.deps.now())
    if (!operation) throw new FillProtocolError('CONFLICT')
    const probe = message.probe as StandardLoginProbe
    if (!probe || typeof probe !== 'object') throw new FillProtocolError('INVALID_REQUEST')
    const decision = decideStandardLogin(probe)
    if (decision.kind === 'MACRO_REQUIRED') {
      this.table.fail(operationId, 'MACRO_REQUIRED', this.deps.now())
      this.wipePrevious()
      return { applied: false, result_code: 'MACRO_REQUIRED', ...this.result(operationId) }
    }
    return { applied: false, result_code: null, phase: operation.phase, decision: 'STANDARD_LOGIN', ...this.result(operationId) }
  }

  private async focusConfirmed(message: NativeFillMessage): Promise<Record<string, unknown>> {
    const operationId = message.operation_id
    const purpose = message.purpose
    if (typeof operationId !== 'string' || (purpose !== 'username' && purpose !== 'password' && purpose !== 'totp' && purpose !== 'submit')) {
      throw new FillProtocolError('INVALID_REQUEST')
    }
    const operation = this.table.get(operationId, this.deps.now())
    if (!operation || !this.decrypted || this.decrypted.operationKey !== operationId) {
      throw new FillProtocolError('CONFLICT')
    }
    if (operation.request.tab_id !== Number(message.tab_id) || message.frame_id !== 0 ||
      typeof message.document_id !== 'string' || message.document_id.length === 0 ||
      message.top_frame_origin !== operation.request.top_frame_origin) {
      this.table.fail(operationId, 'TAB_CHANGED', this.deps.now())
      this.wipePrevious()
      return { applied: false, result_code: 'TAB_CHANGED', ...this.result(operationId) }
    }
    const session = await this.deps.readSession()
    if (!session || Date.parse(session.expires_at) <= this.deps.now() || session.device_id !== operation.receipt.recipient_device_id) {
      this.table.fail(operationId, 'LOCKED', this.deps.now())
      this.wipePrevious()
      return { applied: false, result_code: 'LOCKED', ...this.result(operationId) }
    }
    const status = await this.deps.lookupStatus(session, String(operation.receipt.share_id), operation.request.entry_ref)
    if (status.result_code !== 'OK') {
      this.table.fail(operationId, status.result_code, this.deps.now())
      this.wipePrevious()
      return { applied: false, result_code: status.result_code, ...this.result(operationId) }
    }
    if (status.revision !== this.decrypted.revision) {
      this.table.fail(operationId, 'CAPSULE_NOT_READY', this.deps.now())
      this.wipePrevious()
      return { applied: false, result_code: 'CAPSULE_NOT_READY', ...this.result(operationId) }
    }
    if (operation.phase === 'ISSUED') this.table.advance(operationId, 'FOCUS_CONFIRMED', this.deps.now())
    if (purpose === 'submit') {
      if (operation.phase === 'FOCUS_CONFIRMED') this.table.advance(operationId, 'INJECTING', this.deps.now())
      return { applied: false, result_code: null, phase: 'INJECTING', ...this.result(operationId) }
    }
    const field = this.decrypted.fields.find((item) => item.purpose === purpose)
    if (!field) {
      this.table.fail(operationId, 'FIELD_NOT_FOUND', this.deps.now())
      this.wipePrevious()
      return { applied: false, result_code: 'FIELD_NOT_FOUND', ...this.result(operationId) }
    }
    if (operation.phase === 'FOCUS_CONFIRMED') this.table.advance(operationId, 'INJECTING', this.deps.now())
    try {
      await this.deps.inject(field.value)
    } catch {
      this.table.fail(operationId, 'HOST_UNAVAILABLE', this.deps.now())
      this.wipePrevious()
      return { applied: false, result_code: 'HOST_UNAVAILABLE', ...this.result(operationId) }
    }
    return { applied: false, result_code: null, phase: 'INJECTING', ...this.result(operationId) }
  }

  private completeConfirmed(message: NativeFillMessage): Record<string, unknown> {
    const operationId = message.operation_id
    if (typeof operationId !== 'string') throw new FillProtocolError('INVALID_REQUEST')
    const operation = this.table.get(operationId, this.deps.now())
    if (!operation || operation.phase !== 'INJECTING') throw new FillProtocolError('CONFLICT')
    this.wipePrevious()
    this.table.advance(operationId, 'COMPLETED', this.deps.now(), 'OK')
    return { applied: true, result_code: 'OK', ...this.result(operationId) }
  }

  private operationFailed(message: NativeFillMessage): Record<string, unknown> {
    const operationId = message.operation_id
    const code = message.result_code
    if (typeof operationId !== 'string' || typeof code !== 'string') throw new FillProtocolError('INVALID_REQUEST')
    const allowed: FillResultCode[] = ['LOCKED', 'SHARE_REVOKED', 'DEVICE_NOT_REGISTERED', 'DEVICE_REVOKED', 'CAPSULE_NOT_READY', 'ORIGIN_MISMATCH', 'TAB_CHANGED', 'MACRO_REQUIRED', 'FIELD_NOT_FOUND', 'HOST_UNAVAILABLE', 'NETWORK_REQUIRED', 'EXPIRED', 'CONFLICT']
    if (!allowed.includes(code as FillResultCode)) throw new FillProtocolError('INVALID_REQUEST')
    const operation = this.table.get(operationId, this.deps.now())
    if (!operation) throw new FillProtocolError('CONFLICT')
    if (operation.phase !== 'FAILED' && operation.phase !== 'EXPIRED') this.table.fail(operationId, code as FillResultCode, this.deps.now())
    this.wipePrevious()
    return { applied: false, result_code: code, ...this.result(operationId) }
  }

  private result(operationKey: string): Record<string, unknown> {
    const operation = this.table.get(operationKey, this.deps.now())
    if (!operation) return {}
    const receipt = receiptWithoutSecrets(operation.receipt)
    return {
      operation_id: receipt.operation_id,
      started_at: receipt.started_at,
      completed_at: receipt.completed_at,
      receipt,
    }
  }

  private wipePrevious(): void {
    if (!this.decrypted) return
    for (const field of this.decrypted.fields) {
      field.value = ''
    }
    this.decrypted = null
  }
}

/** Writes a whole file beside `path`, so a stop halfway never leaves a cut file under the real name. */
async function writeBeside(path: string, value: unknown): Promise<string> {
  await mkdir(dirname(path), { recursive: true })
  const temporary = `${path}.${randomUUID()}.tmp`
  try {
    await writeFile(temporary, `${JSON.stringify(value)}\n`, { encoding: 'utf8', mode: 0o600, flag: 'wx', flush: true })
  } catch (error) {
    await unlink(temporary).catch(() => undefined)
    throw error
  }
  return temporary
}

async function replaceFile(path: string, value: unknown): Promise<void> {
  const temporary = await writeBeside(path, value)
  try { await rename(temporary, path) } catch (error) {
    await unlink(temporary).catch(() => undefined)
    throw error
  }
}

/** False when another process put the file there first; the caller must then use that one. */
async function createFile(path: string, value: unknown): Promise<boolean> {
  const temporary = await writeBeside(path, value)
  try {
    await link(temporary, path)
    return true
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error
    return false
  } finally {
    await unlink(temporary).catch(() => undefined)
  }
}

export async function loadOrCreateFillKey(home = homedir()): Promise<FillKeyPair> {
  const path = fillKeyPath(home)
  let text: string
  try {
    text = await readFile(path, 'utf8')
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
    const created = generateFillKeyPair(randomUUID())
    const protectedPrivateKey = await dpapi('protect', created.privateKey)
    // The extension starts one host per call, so two hosts can both find no key.
    const kept = await createFile(path, {
      device_fill_key_id: created.deviceFillKeyId,
      protected_private_key: protectedPrivateKey.toString('base64'),
      public_key_base64url: created.publicKeyUncompressed.toString('base64url'),
    })
    if (kept) return created
    created.privateKey.fill(0)
    text = await readFile(path, 'utf8')
  }
  const raw = JSON.parse(text) as {
    device_fill_key_id?: unknown
    protected_private_key?: unknown
    private_key_base64url?: unknown
    public_key_base64url?: unknown
  }
  if (typeof raw.device_fill_key_id !== 'string' || typeof raw.public_key_base64url !== 'string') {
    throw new Error('INVALID_FILL_KEY')
  }
  const publicKeyUncompressed = Buffer.from(raw.public_key_base64url, 'base64url')
  let privateKey: Buffer
  let migrateLegacy = false
  if (typeof raw.protected_private_key === 'string') {
    privateKey = await dpapi('unprotect', Buffer.from(raw.protected_private_key, 'base64'))
  } else if (typeof raw.private_key_base64url === 'string') {
    privateKey = Buffer.from(raw.private_key_base64url, 'base64url')
    migrateLegacy = true
  } else {
    throw new Error('INVALID_FILL_KEY')
  }
  if (privateKey.length !== 32 || publicKeyUncompressed.length !== 65 || publicKeyUncompressed[0] !== 0x04) {
    privateKey.fill(0)
    throw new Error('INVALID_FILL_KEY')
  }
  const verifier = createECDH('prime256v1')
  try {
    verifier.setPrivateKey(privateKey)
    if (!verifier.getPublicKey(null, 'uncompressed').equals(publicKeyUncompressed)) throw new Error('INVALID_FILL_KEY')
  } catch {
    privateKey.fill(0)
    throw new Error('INVALID_FILL_KEY')
  }
  if (migrateLegacy) {
    const protectedPrivateKey = await dpapi('protect', privateKey)
    await replaceFile(path, {
      device_fill_key_id: raw.device_fill_key_id,
      protected_private_key: protectedPrivateKey.toString('base64'),
      public_key_base64url: raw.public_key_base64url,
    })
  }
  return { deviceFillKeyId: raw.device_fill_key_id, privateKey, publicKeyUncompressed }
}

export async function readFillSession(home = homedir()): Promise<FillSessionFile | null> {
  try {
    const stored = JSON.parse(await readFile(fillSessionPath(home), 'utf8')) as Omit<FillSessionFile, 'device_token'> & { device_token_sealed: string }
    const parsed: FillSessionFile = { ...stored, device_token: (await dpapi('unprotect', Buffer.from(stored.device_token_sealed, 'base64'))).toString('utf8') }
    if (parsed.schema_version !== 1) return null
    return parsed
  } catch {
    return null
  }
}

export async function writeFillSessionFile(session: FillSessionFile, home = homedir()): Promise<void> {
  const path = fillSessionPath(home)
  const sealed = await dpapi('protect', Buffer.from(session.device_token, 'utf8'))
  await replaceFile(path, {
    schema_version: 1,
    device_id: session.device_id,
    user_id: session.user_id,
    sync_base_url: session.sync_base_url,
    device_token_sealed: sealed.toString('base64'),
    expires_at: session.expires_at,
  })
}

export async function clearFillSessionFile(home = homedir()): Promise<void> {
  try {
    await unlink(fillSessionPath(home))
  } catch {
    /* already absent */
  }
}

export function passkeyHeartbeatPath(home = homedir()): string {
  return join(fillHostHome(home), 'passkey-unlocked.json')
}

export function passkeyRequestDirectory(home = homedir()): string {
  return join(fillHostHome(home), 'passkey-requests')
}

export function passkeyResponseDirectory(home = homedir()): string {
  return join(fillHostHome(home), 'passkey-responses')
}

export function vaultSessionRequestDirectory(home = homedir()): string {
  return join(fillHostHome(home), 'vault-session-requests')
}

export function vaultSessionResponseDirectory(home = homedir()): string {
  return join(fillHostHome(home), 'vault-session-responses')
}

export function passwordCaptureRequestDirectory(home = homedir()): string {
  return join(home, 'AppData', 'Roaming', 'Key Vault', 'password-capture-requests')
}

export function passwordCaptureResponseDirectory(home = homedir()): string {
  return join(home, 'AppData', 'Roaming', 'Key Vault', 'password-capture-responses')
}

export async function relayPasswordCaptureRequest(message: NativeFillMessage, options: {
  home?: string; timeoutMs?: number; now?: () => number
} = {}): Promise<Record<string, unknown>> {
  const home = options.home ?? homedir()
  const timeoutMs = options.timeoutMs ?? 10 * 60_000
  const now = options.now ?? (() => Date.now())
  if (!await passkeyHeartbeatIsFresh(home, now) || message.type !== 'vault.password_capture' ||
    !message.capsule || typeof message.capsule !== 'object' ||
    typeof message.expires_at_ms !== 'number' || message.expires_at_ms <= now()) return { status: 'locked' }
  const requestId = randomUUID()
  const fileName = `${requestId}.json`
  const requestPath = join(passwordCaptureRequestDirectory(home), fileName)
  const responsePath = join(passwordCaptureResponseDirectory(home), fileName)
  const temporaryPath = `${requestPath}.${randomUUID()}.tmp`
  const deadline = Math.min(message.expires_at_ms, now() + timeoutMs)
  await mkdir(passwordCaptureRequestDirectory(home), { recursive: true })
  await writeFile(temporaryPath, `${JSON.stringify({ ...message, schema_version: 1, request_id: requestId })}\n`, { encoding: 'utf8', mode: 0o600 })
  await rename(temporaryPath, requestPath)
  try {
    while (now() <= deadline) {
      try {
        const response = JSON.parse(await readFile(responsePath, 'utf8')) as Record<string, unknown>
        if (response.schema_version !== 1 || response.request_id !== requestId ||
          !['accepted', 'discarded', 'locked'].includes(String(response.status))) return { status: 'discarded' }
        return { status: response.status }
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') return { status: 'discarded' }
      }
      await new Promise(resolve => setTimeout(resolve, 50))
    }
    return { status: 'timeout' }
  } finally {
    await Promise.all([unlink(requestPath).catch(() => undefined), unlink(responsePath).catch(() => undefined)])
  }
}

async function passkeyHeartbeatIsFresh(home: string, now: () => number): Promise<boolean> {
  try {
    const heartbeat = JSON.parse(await readFile(passkeyHeartbeatPath(home), 'utf8')) as { schema_version?: unknown; updated_at_ms?: unknown }
    return heartbeat.schema_version === 1 && typeof heartbeat.updated_at_ms === 'number' &&
      heartbeat.updated_at_ms >= now() - 5_000 && heartbeat.updated_at_ms <= now() + 5_000
  } catch {
    return false
  }
}

export async function relayPasskeyRequest(
  message: NativeFillMessage,
  options: { home?: string; now?: () => number; timeoutMs?: number } = {},
): Promise<Record<string, unknown>> {
  const home = options.home ?? homedir()
  const now = options.now ?? (() => Date.now())
  const timeoutMs = options.timeoutMs ?? 120_000
  if (!await passkeyHeartbeatIsFresh(home, now)) return { status: 'fallback' }
  if ((message.type !== 'passkey.create' && message.type !== 'passkey.get') ||
    typeof message.origin !== 'string' || typeof message.rp_id !== 'string' || typeof message.challenge !== 'string') {
    return { status: 'fallback' }
  }

  const requestId = randomUUID()
  const fileName = `${requestId}.json`
  const requestPath = join(passkeyRequestDirectory(home), fileName)
  const temporaryPath = `${requestPath}.${randomUUID()}.tmp`
  const responsePath = join(passkeyResponseDirectory(home), fileName)
  const deadline = now() + timeoutMs
  await mkdir(passkeyRequestDirectory(home), { recursive: true })
  await writeFile(temporaryPath, `${JSON.stringify({ ...message, schema_version: 1, request_id: requestId, expires_at_ms: deadline })}\n`, { encoding: 'utf8', mode: 0o600 })
  await rename(temporaryPath, requestPath)
  try {
    while (now() <= deadline) {
      if (!await passkeyHeartbeatIsFresh(home, now)) return { status: 'fallback' }
      try {
        const response = JSON.parse(await readFile(responsePath, 'utf8')) as Record<string, unknown>
        if (response.schema_version !== 1 || response.request_id !== requestId ||
          (response.status !== 'ok' && response.status !== 'fallback')) return { status: 'fallback' }
        if (response.status === 'ok' && (!response.response || typeof response.response !== 'object')) return { status: 'fallback' }
        return response.status === 'ok' ? { status: 'ok', response: response.response } : { status: 'fallback' }
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') return { status: 'fallback' }
      }
      await new Promise(resolve => setTimeout(resolve, 50))
    }
    return { status: 'fallback' }
  } finally {
    await Promise.all([unlink(requestPath).catch(() => undefined), unlink(responsePath).catch(() => undefined)])
  }
}

export async function relayVaultSessionRequest(
  message: NativeFillMessage,
  options: { home?: string; now?: () => number; timeoutMs?: number } = {},
): Promise<Record<string, unknown>> {
  const home = options.home ?? homedir()
  const now = options.now ?? (() => Date.now())
  const timeoutMs = options.timeoutMs ?? 30_000
  if (!await passkeyHeartbeatIsFresh(home, now)) return { status: 'locked' }
  if (message.type !== 'vault.session_request' || typeof message.device_fill_key_id !== 'string' ||
    typeof message.public_key_base64url !== 'string') return { status: 'denied' }
  const requestId = randomUUID()
  const fileName = `${requestId}.json`
  const requestPath = join(vaultSessionRequestDirectory(home), fileName)
  const responsePath = join(vaultSessionResponseDirectory(home), fileName)
  const temporaryPath = `${requestPath}.${randomUUID()}.tmp`
  const deadline = now() + timeoutMs
  await mkdir(vaultSessionRequestDirectory(home), { recursive: true })
  await writeFile(temporaryPath, `${JSON.stringify({ ...message, schema_version: 1, request_id: requestId, expires_at_ms: deadline })}\n`, { encoding: 'utf8', mode: 0o600 })
  await rename(temporaryPath, requestPath)
  try {
    while (now() <= deadline) {
      if (!await passkeyHeartbeatIsFresh(home, now)) return { status: 'locked' }
      try {
        const response = JSON.parse(await readFile(responsePath, 'utf8')) as Record<string, unknown>
        if (response.schema_version !== 1 || response.request_id !== requestId ||
          !['ok', 'pairing', 'consent_required', 'denied', 'locked'].includes(String(response.status))) return { status: 'denied' }
        if (response.status === 'ok' && (!response.capsule || typeof response.capsule !== 'object' || typeof response.expires_at !== 'number')) return { status: 'denied' }
        return response
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== 'ENOENT') return { status: 'denied' }
      }
      await new Promise(resolve => setTimeout(resolve, 50))
    }
    return { status: 'timeout' }
  } finally {
    await Promise.all([unlink(requestPath).catch(() => undefined), unlink(responsePath).catch(() => undefined)])
  }
}

export async function relayVaultSessionState(home = homedir(), now: () => number = () => Date.now()): Promise<Record<string, unknown>> {
  return { status: await passkeyHeartbeatIsFresh(home, now) ? 'unlocked' : 'locked' }
}

function apiRoot(baseUrl: string): string {
  const base = baseUrl.replace(/\/$/u, '')
  return base.endsWith('/api') ? base : `${base}/api`
}

export async function xserverLookup(
  session: FillSessionFile,
  path: string,
): Promise<Response> {
  return fetch(`${apiRoot(session.sync_base_url)}/v1${path}`, {
    headers: { Accept: 'application/json', Authorization: `Bearer ${session.device_token}` },
  })
}

export function liveDeps(): FillHostDeps {
  return {
    now: () => Date.now(),
    readSession: () => readFillSession(),
    loadFillKey: () => loadOrCreateFillKey(),
    lookupShareForEntry: async (session, entryRef) => {
      const response = await xserverLookup(session, '/use-only-shares')
      if (!response.ok) return null
      const body = await response.json() as { received?: Array<{
        share: { share_id: string; revision: number; revoked_at: string | null }
        catalog: { schema_version: number; entry_ref: string; allowed_origins?: string[]; usable: boolean; revision: number }
        catalog_envelope?: UseOnlyCatalogEnvelope
      }> }
      const match = (body.received ?? []).find((row) => row.catalog.entry_ref === entryRef && row.catalog.usable && row.share.revoked_at === null)
      if (!match) return null
      const revision = match.share.revision
      if (match.catalog.revision !== revision) return null
      if (match.catalog.schema_version === 1 && match.catalog.allowed_origins) {
        return { share_id: match.share.share_id, allowed_origins: match.catalog.allowed_origins, revision }
      }
      const envelope = match.catalog_envelope
      if (match.catalog.schema_version !== 2 || !envelope) return null
      const key = await loadOrCreateFillKey()
      try {
        const metadata = openUseOnlyCatalog(envelope, key.privateKey, {
          share_id: match.share.share_id, entry_ref: entryRef, recipient_device_id: session.device_id,
          device_fill_key_id: key.deviceFillKeyId, catalog_revision: revision, key_generation: envelope.key_generation,
        })
        return { share_id: match.share.share_id, allowed_origins: metadata.allowed_origins, revision }
      } catch {
        return null
      } finally {
        key.privateKey.fill(0)
      }
    },
    lookupStatus: async (session, shareId, entryRef) => {
      const response = await xserverLookup(session, `/use-only-fill/status?share_id=${shareId}&entry_ref=${entryRef}`)
      if (response.status === 404) return { result_code: 'SHARE_REVOKED', share_id: shareId, allowed_origins: [] }
      if (!response.ok) return { result_code: 'NETWORK_REQUIRED', share_id: shareId, allowed_origins: [] }
      const body = await response.json() as { result_code: FillResultCode; revision?: number }
      return {
        result_code: body.result_code,
        share_id: shareId,
        allowed_origins: [],
        ...(body.revision === undefined ? {} : { revision: body.revision }),
      }
    },
    lookupCapsule: async (session, shareId, entryRef) => {
      const response = await xserverLookup(session, `/use-only-fill/capsule?share_id=${shareId}&entry_ref=${entryRef}`)
      if (!response.ok) return null
      const body = await response.json() as { result_code: string; capsule?: UseOnlyCapsuleFields }
      if (body.result_code !== 'OK' || !body.capsule) return null
      return body.capsule
    },
    inject: () => refuseUnverifiedTyping(),
    passkeyRequest: (message) => relayPasskeyRequest(message),
    vaultSessionRequest: (message) => relayVaultSessionRequest(message),
    passwordCaptureRequest: (message) => relayPasswordCaptureRequest(message),
    vaultSessionState: () => relayVaultSessionState(),
    myNumberCard: (line) => relayMyNumberCard(line),
    log: (line) => {
      process.stderr.write(`${line}\n`)
    },
  }
}

export async function runFillHost(stdin: NodeJS.ReadableStream, stdout: NodeJS.WritableStream, deps = liveDeps()): Promise<void> {
  const host = new UseOnlyFillHost(deps)
  let rest = Buffer.alloc(0)
  for await (const chunk of stdin) {
    rest = Buffer.concat([rest, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)])
    const decoded = decodeNativeMessages(rest)
    rest = Buffer.from(decoded.rest)
    for (const message of decoded.messages) {
      try {
        const reply = await host.handle(message)
        stdout.write(encodeNativeMessage(reply))
      } catch (error) {
        const code = error instanceof FillProtocolError ? error.resultCode : 'HOST_UNAVAILABLE'
        stdout.write(encodeNativeMessage({ applied: false, result_code: code }))
      }
    }
  }
}

export function credentialUseCliResult(resultCode: FillResultCode, operationId: string, startedAt: string, completedAt: string | null): string {
  return `${JSON.stringify({
    operation_id: operationId,
    applied: resultCode === 'OK',
    result_code: resultCode,
    started_at: startedAt,
    completed_at: completedAt,
  })}\n`
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  void runFillHost(process.stdin, process.stdout)
}
