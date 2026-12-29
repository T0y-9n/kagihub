import { invoke, isTauri } from '@tauri-apps/api/core'

import { canonicalSigningBytes } from '../../broker/src/signing-canonical'

import { fromBase64Url, sha256Hex, toBase64Url, utf8 } from './encoding'
import { projectVerifiedEd25519Raw32, type PreparedDeviceSigner } from './deviceSigningKey'
import type { RevocationView, SignRefusal, VaultSignerHolder } from './deviceIdentity'
import { signingFeedback } from './signing_feedback'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u
const HASH = /^[0-9a-f]{64}$/u
const KEY_ID = /^[a-z0-9-]{1,64}$/u
const ASCII_GRAPHIC = /^[\x21-\x7e]{16,256}$/u
const BASE64URL = /^[A-Za-z0-9_-]+$/u

const CORRELATION_KEYS = [
  'schema_version', 'signer_session_id', 'lease_session_id', 'unlock_epoch', 'signer_binding_revision',
  'signer_binding_sha256', 'ipc_schema_version', 'request_id', 'client_id', 'key_id', 'nonce',
  'issued_at_unix_ms', 'expires_at_unix_ms', 'method', 'path', 'body_sha256',
  'canonical_request_sha256', 'kernel_instance_id', 'kernel_generation', 'deadline_unix_ms',
] as const
const COMPACT_REQUEST_KIND = 'key_vault.signing.request.compact'
const LEGACY_REQUEST_KIND = 'key_vault.signing.request'
const COMPACT_REQUEST_KEYS = new Set<string>([...CORRELATION_KEYS, 'kind', 'request_body_bytes_base64url'])
const LEGACY_REQUEST_KEYS = new Set([...COMPACT_REQUEST_KEYS, 'canonical_request_bytes_base64url'])
const REFUSALS = new Set<SignRefusal>(['LOCKED', 'STALE_EPOCH', 'DEVICE_REVOKED', 'KEY_REVOKED', 'EPOCH_BELOW_MINIMUM'])

export type CommanderApprovalKind = 'deletion' | 'production_replacement' | 'force_merge' | 'money_or_contract'

interface SigningRequestFields {
  schema_version: 1 | 2
  signer_session_id: string
  lease_session_id: string
  unlock_epoch: number
  signer_binding_revision: number
  signer_binding_sha256: string
  ipc_schema_version: 1 | 2
  request_id: string
  client_id: string
  key_id: string
  nonce: string
  issued_at_unix_ms: number
  expires_at_unix_ms: number
  method: 'GET' | 'POST'
  path: string
  body_sha256: string
  canonical_request_sha256: string
  kernel_instance_id: string
  kernel_generation: number
  deadline_unix_ms: number
  request_body_bytes_base64url: string
}

export type KeyVaultSigningRequest = SigningRequestFields & ({
  kind: typeof LEGACY_REQUEST_KIND
  canonical_request_bytes_base64url: string
} | { kind: typeof COMPACT_REQUEST_KIND })

type SigningCorrelation = Pick<KeyVaultSigningRequest, typeof CORRELATION_KEYS[number]>
type SigningTerminal = SigningCorrelation & ({
  kind: 'key_vault.signing.result'
  device_id: string
  public_key_sha256: string
  signature_base64url: string
  result_sha256: string
} | {
  kind: 'key_vault.signing.refusal'
  applied: false
  reason: SignRefusal
  result_sha256: string
})

export interface NativeSigningBridge {
  pairingStep(): Promise<{ state: 'PAIRED' | 'PENDING_LOCAL_APPROVAL'; pairingId?: string }>
  pending(): Promise<unknown[]>
  submit(terminal: SigningTerminal): Promise<unknown>
  publishSession?(session: PublicSignerSession): Promise<unknown>
  clearSession?(): Promise<unknown>
}

export type PublicSignerSession =
  | {
    readonly schema_version: 1
    readonly kind: 'key_vault.signer_session.unlocked'
    readonly signer_session_id: string
    readonly unlock_epoch: number
    readonly signer_binding_revision: number
    readonly signer_binding_sha256: string
    readonly key_id: string
    readonly public_key_base64url: string
  }
  | {
    readonly schema_version: 1
    readonly kind: 'key_vault.signer_session.locked'
    readonly unlock_epoch?: number
    readonly signer_binding_revision?: number
  }

const LOCKED_SESSION: PublicSignerSession = {
  schema_version: 1,
  kind: 'key_vault.signer_session.locked',
}

export async function publicSignerSessionFromPrepared(
  prepared: PreparedDeviceSigner,
  signerSessionId: string,
  revision: number,
): Promise<PublicSignerSession> {
  if (!UUID.test(signerSessionId)) throw new Error('SIGNING_SIGNER_SESSION_ID_INVALID')
  if (!Number.isSafeInteger(revision) || revision < 1) throw new Error('SIGNING_BINDING_REVISION_INVALID')
  const publicKey = projectVerifiedEd25519Raw32(prepared.publicKeyBase64Url)
  const binding = {
    signer_session_id: signerSessionId,
    unlock_epoch: prepared.unlockEpoch,
    key_id: prepared.signingKeyId,
    public_key_base64url: publicKey,
    signer_binding_revision: revision,
  }
  return {
    schema_version: 1,
    kind: 'key_vault.signer_session.unlocked',
    signer_session_id: signerSessionId,
    unlock_epoch: prepared.unlockEpoch,
    signer_binding_revision: revision,
    signer_binding_sha256: await sha256Hex(utf8(canonicalJson(binding))),
    key_id: prepared.signingKeyId,
    public_key_base64url: publicKey,
  }
}

export function lockedSignerSession(from?: PublicSignerSession): PublicSignerSession {
  if (from?.kind === 'key_vault.signer_session.unlocked') {
    return {
      schema_version: 1,
      kind: 'key_vault.signer_session.locked',
      unlock_epoch: from.unlock_epoch,
      signer_binding_revision: from.signer_binding_revision,
    }
  }
  return LOCKED_SESSION
}

export interface FreshSigningAuthority {
  revocation: RevocationView
  deviceId: string
  signingKeyId: string
  keyGeneration: number
  publicKeyBase64Url: string
}

export interface SigningPump {
  stop(): Promise<void>
  isBusy(): boolean
  isConfirmingApproval(): boolean
}

const nativeBridge: NativeSigningBridge = {
  pairingStep: () => invoke('signing_pairing_step'),
  pending: () => invoke('signing_pending'),
  submit: (terminal) => invoke('signing_submit_result', { terminal }),
  publishSession: (session) => invoke('signing_publish_session', { session }),
  clearSession: () => invoke('signing_publish_session', { session: lockedSignerSession() }),
}

/** Appends the failure to signing-failures.log in the app's local data folder (desktop only). */
export function noteSigningFailureNatively(failure: SigningRequestFailure): void {
  if (!isTauri()) return
  void invoke('signing_note_failure', { requestId: failure.requestId, code: failure.code }).catch(() => undefined)
}

function enqueueSessionWork(tail: { current: Promise<void> }, op: () => Promise<unknown>): Promise<void> {
  tail.current = tail.current.then(op, op).then(() => undefined, () => undefined)
  return tail.current
}

function exactRecord(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('SIGNING_REQUEST_INVALID')
  const record = value as Record<string, unknown>
  const expectedKeys = record.kind === COMPACT_REQUEST_KIND ? COMPACT_REQUEST_KEYS : LEGACY_REQUEST_KEYS
  if (Object.keys(record).length !== expectedKeys.size || [...expectedKeys].some((key) => !Object.hasOwn(record, key))) {
    throw new Error('SIGNING_REQUEST_INVALID')
  }
  return record
}

function stringField(record: Record<string, unknown>, key: string, pattern: RegExp): string {
  const value = record[key]
  if (typeof value !== 'string' || !pattern.test(value)) throw new Error(`SIGNING_${key.toUpperCase()}_INVALID`)
  return value
}

function safeInteger(record: Record<string, unknown>, key: string, positive: boolean): number {
  const value = record[key]
  if (!Number.isSafeInteger(value) || (value as number) < (positive ? 1 : 0)) throw new Error(`SIGNING_${key.toUpperCase()}_INVALID`)
  return value as number
}

function decodeCanonical(value: string, min: number, max: number): Uint8Array {
  if (!BASE64URL.test(value) || value.includes('=')) throw new Error('SIGNING_BASE64URL_INVALID')
  const bytes = fromBase64Url(value)
  if (bytes.length < min || bytes.length > max || toBase64Url(bytes) !== value) throw new Error('SIGNING_BASE64URL_INVALID')
  return bytes
}

const LIFECYCLE_KERNEL_ROUTES: ReadonlySet<string> = new Set([
  '/v1/goals/create', '/v1/tasks/create', '/v1/tasks/ready', '/v1/tasks/claim',
  '/v1/runs/create', '/v1/runs/start', '/v1/runs/children/bind',
  '/v1/runs/children/update', '/v1/runs/children/query', '/v1/runs/children/list',
])

// The only kernel route signed as GET (signing-routes.json get_routes); every other route is POST.
const GET_KERNEL_ROUTES: ReadonlySet<string> = new Set(['/v1/memory/search'])

/** Kernel paths and methods the desktop signer accepts; must match the Code:Rei adapter host list. */
export function allowedRoute(path: string, method: unknown): boolean {
  if (method !== (GET_KERNEL_ROUTES.has(path) ? 'GET' : 'POST')) return false
  if (GET_KERNEL_ROUTES.has(path) || path === '/v1/memory/proposals') return true
  if (LIFECYCLE_KERNEL_ROUTES.has(path)) return true
  if (path === '/v1/maintenance/realm-bootstrap' ||
      path === '/v1/learned-advice/authority/query' ||
      path === '/v1/upstreams/observations' ||
      path === '/v1/upstreams/observations/head' ||
      path === '/v1/board-projection/cursor/query' ||
      path === '/v1/board-projection/cursor/rebase' ||
      path === '/v1/board-projection/batches' ||
      path === '/v1/board-projection/cancellation-authority/query' ||
      path === '/v1/board-projection/restore' ||
      path === '/v1/context/admissions' ||
      path === '/v1/context/presentations' ||
      path === '/v1/context/transports' ||
      path === '/v1/context/acknowledgements' ||
      path === '/v1/mailbox/commander-responder-lease/acquire' ||
      path === '/v1/mailbox/commander-responder-lease/renew' ||
      path === '/v1/mailbox/commander-responder-lease/release' ||
      path === '/v1/mailbox/pull-work' ||
      path === '/v2/mailbox/pull-work' || path === '/v1/mailbox/provider-presentations' ||
      path === '/v2/mailbox/provider-presentations' ||
      path === '/v1/board-session/bind' ||
      path === '/v1/client-sessions/open' ||
      path === '/v1/channel/signal-registration/trusted-key/verify' ||
      path === '/v1/channel/signal-registration/nonce/consume') return true
  return /^\/v1\/mailbox\/[0-9a-f-]{36}\/respond$/u.test(path) ||
    /^\/v2\/mailbox\/[0-9a-f-]{36}\/(?:responder-takeover|identity-rebind-adjudication)$/u.test(path) ||
    /^\/v2\/mailbox\/deliveries\/[0-9a-f-]{36}\/(?:delivered|ack)$/u.test(path) ||
    /^\/v2\/mailbox\/[0-9a-f-]{36}\/respond$/u.test(path)
}

function responseCommandId(command: unknown): unknown {
  if (!command || typeof command !== 'object' || Array.isArray(command)) return undefined
  const fields = command as Record<string, unknown>
  if (fields.kind === 'grant-authority.respond') return fields.request_message_id
  return fields.kind === 'commander_response.write.v2'
    ? (fields.response as { message?: { in_reply_to?: unknown } } | undefined)?.message?.in_reply_to
    : undefined
}

export async function validateSigningRequest(value: unknown): Promise<{
  request: KeyVaultSigningRequest
  canonicalBytes: Uint8Array
  approvalKind?: CommanderApprovalKind
}> {
  const record = exactRecord(value)
  if ((record.schema_version !== 1 && record.schema_version !== 2) ||
      record.ipc_schema_version !== record.schema_version ||
      (record.kind !== LEGACY_REQUEST_KIND && record.kind !== COMPACT_REQUEST_KIND) ||
      (record.method !== 'GET' && record.method !== 'POST')) {
    throw new Error('SIGNING_REQUEST_INVALID')
  }
  for (const key of ['signer_session_id', 'lease_session_id', 'request_id', 'client_id', 'kernel_instance_id']) {
    stringField(record, key, UUID)
  }
  for (const key of ['signer_binding_sha256', 'body_sha256', 'canonical_request_sha256']) stringField(record, key, HASH)
  stringField(record, 'key_id', KEY_ID)
  stringField(record, 'nonce', ASCII_GRAPHIC)
  for (const key of ['unlock_epoch', 'signer_binding_revision', 'kernel_generation']) safeInteger(record, key, true)
  for (const key of ['issued_at_unix_ms', 'expires_at_unix_ms', 'deadline_unix_ms']) safeInteger(record, key, false)
  if (record.expires_at_unix_ms !== record.deadline_unix_ms) throw new Error('SIGNING_DEADLINE_MISMATCH')
  const path = stringField(record, 'path', /^.{1,512}$/u)
  if (!allowedRoute(path, record.method)) throw new Error('SIGNING_ROUTE_INVALID')
  const raw = decodeCanonical(stringField(record, 'request_body_bytes_base64url', BASE64URL), 1, 65_536)
  const request = record as unknown as KeyVaultSigningRequest
  const canonicalBytes = canonicalSigningBytes(request)
  if (request.kind === LEGACY_REQUEST_KIND) {
    const received = decodeCanonical(stringField(record, 'canonical_request_bytes_base64url', BASE64URL), 1, 262_144)
    if (received.length !== canonicalBytes.length || canonicalBytes.some((byte, index) => received[index] !== byte)) {
      throw new Error('SIGNING_REQUEST_HASH_MISMATCH')
    }
  }
  if (await sha256Hex(raw) !== request.body_sha256 || await sha256Hex(canonicalBytes) !== request.canonical_request_sha256) {
    throw new Error('SIGNING_REQUEST_HASH_MISMATCH')
  }
  let body: Record<string, unknown>
  try {
    const parsed: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw))
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('not object')
    body = parsed as Record<string, unknown>
  } catch { throw new Error('SIGNING_BODY_INVALID') }
  if (body.request_id !== record.request_id) throw new Error('SIGNING_BODY_REQUEST_ID_MISMATCH')
  const commanderResponse = /^\/v1\/mailbox\/([0-9a-f-]{36})\/respond$/u.exec(path)
  if (commanderResponse) {
    const message = body.message
    if (!message || typeof message !== 'object' || Array.isArray(message) ||
        (message as Record<string, unknown>).in_reply_to !== commanderResponse[1]) {
      throw new Error('SIGNING_DYNAMIC_ID_MISMATCH')
    }
  }
  const dynamic = /^\/v2\/mailbox\/(?:deliveries\/)?([0-9a-f-]{36})\/(.+)$/u.exec(path)
  if (dynamic) {
    const field = path.includes('/deliveries/') ? 'attempt_id' : path.endsWith('/respond') ? 'in_reply_to_message_id' : 'message_id'
    const id = path.endsWith('/respond') && Object.hasOwn(body, 'command')
      ? responseCommandId(body.command)
      : body[field]
    if (id !== dynamic[1]) throw new Error('SIGNING_DYNAMIC_ID_MISMATCH')
  }
  const command = body.command
  const approval = command && typeof command === 'object' && !Array.isArray(command)
    && (command as Record<string, unknown>).kind === 'commander_response.write.v2'
    && Object.hasOwn(command, 'approval_kind')
  let approvalKind: CommanderApprovalKind | undefined
  if (approval || record.ipc_schema_version === 2) {
    const kind = (command as { approval_kind?: unknown } | undefined)?.approval_kind
    if (!approval || record.ipc_schema_version !== 2 ||
        !/^\/v2\/mailbox\/[0-9a-f-]{36}\/respond$/u.test(path) ||
        (kind !== 'deletion' && kind !== 'production_replacement' && kind !== 'force_merge' && kind !== 'money_or_contract')) {
      throw new Error('SIGNING_APPROVAL_BINDING_INVALID')
    }
    approvalKind = kind
  }
  return { request, canonicalBytes, ...(approvalKind ? { approvalKind } : {}) }
}

function correlation(request: KeyVaultSigningRequest): SigningCorrelation {
  return Object.fromEntries(CORRELATION_KEYS.map((key) => [key, request[key]])) as SigningCorrelation
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value)
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error('CANONICAL_NUMBER_INVALID')
    return JSON.stringify(value)
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  if (!value || typeof value !== 'object') throw new Error('CANONICAL_VALUE_INVALID')
  const record = value as Record<string, unknown>
  return `{${Object.keys(record).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`).join(',')}}`
}

async function resultHash(value: Record<string, unknown>): Promise<string> {
  return sha256Hex(utf8(canonicalJson({ canonicalization: 'code_rei_canonical_json_v2', value })))
}

async function buildTerminal(
  holder: VaultSignerHolder,
  prepared: PreparedDeviceSigner,
  request: KeyVaultSigningRequest,
  canonicalBytes: Uint8Array,
  authority: FreshSigningAuthority,
): Promise<SigningTerminal> {
  const rawPublicKey = projectVerifiedEd25519Raw32(prepared.publicKeyBase64Url)
  // Each check has its own code so the failure log says which value moved; all of them still refuse.
  const mismatch = request.key_id !== prepared.signingKeyId ? 'REQUEST_KEY_ID'
    : authority.deviceId !== prepared.deviceId ? 'DEVICE_ID'
      : authority.signingKeyId !== prepared.signingKeyId ? 'KEY_ID'
        : authority.keyGeneration !== prepared.keyGeneration ? 'KEY_GENERATION'
          : authority.publicKeyBase64Url !== rawPublicKey ? 'PUBLIC_KEY' : null
  if (mismatch) throw new Error(`SIGNING_AUTHORITY_MISMATCH_${mismatch}`)
  // A request from an earlier unlock is answered with the protocol's STALE_EPOCH refusal, not left to expire:
  // the refusal is what tells Code:Rei to drop its session and ask again with this unlock's epoch.
  const signed = request.unlock_epoch !== prepared.unlockEpoch
    ? { refused: 'STALE_EPOCH' as const }
    : await holder.sign(canonicalBytes, request.unlock_epoch, prepared.deviceId, prepared.signingKeyId, authority.revocation)
  if ('refused' in signed) {
    if (!REFUSALS.has(signed.refused)) throw new Error('SIGNING_REFUSAL_INVALID')
    const withoutHash = { ...correlation(request), kind: 'key_vault.signing.refusal' as const,
      applied: false as const, reason: signed.refused }
    return { ...withoutHash, result_sha256: await resultHash(withoutHash) }
  }
  const withoutHash = {
    ...correlation(request),
    kind: 'key_vault.signing.result' as const,
    device_id: prepared.deviceId,
    public_key_sha256: await sha256Hex(fromBase64Url(rawPublicKey)),
    signature_base64url: toBase64Url(signed.signature),
  }
  return { ...withoutHash, result_sha256: await resultHash(withoutHash) }
}

export interface SignedRequestNotice {
  path: string
  auditRecorded: boolean
  approvalKind?: CommanderApprovalKind
}

/** Why one Code:Rei request got no answer from this desktop. Only an error code, never request contents. */
export interface SigningRequestFailure {
  requestId: string
  code: string
  approvalKind?: CommanderApprovalKind
}

const FAILURE_CODE = /^[A-Z][A-Z0-9_]{0,63}$/u
const REPORTED_FAILURES_KEPT = 256

function failureCode(error: unknown): string {
  // A Tauri command rejects with a plain string, not an Error (2026-12-12: two failures lost their code).
  if (typeof error === 'string') return FAILURE_CODE.test(error) ? error : 'UNKNOWN_ERROR_STRING'
  const message = error instanceof Error ? error.message : ''
  if (FAILURE_CODE.test(message)) return message
  // Only the class name (TypeError, AbortError) is kept: a message can carry a URL or a value.
  const kind = error instanceof Error ? error.name.toUpperCase().replace(/[^A-Z0-9]/gu, '').slice(0, 40) : ''
  return kind ? `UNKNOWN_ERROR_${kind}` : 'UNKNOWN_ERROR'
}

/**
 * Settles with `step`, or rejects with SIGNING_STEP_TIMEOUT once the request's deadline has passed.
 * The pump awaits each request in turn, so one step that never settles (a sync fetch with no answer)
 * would otherwise stop every later poll while the published session still looks unlocked to Code:Rei.
 */
function beforeDeadline<T>(step: Promise<T>, deadlineUnixMs: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error('SIGNING_STEP_TIMEOUT')), Math.max(0, deadlineUnixMs - Date.now()))
  })
  return Promise.race([step, timeout]).finally(() => clearTimeout(timer))
}

export function startCodeReiSigningPump(options: {
  holder: VaultSignerHolder
  prepared: PreparedDeviceSigner
  authority: () => Promise<FreshSigningAuthority>
  confirmApproval?: (kind: CommanderApprovalKind, request: KeyVaultSigningRequest) => Promise<boolean | null>
  canConfirmApproval?: () => boolean
  canSign?: () => boolean
  onApprovalWaiting?: (count: number) => void
  onApprovalDeferred?: (id: string) => void
  bridge?: NativeSigningBridge
  pollIntervalMs?: number
  signerSession?: PublicSignerSession
  /** Called once per request and reason when this desktop cannot answer a pending request. */
  onRequestFailure?: (failure: SigningRequestFailure) => void
  onRequestSigned?: (request: SignedRequestNotice) => void
  onAutomaticSigningWarning?: (warning: boolean) => void
}): SigningPump {
  if (!options.bridge && !isTauri()) return { stop: async () => undefined, isBusy: () => false, isConfirmingApproval: () => false }
  const bridge = options.bridge ?? {
    ...nativeBridge,
    clearSession: () => invoke('signing_publish_session', { session: lockedSignerSession(options.signerSession) }),
  }
  const pollIntervalMs = options.pollIntervalMs ?? 750
  let active = true
  let timer: ReturnType<typeof setTimeout> | undefined
  const sessionTail = { current: Promise.resolve() }
  const inFlight = new Set<string>()
  const reported = new Set<string>()
  const prompted = new Map<string, number>()
  const notified = new Map<string, number>()
  let approvalPromptOpen = false
  let feedback = signingFeedback(0, true)
  const canSign = () => active && (options.canSign?.() ?? true)
  let stopping: Promise<void> | undefined

  const updateFeedback = (succeeded: boolean, approvalKind?: CommanderApprovalKind) => {
    const next = signingFeedback(feedback.failures, succeeded, approvalKind)
    const warningChanged = next.warning !== feedback.warning
    feedback = next
    if (active && warningChanged) {
      try { options.onAutomaticSigningWarning?.(next.warning) } catch { /* UI feedback cannot stop signing. */ }
    }
    return next.showApprovalResult
  }

  const schedule = () => {
    if (active) timer = setTimeout(() => void tick(), pollIntervalMs)
  }
  const report = (value: unknown, error: unknown, approvalKind?: CommanderApprovalKind) => {
    if (!active || !options.onRequestFailure) return
    const requestId = value && typeof value === 'object' && typeof (value as { request_id?: unknown }).request_id === 'string'
      ? (value as { request_id: string }).request_id : 'unknown'
    const code = failureCode(error)
    // A failed request stays pending and is polled again every tick until its deadline; say it once.
    const key = `${requestId} ${code}`
    if (reported.has(key)) return
    if (reported.size >= REPORTED_FAILURES_KEPT) reported.clear()
    reported.add(key)
    try { options.onRequestFailure({ requestId, code, ...(approvalKind ? { approvalKind } : {}) }) } catch { /* the report must not stop signing */ }
  }
  const handle = async (value: unknown, waiting: Set<string>): Promise<void> => {
    const { request, canonicalBytes, approvalKind } = await validateSigningRequest(value)
    if (!canSign() || Date.now() >= request.deadline_unix_ms || inFlight.has(request.request_id)) return
    const currentApproval = request.unlock_epoch === options.prepared.unlockEpoch ? approvalKind : undefined
    inFlight.add(request.request_id)
    try {
      const deadline = request.deadline_unix_ms
      if (currentApproval) {
        if (approvalPromptOpen || prompted.has(request.request_id)) return
        if (options.canConfirmApproval?.() === false) {
          waiting.add(request.request_id)
          if (!notified.has(request.request_id)) {
            notified.set(request.request_id, deadline)
            try { options.onApprovalDeferred?.(request.request_id) } catch { /* UI feedback cannot change a request. */ }
          }
          return
        }
        prompted.set(request.request_id, deadline)
        approvalPromptOpen = true
        const confirmation = Promise.resolve()
          .then(() => options.confirmApproval?.(currentApproval, request) ?? false)
          .finally(() => { approvalPromptOpen = false })
        const confirmed = await beforeDeadline(confirmation, deadline)
        if (confirmed === null) { prompted.delete(request.request_id); return }
        if (!confirmed) throw new Error('SIGNING_APPROVAL_DECLINED')
        if (!canSign() || Date.now() >= deadline) return
        const pending = await beforeDeadline(bridge.pending(), deadline)
        if (!pending.some((entry) => canonicalJson(entry) === canonicalJson(request))) {
          throw new Error('SIGNING_APPROVAL_REQUEST_CHANGED')
        }
      }
      if (!canSign() || Date.now() >= deadline) return
      const authority = await beforeDeadline(options.authority(), deadline)
      if (!canSign() || Date.now() >= deadline) return
      const terminal = await beforeDeadline(
        buildTerminal(options.holder, options.prepared, request, canonicalBytes, authority), deadline)
      if (!canSign() || Date.now() >= deadline) return
      const response = await beforeDeadline(bridge.submit(terminal), deadline)
      if (!active) return
      const signed = terminal.kind === 'key_vault.signing.result'
      const showApprovalResult = updateFeedback(signed, approvalKind)
      if (signed && response && typeof response === 'object'
          && 'created' in response && response.created === true) {
        const auditRecorded = 'audit_recorded' in response && response.audit_recorded === true
        const approvalResult = showApprovalResult && currentApproval ? { approvalKind: currentApproval } : {}
        try { options.onRequestSigned?.({ path: request.path, auditRecorded, ...approvalResult }) } catch { /* UI feedback cannot change a finished request. */ }
      } else if (terminal.kind === 'key_vault.signing.refusal' && currentApproval) {
        report(value, new Error(terminal.reason), currentApproval)
      }
    } catch (error) {
      if (!active) return
      const showApprovalResult = updateFeedback(false, approvalKind)
      report(value, error, showApprovalResult ? currentApproval : undefined)
    } finally {
      inFlight.delete(request.request_id)
    }
  }
  const tick = async () => {
    try {
      if (!canSign()) return
      const pairing = await bridge.pairingStep()
      if (!canSign()) return
      if (pairing.state !== 'PAIRED') return
      const signerSession = options.signerSession
      if (signerSession) {
        let published = false
        await enqueueSessionWork(sessionTail, async () => {
          if (!canSign()) return
          await (bridge.publishSession?.(signerSession) ?? Promise.resolve())
          published = true
        })
        if (!published) return
      }
      if (!canSign()) return
      const requests = await bridge.pending()
      const waiting = new Set<string>()
      for (const [id, expires] of prompted) if (Date.now() >= expires) prompted.delete(id)
      for (const [id, expires] of notified) if (Date.now() >= expires) notified.delete(id)
      for (const request of requests) {
        if (!canSign()) break
        // Fail closed: the request remains pending (Code:Rei sees EXPIRED), and the reason is reported.
        try { await handle(request, waiting) } catch (error) { report(request, error) }
      }
      if (active) options.onApprovalWaiting?.(waiting.size)
    } catch {
      if (active) updateFeedback(false)
    }
    finally { schedule() }
  }
  void tick()
  return {
    isBusy: () => inFlight.size > 0,
    isConfirmingApproval: () => approvalPromptOpen,
    stop: () => {
      if (stopping) return stopping
      active = false
      if (timer !== undefined) clearTimeout(timer)
      inFlight.clear()
      stopping = enqueueSessionWork(sessionTail, () => bridge.clearSession?.() ?? Promise.resolve())
      return stopping
    },
  }
}
