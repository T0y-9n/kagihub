import { createHash } from 'node:crypto'
import * as z from 'zod/v4'

import { canonicalSigningBytes } from './signing-canonical.js'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u
const HASH = /^[0-9a-f]{64}$/u
const KEY_ID = /^[a-z0-9-]{1,64}$/u
const BASE64URL = /^[A-Za-z0-9_-]+$/u

function canonicalEd25519Raw32(value: string): boolean {
  if (value.includes('=')) return false
  const decoded = Buffer.from(value, 'base64url')
  return decoded.length === 32 && decoded.toString('base64url') === value
}
const ASCII_GRAPHIC = /^[\x21-\x7e]{16,256}$/u
const MAX_RAW_BODY_BYTES = 65_536
const MAX_CANONICAL_BYTES = 262_144
const SIGNING_DOMAIN = Buffer.from('code-rei-ipc-request-v1\0', 'utf8')

const positiveSafeInteger = z.number().int().min(1).max(Number.MAX_SAFE_INTEGER)
const nonNegativeSafeInteger = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER)
const uuid = z.string().regex(UUID)
const hash = z.string().regex(HASH)

const correlationShape = {
  schema_version: z.union([z.literal(1), z.literal(2)]),
  signer_session_id: uuid,
  lease_session_id: uuid,
  unlock_epoch: positiveSafeInteger,
  signer_binding_revision: positiveSafeInteger,
  signer_binding_sha256: hash,
  ipc_schema_version: z.union([z.literal(1), z.literal(2)]),
  request_id: uuid,
  client_id: uuid,
  key_id: z.string().regex(KEY_ID),
  nonce: z.string().regex(ASCII_GRAPHIC),
  issued_at_unix_ms: nonNegativeSafeInteger,
  expires_at_unix_ms: nonNegativeSafeInteger,
  method: z.enum(['GET', 'POST']),
  path: z.string().min(1).max(512),
  body_sha256: hash,
  canonical_request_sha256: hash,
  kernel_instance_id: uuid,
  kernel_generation: positiveSafeInteger,
  deadline_unix_ms: nonNegativeSafeInteger,
} as const

const requestShape = {
  ...correlationShape,
  request_body_bytes_base64url: z.string().regex(BASE64URL),
}
const legacyRequestSchema = z.strictObject({
  ...requestShape,
  kind: z.literal('key_vault.signing.request'),
  canonical_request_bytes_base64url: z.string().regex(BASE64URL),
})
const compactRequestSchema = z.strictObject({
  ...requestShape,
  kind: z.literal('key_vault.signing.request.compact'),
})

export const signingRequestSchema = z.discriminatedUnion('kind', [
  legacyRequestSchema,
  compactRequestSchema,
]).superRefine((request, context) => {
  if (request.deadline_unix_ms !== request.expires_at_unix_ms) {
    context.addIssue({ code: 'custom', path: ['deadline_unix_ms'], message: 'deadline must equal expires' })
  }
  const rawBody = decodeCanonicalBase64Url(request.request_body_bytes_base64url)
  if (rawBody === null || rawBody.length < 1 || rawBody.length > MAX_RAW_BODY_BYTES || sha256(rawBody) !== request.body_sha256) {
    context.addIssue({ code: 'custom', path: ['request_body_bytes_base64url'], message: 'raw body mismatch' })
  }
  const allowedRoute = isAllowedKernelRoute(request.path, request.method)
  if (!allowedRoute) {
    context.addIssue({ code: 'custom', path: ['path'], message: 'kernel route is not signable' })
  }
  if (request.schema_version !== request.ipc_schema_version) {
    context.addIssue({ code: 'custom', path: ['ipc_schema_version'], message: 'version mismatch' })
  }
  if (request.kind === 'key_vault.signing.request') {
    const canonical = decodeCanonicalBase64Url(request.canonical_request_bytes_base64url)
    if (canonical === null || canonical.length < SIGNING_DOMAIN.length || canonical.length > MAX_CANONICAL_BYTES ||
        sha256(canonical) !== request.canonical_request_sha256 ||
        !canonical.subarray(0, SIGNING_DOMAIN.length).equals(SIGNING_DOMAIN)) {
      context.addIssue({ code: 'custom', path: ['canonical_request_bytes_base64url'], message: 'canonical request mismatch' })
    }
  } else if (allowedRoute && sha256(canonicalSigningBytes(request)) !== request.canonical_request_sha256) {
    context.addIssue({ code: 'custom', path: ['canonical_request_sha256'], message: 'canonical request mismatch' })
  }
  if (rawBody !== null) validateDynamicCorrelation(request, rawBody, context)
})

export const signingResultSchema = z.strictObject({
  ...correlationShape,
  kind: z.literal('key_vault.signing.result'),
  device_id: uuid,
  public_key_sha256: hash,
  signature_base64url: z.string().length(86).regex(BASE64URL),
  result_sha256: hash,
})

export const signingRefusalSchema = z.strictObject({
  ...correlationShape,
  kind: z.literal('key_vault.signing.refusal'),
  applied: z.literal(false),
  reason: z.enum(['LOCKED', 'STALE_EPOCH', 'DEVICE_REVOKED', 'KEY_REVOKED', 'EPOCH_BELOW_MINIMUM']),
  result_sha256: hash,
})

export const signingTerminalSchema = z.union([signingResultSchema, signingRefusalSchema])

export const brokerRefusalSchema = z.strictObject({
  ...correlationShape,
  kind: z.literal('key_vault.signing.broker_refusal'),
  origin: z.literal('BROKER'),
  applied: z.literal(false),
  reason: z.literal('EXPIRED'),
  result_sha256: hash,
})

export const storedSigningTerminalSchema = z.union([
  signingResultSchema,
  signingRefusalSchema,
  brokerRefusalSchema,
])

export const signingAckSchema = z.strictObject({
  schema_version: z.literal(1),
  kind: z.literal('key_vault.signing.ack'),
  signer_session_id: uuid,
  lease_session_id: uuid,
  unlock_epoch: positiveSafeInteger,
  signer_binding_revision: positiveSafeInteger,
  signer_binding_sha256: hash,
  request_id: uuid,
  result_sha256: hash,
})

/** Public signer session for code-rei-adapter-host. No token, private key, or DEK. */
export const signerSessionUnlockedSchema = z.strictObject({
  schema_version: z.literal(1),
  kind: z.literal('key_vault.signer_session.unlocked'),
  signer_session_id: uuid,
  unlock_epoch: positiveSafeInteger,
  signer_binding_revision: positiveSafeInteger,
  signer_binding_sha256: hash,
  key_id: z.string().regex(KEY_ID),
  public_key_base64url: z.string().regex(BASE64URL).refine(canonicalEd25519Raw32, 'public key must be canonical base64url of 32 bytes'),
})

export const signerSessionLockedSchema = z.strictObject({
  schema_version: z.literal(1),
  kind: z.literal('key_vault.signer_session.locked'),
  unlock_epoch: positiveSafeInteger.optional(),
  signer_binding_revision: positiveSafeInteger.optional(),
}).refine(
  (value) => (value.unlock_epoch === undefined) === (value.signer_binding_revision === undefined),
  'lock generation fields must be paired',
)

export const signerSessionProjectionSchema = z.union([
  signerSessionUnlockedSchema,
  signerSessionLockedSchema,
])

export type KeyVaultSigningRequestV1 = z.infer<typeof legacyRequestSchema>
export type KeyVaultSigningRequest = z.infer<typeof signingRequestSchema>
export type KeyVaultSigningTerminalV1 = z.infer<typeof signingTerminalSchema>
export type KeyVaultStoredSigningTerminalV1 = z.infer<typeof storedSigningTerminalSchema>
export type KeyVaultSigningAckV1 = z.infer<typeof signingAckSchema>
export type KeyVaultSignerSessionProjectionV1 = z.infer<typeof signerSessionProjectionSchema>
export type KeyVaultSigningCorrelationV1 = Omit<KeyVaultSigningRequest,
  'kind' | 'request_body_bytes_base64url' | 'canonical_request_bytes_base64url'>

export function signingCorrelation(request: KeyVaultSigningRequest): KeyVaultSigningCorrelationV1 {
  const { kind: _kind, request_body_bytes_base64url: _raw, ...correlation } = request
  if ('canonical_request_bytes_base64url' in correlation) {
    const { canonical_request_bytes_base64url: _canonical, ...legacyCorrelation } = correlation
    return legacyCorrelation
  }
  return correlation
}

export function durableSigningRequestSha256(request: KeyVaultSigningRequest): string {
  return hashObjectV2(signingCorrelation(request))
}

export function expectedTerminalSha256(terminal: KeyVaultStoredSigningTerminalV1): string {
  const { result_sha256: _result, ...projection } = terminal
  return hashObjectV2(projection)
}

export function createBrokerExpiredRefusal(request: KeyVaultSigningRequest): KeyVaultStoredSigningTerminalV1 {
  const withoutHash = {
    ...signingCorrelation(request),
    kind: 'key_vault.signing.broker_refusal' as const,
    origin: 'BROKER' as const,
    applied: false as const,
    reason: 'EXPIRED' as const,
  }
  return { ...withoutHash, result_sha256: hashObjectV2(withoutHash) }
}

export function terminalMatchesRequest(
  request: KeyVaultSigningRequest,
  terminal: KeyVaultSigningTerminalV1,
): boolean {
  const requestCorrelation = signingCorrelation(request)
  for (const [key, value] of Object.entries(requestCorrelation)) {
    if ((terminal as Record<string, unknown>)[key] !== value) return false
  }
  return terminal.result_sha256 === expectedTerminalSha256(terminal)
}

const LIFECYCLE_KERNEL_ROUTES: ReadonlySet<string> = new Set([
  '/v1/goals/create', '/v1/tasks/create', '/v1/tasks/ready', '/v1/tasks/claim',
  '/v1/runs/create', '/v1/runs/start', '/v1/runs/children/bind',
  '/v1/runs/children/update', '/v1/runs/children/query', '/v1/runs/children/list',
])

// The only kernel route signed as GET (signing-routes.json get_routes); every other route is POST.
const GET_KERNEL_ROUTES: ReadonlySet<string> = new Set(['/v1/memory/search'])

export function isAllowedKernelRoute(path: string, method: string): boolean {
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
      path === '/v2/mailbox/pull-work' ||
      path === '/v1/mailbox/provider-presentations' ||
      path === '/v2/mailbox/provider-presentations' ||
      path === '/v1/board-session/bind' ||
      path === '/v1/client-sessions/open') return true
  if (path === '/v1/channel/signal-registration/nonce/consume' ||
      path === '/v1/channel/signal-registration/trusted-key/verify') return true
  return /^\/v2\/mailbox\/[0-9a-f-]{36}\/(?:responder-takeover|identity-rebind-adjudication)$/u.test(path) ||
    /^\/v2\/mailbox\/deliveries\/[0-9a-f-]{36}\/(?:delivered|ack)$/u.test(path) ||
    /^\/v2\/mailbox\/[0-9a-f-]{36}\/respond$/u.test(path) ||
    /^\/v1\/mailbox\/[0-9a-f-]{36}\/respond$/u.test(path)
}

function decodeCanonicalBase64Url(value: string): Buffer | null {
  try {
    const decoded = Buffer.from(value, 'base64url')
    return decoded.length > 0 && decoded.toString('base64url') === value ? decoded : null
  } catch {
    return null
  }
}

function sha256(value: Uint8Array): string {
  return createHash('sha256').update(value).digest('hex')
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value)
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error('NON_CANONICAL_NUMBER')
    return JSON.stringify(value)
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  if (typeof value !== 'object') throw new Error('NON_CANONICAL_VALUE')
  const object = value as Record<string, unknown>
  return `{${Object.keys(object).sort().map((key) => `${JSON.stringify(key)}:${canonicalJson(object[key])}`).join(',')}}`
}

function hashObjectV2(value: unknown): string {
  return sha256(Buffer.from(canonicalJson({ canonicalization: 'code_rei_canonical_json_v2', value }), 'utf8'))
}

function responseCommandId(command: unknown): unknown {
  if (!command || typeof command !== 'object' || Array.isArray(command)) return undefined
  const fields = command as Record<string, unknown>
  if (fields.kind === 'grant-authority.respond') return fields.request_message_id
  return fields.kind === 'commander_response.write.v2'
    ? (fields.response as { message?: { in_reply_to?: unknown } } | undefined)?.message?.in_reply_to
    : undefined
}

function validateDynamicCorrelation(
  request: KeyVaultSigningRequest,
  rawBody: Buffer,
  context: z.core.$RefinementCtx<KeyVaultSigningRequest>,
): void {
  let body: Record<string, unknown>
  try {
    const parsed: unknown = JSON.parse(rawBody.toString('utf8'))
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('not object')
    body = parsed as Record<string, unknown>
  } catch {
    context.addIssue({ code: 'custom', path: ['request_body_bytes_base64url'], message: 'body is not an object' })
    return
  }
  if (body.request_id !== request.request_id) {
    context.addIssue({ code: 'custom', path: ['request_id'], message: 'body request id mismatch' })
  }
  const command = body.command
  const approval = command && typeof command === 'object' && !Array.isArray(command)
    && (command as Record<string, unknown>).kind === 'commander_response.write.v2'
    && Object.hasOwn(command, 'approval_kind')
  if (approval || request.ipc_schema_version === 2) {
    const kind = (command as { approval_kind?: unknown } | undefined)?.approval_kind
    if (!approval || request.ipc_schema_version !== 2 ||
        !/^\/v2\/mailbox\/[0-9a-f-]{36}\/respond$/u.test(request.path) ||
        !['deletion', 'production_replacement', 'force_merge', 'money_or_contract'].some((value) => value === kind)) {
      context.addIssue({ code: 'custom', path: ['ipc_schema_version'], message: 'invalid approval binding' })
    }
  }
  const commanderResponse = /^\/v1\/mailbox\/([0-9a-f-]{36})\/respond$/u.exec(request.path)
  if (commanderResponse) {
    const message = body.message
    if (message === null || typeof message !== 'object' || Array.isArray(message) ||
        (message as Record<string, unknown>).in_reply_to !== commanderResponse[1]) {
      context.addIssue({ code: 'custom', path: ['message', 'in_reply_to'], message: 'dynamic id mismatch' })
    }
  }
  const dynamic = /^\/v2\/mailbox\/(?:deliveries\/)?([0-9a-f-]{36})\/(.+)$/u.exec(request.path)
  if (!dynamic) return
  const field = request.path.includes('/deliveries/') ? 'attempt_id'
    : request.path.endsWith('/respond') ? 'in_reply_to_message_id' : 'message_id'
  const id = request.path.endsWith('/respond') && Object.hasOwn(body, 'command')
    ? responseCommandId(command)
    : body[field]
  if (id !== dynamic[1]) {
    context.addIssue({ code: 'custom', path: ['path'], message: `dynamic ${field} mismatch` })
  }
}
