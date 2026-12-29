/**
 * Transport-neutral credential action boundary.
 *
 * This module does not authenticate a client and never accepts challenge headers. The caller must
 * supply the opaque value created by the broker transport verifier. Until that verifier is wired,
 * this slice proves request, dispatch, idempotency, and receipt behavior only.
 */

import { sha256, utf8 } from '../../core/encoding'

declare const authenticatedClientContextBrand: unique symbol

/** Nominal value whose production constructor belongs to the future broker transport verifier. */
export type AuthenticatedClientContext = Readonly<{
  clientId: string
  keyId: string
  keyGeneration: number
  registrationRef: string
  realm: string
  [authenticatedClientContextBrand]: true
}>

export interface CredentialUseRequestV1 {
  schemaVersion: 1
  requestId: string
  commandRevision: number
  bindingId: string
  taskId: string
  intentId: string
  purpose: string
  realm: string
  operationKey: string
  action: SiteLoginActionV1
}

export interface SiteLoginActionV1 {
  command: 'site_login'
  /** Non-secret origin only. Paths, query strings, fragments, and URL credentials are rejected. */
  args: { targetOrigin: string }
}

export interface RegisteredCredentialBinding {
  bindingId: string
  clientId: string
  keyId: string
  keyGeneration: number
  registrationRef: string
  taskId: string
  intentId: string
  purpose: string
  realm: string
  adapterId: string
  command: SiteLoginActionV1['command']
  grantId: string
  credentialAlias: string
}

/** Contains identifiers and an allowlisted action only. It never carries a credential value. */
export interface BrokerAdapterCommandV1 {
  bindingId: string
  taskId: string
  intentId: string
  purpose: string
  realm: string
  operationKey: string
  operationDigest: string
  action: SiteLoginActionV1
}

/** Registered during broker composition; a request cannot provide or replace this function. */
export interface RegisteredBrokerAdapter {
  readonly adapterId: string
  readonly command: SiteLoginActionV1['command']
  execute(command: BrokerAdapterCommandV1): Promise<unknown>
}

export type CredentialUseRefusal =
  | 'NOT_AUTHENTICATED'
  | 'SCHEMA_VERSION_UNKNOWN'
  | 'REQUEST_FIELD_NOT_ALLOWED'
  | 'REQUEST_ID_INVALID'
  | 'COMMAND_REVISION_INVALID'
  | 'BINDING_UNKNOWN'
  | 'CLIENT_UNKNOWN'
  | 'GENERATION_STALE'
  | 'WRONG_TASK'
  | 'WRONG_INTENT'
  | 'PURPOSE_MISMATCH'
  | 'REALM_MISMATCH'
  | 'ACTION_ARG_NOT_ALLOWED'
  | 'ACTION_ARG_SECRET_LIKE'
  | 'ADAPTER_UNKNOWN'
  | 'IDEMPOTENCY_CONFLICT'

export type EffectErrorCode =
  | 'RECEIPT_FIELD_NOT_ALLOWED'
  | 'ADAPTER_OUTCOME_UNKNOWN'
  | 'ADAPTER_EFFECT_UNVERIFIED'
  | 'ADAPTER_FAILED'

export interface SanitizedEffectReceiptV1 {
  readonly schemaVersion: 1
  readonly receiptId: string
  readonly clientId: string
  readonly keyGeneration: number
  readonly realm: string
  readonly operationKey: string
  readonly operationDigest: string
  readonly commandRevision: number
  readonly grantId: string
  readonly taskId: string
  readonly intentId: string
  readonly credentialAlias: string
  readonly outcome: 'OK' | 'AMBIGUOUS'
  readonly errorCode: EffectErrorCode | null
  readonly at: string
}

export type CredentialUseHandlerResult =
  | { readonly outcome: 'REFUSED'; readonly errorCode: CredentialUseRefusal }
  | { readonly outcome: 'RECORDED'; readonly receipt: SanitizedEffectReceiptV1 }

const REQUEST_KEYS = [
  'action',
  'bindingId',
  'commandRevision',
  'intentId',
  'operationKey',
  'purpose',
  'realm',
  'requestId',
  'schemaVersion',
  'taskId',
] as const
const ACTION_KEYS = ['args', 'command'] as const
const SITE_LOGIN_ARG_KEYS = ['targetOrigin'] as const
const ADAPTER_OK_KEYS = ['outcome'] as const
const BINDING_KEYS = [
  'adapterId',
  'bindingId',
  'clientId',
  'command',
  'credentialAlias',
  'grantId',
  'intentId',
  'keyGeneration',
  'keyId',
  'purpose',
  'realm',
  'registrationRef',
  'taskId',
] as const
const ADAPTER_OWN_KEYS = new Set(['adapterId', 'command', 'execute'])
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u
const NIL_UUID = '00000000-0000-0000-0000-000000000000'
const SAFE_IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$/u

type StoredOperation = Readonly<{
  operationDigest: string
  commandRevision: number
  result: Extract<CredentialUseHandlerResult, { outcome: 'RECORDED' }>
}>

type InFlightOperation = Readonly<{
  operationDigest: string
  commandRevision: number
  result: Promise<CredentialUseHandlerResult>
}>

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function hasExactKeys(value: Record<string, unknown>, expected: readonly string[]): boolean {
  const actual = Object.keys(value).sort()
  const wanted = [...expected].sort()
  return actual.length === wanted.length && actual.every((key, index) => key === wanted[index])
}

function isSafeIdentifier(value: unknown): value is string {
  return typeof value === 'string' && SAFE_IDENTIFIER.test(value)
}

function isCanonicalUuid(value: unknown): value is string {
  return typeof value === 'string' && value !== NIL_UUID && UUID.test(value)
}

function canonicalJson(value: unknown): string {
  if (value === null || typeof value === 'string' || typeof value === 'boolean') {
    return JSON.stringify(value)
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('NON_CANONICAL_NUMBER')
    return JSON.stringify(value)
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`
  if (isRecord(value)) {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`)
      .join(',')}}`
  }
  throw new Error('NON_CANONICAL_VALUE')
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')
}

/**
 * Digest of logical effect identity. Transport request id, nonce, transport time, body hash, and
 * the digest itself are deliberately absent, so a transport retry does not become a new effect.
 */
export async function operationDigestForRequest(request: CredentialUseRequestV1): Promise<string> {
  const projection = {
    action: request.action,
    bindingId: request.bindingId,
    intentId: request.intentId,
    operationKey: request.operationKey,
    purpose: request.purpose,
    realm: request.realm,
    taskId: request.taskId,
  }
  return toHex(await sha256(utf8(canonicalJson(projection))))
}

function refusal(errorCode: CredentialUseRefusal): CredentialUseHandlerResult {
  return Object.freeze({ outcome: 'REFUSED' as const, errorCode })
}

function contextLooksVerified(context: AuthenticatedClientContext): boolean {
  return (
    isCanonicalUuid(context.clientId) &&
    isSafeIdentifier(context.keyId) &&
    Number.isSafeInteger(context.keyGeneration) &&
    context.keyGeneration >= 1 &&
    isSafeIdentifier(context.registrationRef) &&
    isSafeIdentifier(context.realm)
  )
}

function snapshotContext(context: AuthenticatedClientContext): AuthenticatedClientContext | null {
  if (!isRecord(context)) return null
  return Object.freeze({
    clientId: context.clientId,
    keyId: context.keyId,
    keyGeneration: context.keyGeneration,
    registrationRef: context.registrationRef,
    realm: context.realm,
  }) as AuthenticatedClientContext
}

function snapshotRequest(
  request: CredentialUseRequestV1,
): { snapshot: CredentialUseRequestV1 } | { errorCode: CredentialUseRefusal } {
  if (!isRecord(request) || !hasExactKeys(request, REQUEST_KEYS)) {
    return { errorCode: 'REQUEST_FIELD_NOT_ALLOWED' }
  }
  const action = request.action
  if (!isRecord(action) || !hasExactKeys(action, ACTION_KEYS)) {
    return { errorCode: 'ACTION_ARG_NOT_ALLOWED' }
  }
  const args = action.args
  if (!isRecord(args) || !hasExactKeys(args, SITE_LOGIN_ARG_KEYS)) {
    return { errorCode: 'ACTION_ARG_NOT_ALLOWED' }
  }
  return {
    snapshot: Object.freeze({
      schemaVersion: request.schemaVersion,
      requestId: request.requestId,
      commandRevision: request.commandRevision,
      bindingId: request.bindingId,
      taskId: request.taskId,
      intentId: request.intentId,
      purpose: request.purpose,
      realm: request.realm,
      operationKey: request.operationKey,
      action: Object.freeze({
        command: action.command,
        args: Object.freeze({ targetOrigin: args.targetOrigin }),
      }),
    }) as CredentialUseRequestV1,
  }
}

function validateRequestShape(request: CredentialUseRequestV1): CredentialUseRefusal | null {
  if (!isRecord(request) || !hasExactKeys(request, REQUEST_KEYS)) return 'REQUEST_FIELD_NOT_ALLOWED'
  if (request.schemaVersion !== 1) return 'SCHEMA_VERSION_UNKNOWN'
  if (!isCanonicalUuid(request.requestId)) return 'REQUEST_ID_INVALID'
  if (!Number.isSafeInteger(request.commandRevision) || request.commandRevision < 1) {
    return 'COMMAND_REVISION_INVALID'
  }
  for (const value of [
    request.bindingId,
    request.taskId,
    request.intentId,
    request.purpose,
    request.realm,
    request.operationKey,
  ]) {
    if (!isSafeIdentifier(value)) return 'REQUEST_FIELD_NOT_ALLOWED'
  }
  if (!isRecord(request.action) || !hasExactKeys(request.action, ACTION_KEYS)) {
    return 'ACTION_ARG_NOT_ALLOWED'
  }
  if (request.action.command !== 'site_login') return 'ADAPTER_UNKNOWN'
  if (!isRecord(request.action.args) || !hasExactKeys(request.action.args, SITE_LOGIN_ARG_KEYS)) {
    return 'ACTION_ARG_NOT_ALLOWED'
  }
  const targetOrigin = request.action.args.targetOrigin
  if (typeof targetOrigin !== 'string') return 'ACTION_ARG_NOT_ALLOWED'
  try {
    const parsed = new URL(targetOrigin)
    if (parsed.protocol !== 'https:') return 'ACTION_ARG_NOT_ALLOWED'
    if (
      parsed.origin !== targetOrigin ||
      parsed.username !== '' ||
      parsed.password !== '' ||
      parsed.search !== '' ||
      parsed.hash !== '' ||
      parsed.pathname !== '/'
    ) {
      return 'ACTION_ARG_SECRET_LIKE'
    }
  } catch {
    return 'ACTION_ARG_NOT_ALLOWED'
  }
  return null
}

function snapshotBinding(binding: RegisteredCredentialBinding): RegisteredCredentialBinding {
  if (!isRecord(binding) || !hasExactKeys(binding, BINDING_KEYS)) {
    throw new Error('INVALID_BINDING_METADATA')
  }
  const snapshot = Object.freeze({
    bindingId: binding.bindingId,
    clientId: binding.clientId,
    keyId: binding.keyId,
    keyGeneration: binding.keyGeneration,
    registrationRef: binding.registrationRef,
    taskId: binding.taskId,
    intentId: binding.intentId,
    purpose: binding.purpose,
    realm: binding.realm,
    adapterId: binding.adapterId,
    command: binding.command,
    grantId: binding.grantId,
    credentialAlias: binding.credentialAlias,
  })
  if (
    !isSafeIdentifier(snapshot.bindingId) ||
    !isCanonicalUuid(snapshot.clientId) ||
    !isSafeIdentifier(snapshot.keyId) ||
    !Number.isSafeInteger(snapshot.keyGeneration) ||
    snapshot.keyGeneration < 1 ||
    !isSafeIdentifier(snapshot.registrationRef) ||
    !isSafeIdentifier(snapshot.taskId) ||
    !isSafeIdentifier(snapshot.intentId) ||
    !isSafeIdentifier(snapshot.purpose) ||
    !isSafeIdentifier(snapshot.realm) ||
    !isSafeIdentifier(snapshot.adapterId) ||
    snapshot.command !== 'site_login' ||
    !isCanonicalUuid(snapshot.grantId) ||
    !isSafeIdentifier(snapshot.credentialAlias)
  ) {
    throw new Error('INVALID_BINDING_METADATA')
  }
  return snapshot
}

function snapshotAdapter(adapter: RegisteredBrokerAdapter): RegisteredBrokerAdapter {
  if (!isRecord(adapter)) throw new Error('INVALID_ADAPTER_METADATA')
  const ownKeys = Reflect.ownKeys(adapter)
  if (
    ownKeys.some((key) => typeof key !== 'string' || !ADAPTER_OWN_KEYS.has(key)) ||
    !Object.hasOwn(adapter, 'adapterId') ||
    !Object.hasOwn(adapter, 'command') ||
    !isSafeIdentifier(adapter.adapterId) ||
    adapter.command !== 'site_login' ||
    typeof adapter.execute !== 'function'
  ) {
    throw new Error('INVALID_ADAPTER_METADATA')
  }
  return Object.freeze({
    adapterId: adapter.adapterId,
    command: adapter.command,
    execute: adapter.execute.bind(adapter),
  })
}

function adapterKey(adapterId: string, command: string): string {
  return `${adapterId}\u0000${command}`
}

function operationNamespace(
  context: AuthenticatedClientContext,
  request: CredentialUseRequestV1,
): string {
  return canonicalJson([
    context.clientId,
    context.keyGeneration,
    request.realm,
    request.operationKey,
  ])
}

/**
 * The wire caller can only call `handle(context, request)`. Adapter functions are fixed when the
 * broker composes this handler and cannot be supplied or replaced per request.
 */
export class BrokerCredentialUseHandler {
  readonly #bindings = new Map<string, RegisteredCredentialBinding>()
  readonly #adapters = new Map<string, RegisteredBrokerAdapter>()
  readonly #operations = new Map<string, StoredOperation>()
  readonly #inFlight = new Map<string, InFlightOperation>()

  constructor(options: {
    bindings: readonly RegisteredCredentialBinding[]
    adapters: readonly RegisteredBrokerAdapter[]
  }) {
    for (const rawBinding of options.bindings) {
      const binding = snapshotBinding(rawBinding)
      if (this.#bindings.has(binding.bindingId)) throw new Error('DUPLICATE_BINDING')
      this.#bindings.set(binding.bindingId, binding)
    }
    for (const rawAdapter of options.adapters) {
      const adapter = snapshotAdapter(rawAdapter)
      const key = adapterKey(adapter.adapterId, adapter.command)
      if (this.#adapters.has(key)) throw new Error('DUPLICATE_ADAPTER')
      this.#adapters.set(key, adapter)
    }
  }

  async handle(
    context: AuthenticatedClientContext,
    request: CredentialUseRequestV1,
  ): Promise<CredentialUseHandlerResult> {
    const contextSnapshot = snapshotContext(context)
    if (contextSnapshot === null || !contextLooksVerified(contextSnapshot)) {
      return refusal('NOT_AUTHENTICATED')
    }
    const requestSnapshotResult = snapshotRequest(request)
    if ('errorCode' in requestSnapshotResult) return refusal(requestSnapshotResult.errorCode)
    const requestSnapshot = requestSnapshotResult.snapshot
    const shapeError = validateRequestShape(requestSnapshot)
    if (shapeError !== null) return refusal(shapeError)

    const binding = this.#bindings.get(requestSnapshot.bindingId)
    if (binding === undefined) return refusal('BINDING_UNKNOWN')
    if (
      binding.clientId !== contextSnapshot.clientId ||
      binding.keyId !== contextSnapshot.keyId ||
      binding.registrationRef !== contextSnapshot.registrationRef
    ) {
      return refusal('CLIENT_UNKNOWN')
    }
    if (binding.keyGeneration !== contextSnapshot.keyGeneration) return refusal('GENERATION_STALE')
    if (binding.taskId !== requestSnapshot.taskId) return refusal('WRONG_TASK')
    if (binding.intentId !== requestSnapshot.intentId) return refusal('WRONG_INTENT')
    if (binding.purpose !== requestSnapshot.purpose) return refusal('PURPOSE_MISMATCH')
    if (
      binding.realm !== requestSnapshot.realm ||
      contextSnapshot.realm !== requestSnapshot.realm
    ) {
      return refusal('REALM_MISMATCH')
    }
    if (binding.command !== requestSnapshot.action.command) return refusal('ADAPTER_UNKNOWN')

    const adapter = this.#adapters.get(adapterKey(binding.adapterId, binding.command))
    if (adapter === undefined) return refusal('ADAPTER_UNKNOWN')

    const operationDigest = await operationDigestForRequest(requestSnapshot)
    const namespace = operationNamespace(contextSnapshot, requestSnapshot)
    const existing = this.#operations.get(namespace)
    if (existing !== undefined) {
      if (
        existing.operationDigest !== operationDigest ||
        existing.commandRevision !== requestSnapshot.commandRevision
      ) {
        return refusal('IDEMPOTENCY_CONFLICT')
      }
      return existing.result
    }

    const inFlight = this.#inFlight.get(namespace)
    if (inFlight !== undefined) {
      if (
        inFlight.operationDigest !== operationDigest ||
        inFlight.commandRevision !== requestSnapshot.commandRevision
      ) {
        return refusal('IDEMPOTENCY_CONFLICT')
      }
      return inFlight.result
    }

    const pending = this.#executeAndRecord({
      adapter,
      binding,
      context: contextSnapshot,
      request: requestSnapshot,
      operationDigest,
      namespace,
    }).finally(() => {
      this.#inFlight.delete(namespace)
    })
    this.#inFlight.set(
      namespace,
      Object.freeze({
        operationDigest,
        commandRevision: requestSnapshot.commandRevision,
        result: pending,
      }),
    )
    return pending
  }

  async #executeAndRecord(options: {
    adapter: RegisteredBrokerAdapter
    binding: RegisteredCredentialBinding
    context: AuthenticatedClientContext
    request: CredentialUseRequestV1
    operationDigest: string
    namespace: string
  }): Promise<CredentialUseHandlerResult> {
    const { adapter, binding, context, request, operationDigest, namespace } = options
    const command: BrokerAdapterCommandV1 = Object.freeze({
      bindingId: request.bindingId,
      taskId: request.taskId,
      intentId: request.intentId,
      purpose: request.purpose,
      realm: request.realm,
      operationKey: request.operationKey,
      operationDigest,
      action: Object.freeze({
        command: request.action.command,
        args: Object.freeze({ targetOrigin: request.action.args.targetOrigin }),
      }),
    })

    let outcome: SanitizedEffectReceiptV1['outcome'] = 'AMBIGUOUS'
    let errorCode: EffectErrorCode | null = 'ADAPTER_EFFECT_UNVERIFIED'
    try {
      const adapterResult = await adapter.execute(command)
      if (!isRecord(adapterResult) || adapterResult.outcome !== 'OK') {
        outcome = 'AMBIGUOUS'
        errorCode = 'ADAPTER_OUTCOME_UNKNOWN'
      } else if (!hasExactKeys(adapterResult, ADAPTER_OK_KEYS)) {
        outcome = 'AMBIGUOUS'
        errorCode = 'RECEIPT_FIELD_NOT_ALLOWED'
      }
    } catch {
      outcome = 'AMBIGUOUS'
      errorCode = 'ADAPTER_FAILED'
    }

    const receipt: SanitizedEffectReceiptV1 = Object.freeze({
      schemaVersion: 1,
      receiptId: crypto.randomUUID(),
      clientId: context.clientId,
      keyGeneration: context.keyGeneration,
      realm: request.realm,
      operationKey: request.operationKey,
      operationDigest,
      commandRevision: request.commandRevision,
      grantId: binding.grantId,
      taskId: request.taskId,
      intentId: request.intentId,
      credentialAlias: binding.credentialAlias,
      outcome,
      errorCode,
      at: new Date().toISOString(),
    })
    const result = Object.freeze({ outcome: 'RECORDED' as const, receipt })
    this.#operations.set(
      namespace,
      Object.freeze({
        operationDigest,
        commandRevision: request.commandRevision,
        result,
      }),
    )
    return result
  }
}
