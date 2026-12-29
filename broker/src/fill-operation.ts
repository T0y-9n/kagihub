// §25.10.14 fill state machine. One-shot, 30s, no credential values in receipts.
import { createHash } from 'node:crypto'

export const FILL_TTL_MS = 30_000
export type FillPhase = 'ISSUED' | 'FOCUS_CONFIRMED' | 'INJECTING' | 'COMPLETED' | 'FAILED' | 'EXPIRED'
export type FillResultCode =
  | 'OK'
  | 'LOCKED'
  | 'SHARE_REVOKED'
  | 'DEVICE_NOT_REGISTERED'
  | 'DEVICE_REVOKED'
  | 'CAPSULE_NOT_READY'
  | 'ORIGIN_MISMATCH'
  | 'TAB_CHANGED'
  | 'MACRO_REQUIRED'
  | 'FIELD_NOT_FOUND'
  | 'HOST_UNAVAILABLE'
  | 'NETWORK_REQUIRED'
  | 'EXPIRED'
  | 'CONFLICT'
  | 'ACCESS_MODE_FORBIDS_READ'

export interface CredentialUseRequest {
  operation_key: string
  entry_ref: string
  target: 'active_tab'
  tab_id: number
  top_frame_origin: string
  frame_id?: number
}

export interface FillReceipt {
  operation_id: string
  share_id: string | null
  recipient_device_id: string | null
  origin: string
  started_at: string
  completed_at: string | null
  result_code: FillResultCode | null
  request_hash: string
  result_hash: string | null
}

export interface FillOperation {
  phase: FillPhase
  request: CredentialUseRequest
  requestHash: string
  startedAt: number
  receipt: FillReceipt
}

const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu
const HTTPS_ORIGIN = /^https:\/\/[^/]+$/u

export function requestHash(request: CredentialUseRequest): string {
  return createHash('sha256').update(JSON.stringify([
    1,
    request.operation_key,
    request.entry_ref,
    request.target,
    request.tab_id,
    request.top_frame_origin,
    request.frame_id ?? null,
  ])).digest('hex')
}

export function parseCredentialUseRequest(value: unknown): CredentialUseRequest {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new FillProtocolError('INVALID_REQUEST')
  const rec = value as Record<string, unknown>
  const allowed = new Set(['type', 'operation_key', 'entry_ref', 'target', 'tab_id', 'top_frame_origin', 'frame_id'])
  for (const key of Object.keys(rec)) {
    if (!allowed.has(key)) throw new FillProtocolError('INVALID_REQUEST')
  }
  if (typeof rec.operation_key !== 'string' || !UUID_V4.test(rec.operation_key)) {
    throw new FillProtocolError('INVALID_REQUEST')
  }
  if (typeof rec.entry_ref !== 'string' || !UUID_V4.test(rec.entry_ref)) {
    throw new FillProtocolError('INVALID_REQUEST')
  }
  if (rec.target !== 'active_tab') throw new FillProtocolError('INVALID_REQUEST')
  if (!Number.isInteger(rec.tab_id) || Number(rec.tab_id) < 0) throw new FillProtocolError('INVALID_REQUEST')
  if (typeof rec.top_frame_origin !== 'string' || !HTTPS_ORIGIN.test(rec.top_frame_origin)) {
    throw new FillProtocolError('ORIGIN_MISMATCH')
  }
  const frameId = rec.frame_id
  if (frameId !== undefined && (!Number.isInteger(frameId) || Number(frameId) < 0)) {
    throw new FillProtocolError('INVALID_REQUEST')
  }
  return {
    operation_key: rec.operation_key,
    entry_ref: rec.entry_ref,
    target: 'active_tab',
    tab_id: Number(rec.tab_id),
    top_frame_origin: rec.top_frame_origin,
    ...(frameId === undefined ? {} : { frame_id: Number(frameId) }),
  }
}

export class FillProtocolError extends Error {
  constructor(public readonly resultCode: FillResultCode | 'INVALID_REQUEST') {
    super(resultCode)
    this.name = 'FillProtocolError'
  }
}

export class FillOperationTable {
  private readonly operations = new Map<string, FillOperation>()

  issue(request: CredentialUseRequest, now = Date.now(), shareId: string | null = null, deviceId: string | null = null): FillOperation {
    const hash = requestHash(request)
    const existing = this.operations.get(request.operation_key)
    if (existing) {
      this.expireIfNeeded(existing, now)
      if (existing.requestHash !== hash) throw new FillProtocolError('CONFLICT')
      return existing
    }
    const started = new Date(now).toISOString()
    const operation: FillOperation = {
      phase: 'ISSUED',
      request,
      requestHash: hash,
      startedAt: now,
      receipt: {
        operation_id: request.operation_key,
        share_id: shareId,
        recipient_device_id: deviceId,
        origin: request.top_frame_origin,
        started_at: started,
        completed_at: null,
        result_code: null,
        request_hash: hash,
        result_hash: null,
      },
    }
    this.operations.set(request.operation_key, operation)
    return operation
  }

  replay(request: CredentialUseRequest, now = Date.now()): FillOperation | undefined {
    const operation = this.get(request.operation_key, now)
    if (!operation) return undefined
    if (operation.requestHash !== requestHash(request)) throw new FillProtocolError('CONFLICT')
    return operation
  }

  bindAuthority(operationKey: string, shareId: string | null, deviceId: string | null): FillOperation {
    const operation = this.operations.get(operationKey)
    if (!operation || operation.phase !== 'ISSUED') throw new FillProtocolError('CONFLICT')
    if ((operation.receipt.share_id !== null && operation.receipt.share_id !== shareId) ||
      (operation.receipt.recipient_device_id !== null && operation.receipt.recipient_device_id !== deviceId)) {
      throw new FillProtocolError('CONFLICT')
    }
    operation.receipt.share_id = shareId
    operation.receipt.recipient_device_id = deviceId
    return operation
  }

  advance(operationKey: string, next: FillPhase, now = Date.now(), resultCode: FillResultCode | null = null): FillOperation {
    const operation = this.operations.get(operationKey)
    if (!operation) throw new FillProtocolError('INVALID_REQUEST')
    this.expireIfNeeded(operation, now)
    if (operation.phase === 'COMPLETED' || operation.phase === 'FAILED' || operation.phase === 'EXPIRED') {
      throw new FillProtocolError('CONFLICT')
    }
    const legal = (operation.phase === 'ISSUED' && next === 'FOCUS_CONFIRMED') ||
      (operation.phase === 'FOCUS_CONFIRMED' && next === 'INJECTING') ||
      (operation.phase === 'INJECTING' && next === 'INJECTING') ||
      (operation.phase === 'INJECTING' && next === 'COMPLETED') ||
      next === 'FAILED' || next === 'EXPIRED'
    if (!legal) throw new FillProtocolError('CONFLICT')
    operation.phase = next
    if (next === 'COMPLETED' || next === 'FAILED' || next === 'EXPIRED') {
      operation.receipt.result_code = resultCode ?? (next === 'COMPLETED' ? 'OK' : next === 'EXPIRED' ? 'EXPIRED' : 'HOST_UNAVAILABLE')
      operation.receipt.completed_at = new Date(now).toISOString()
      operation.receipt.result_hash = createHash('sha256').update(JSON.stringify([
        operation.receipt.operation_id,
        operation.receipt.result_code,
        operation.receipt.completed_at,
      ])).digest('hex')
    }
    return operation
  }

  fail(operationKey: string, resultCode: FillResultCode, now = Date.now()): FillOperation {
    return this.advance(operationKey, resultCode === 'EXPIRED' ? 'EXPIRED' : 'FAILED', now, resultCode)
  }

  get(operationKey: string, now = Date.now()): FillOperation | undefined {
    const operation = this.operations.get(operationKey)
    if (!operation) return undefined
    this.expireIfNeeded(operation, now)
    return operation
  }

  private expireIfNeeded(operation: FillOperation, now: number): void {
    if (operation.phase === 'COMPLETED' || operation.phase === 'FAILED' || operation.phase === 'EXPIRED') return
    if (now - operation.startedAt <= FILL_TTL_MS) return
    operation.phase = 'EXPIRED'
    operation.receipt.result_code = 'EXPIRED'
    operation.receipt.completed_at = new Date(now).toISOString()
    operation.receipt.result_hash = createHash('sha256').update(JSON.stringify([
      operation.receipt.operation_id, 'EXPIRED', operation.receipt.completed_at,
    ])).digest('hex')
  }
}

export function receiptWithoutSecrets(receipt: FillReceipt): FillReceipt {
  return {
    operation_id: receipt.operation_id,
    share_id: receipt.share_id,
    recipient_device_id: receipt.recipient_device_id,
    origin: receipt.origin,
    started_at: receipt.started_at,
    completed_at: receipt.completed_at,
    result_code: receipt.result_code,
    request_hash: receipt.request_hash,
    result_hash: receipt.result_hash,
  }
}
