import { createHash, createPublicKey, verify } from 'node:crypto'
import { canonicalSigningBytes } from './signing-canonical.js'
import {
  createBrokerExpiredRefusal,
  durableSigningRequestSha256,
  signingCorrelation,
  terminalMatchesRequest,
  type KeyVaultSigningAckV1,
  type KeyVaultSigningRequest,
  type KeyVaultSigningTerminalV1,
  type KeyVaultSignerSessionProjectionV1,
  type KeyVaultStoredSigningTerminalV1,
} from './signing-contract.js'
import {
  SIGNING_PRODUCER_APP_ID,
  SigningQueue,
  SigningQueueError,
  type SigningRecord,
} from './signing-queue.js'

export class SigningServiceError extends Error {
  constructor(readonly code:
    | 'INVALID_INPUT'
    | 'NOT_FOUND'
    | 'CONFLICT'
    | 'QUEUE_FULL'
    | 'STATE_UNAVAILABLE') {
    super(code)
    this.name = 'SigningServiceError'
  }
}

type Binding = {
  correlationId: string
  canonicalSha256: string
  signingKeyId: string
  challengeEpoch: number
  deadlineUnixMs: number
}

type SessionGeneration = {
  unlockEpoch: number
  signerBindingRevision: number
}

const LOCKED_SESSION: KeyVaultSignerSessionProjectionV1 = {
  schema_version: 1,
  kind: 'key_vault.signer_session.locked',
}

const MAX_PENDING_REQUESTS = 64
// Leave room for the HTTP headers inside the desktop broker client's 128 KiB read limit.
const MAX_PENDING_BODY_BYTES = 120 * 1024

function sessionGeneration(projection: KeyVaultSignerSessionProjectionV1): SessionGeneration | null {
  if (projection.kind === 'key_vault.signer_session.unlocked') {
    return { unlockEpoch: projection.unlock_epoch, signerBindingRevision: projection.signer_binding_revision }
  }
  if (projection.unlock_epoch === undefined || projection.signer_binding_revision === undefined) return null
  return { unlockEpoch: projection.unlock_epoch, signerBindingRevision: projection.signer_binding_revision }
}

function compareGeneration(left: SessionGeneration, right: SessionGeneration): number {
  if (left.unlockEpoch !== right.unlockEpoch) return left.unlockEpoch - right.unlockEpoch
  return left.signerBindingRevision - right.signerBindingRevision
}

function signatureMatchesSession(
  request: KeyVaultSigningRequest,
  terminal: Extract<KeyVaultSigningTerminalV1, { kind: 'key_vault.signing.result' }>,
  session: KeyVaultSignerSessionProjectionV1,
): boolean {
  if (session.kind !== 'key_vault.signer_session.unlocked' ||
      session.signer_session_id !== request.signer_session_id ||
      session.unlock_epoch !== request.unlock_epoch ||
      session.signer_binding_revision !== request.signer_binding_revision ||
      session.signer_binding_sha256 !== request.signer_binding_sha256 ||
      session.key_id !== request.key_id) return false

  const publicKey = Buffer.from(session.public_key_base64url, 'base64url')
  const canonical = canonicalSigningBytes(request)
  if (createHash('sha256').update(publicKey).digest('hex') !== terminal.public_key_sha256 ||
      createHash('sha256').update(canonical).digest('hex') !== request.canonical_request_sha256) return false
  const signature = Buffer.from(terminal.signature_base64url, 'base64url')
  if (signature.length !== 64 || signature.toString('base64url') !== terminal.signature_base64url) return false

  const key = createPublicKey({
    key: { kty: 'OKP', crv: 'Ed25519', x: session.public_key_base64url },
    format: 'jwk',
  })
  return verify(null, canonical, key, signature)
}

export class SigningBrokerService {
  private readonly volatileRequests = new Map<string, KeyVaultSigningRequest>()
  private readonly terminals = new Map<string, KeyVaultStoredSigningTerminalV1>()
  private session: KeyVaultSignerSessionProjectionV1 = LOCKED_SESSION
  private applied: SessionGeneration = { unlockEpoch: 0, signerBindingRevision: 0 }

  constructor(private readonly queue: SigningQueue) {}

  publishSession(projection: KeyVaultSignerSessionProjectionV1): KeyVaultSignerSessionProjectionV1 {
    const incoming = sessionGeneration(projection)
    if (projection.kind === 'key_vault.signer_session.locked') {
      if (incoming === null && this.session.kind === 'key_vault.signer_session.unlocked') {
        return this.session
      }
      if (incoming !== null && this.session.kind === 'key_vault.signer_session.unlocked') {
        const current = sessionGeneration(this.session)
        if (current !== null && compareGeneration(incoming, current) < 0) return this.session
      }
      if (incoming !== null && compareGeneration(incoming, this.applied) > 0) this.applied = incoming
      this.session = LOCKED_SESSION
      return this.session
    }
    if (incoming === null || compareGeneration(incoming, this.applied) <= 0) return this.session
    if (this.session.kind === 'key_vault.signer_session.unlocked' &&
        (this.session.key_id !== projection.key_id ||
         this.session.public_key_base64url !== projection.public_key_base64url)) {
      throw new SigningServiceError('CONFLICT')
    }
    this.applied = incoming
    this.session = projection
    return this.session
  }

  readSession(): KeyVaultSignerSessionProjectionV1 {
    return this.session
  }

  enqueue(request: KeyVaultSigningRequest): { created: boolean; request_id: string; state: string } {
    const binding = this.binding(request)
    try {
      const existing = this.volatileRequests.get(request.request_id)
      if (existing && durableSigningRequestSha256(existing) !== binding.canonicalSha256) {
        throw new SigningServiceError('CONFLICT')
      }
      if (!existing && request.deadline_unix_ms >= Date.now()) {
        const requests = this.pending()
        if (requests.length >= MAX_PENDING_REQUESTS ||
            Buffer.byteLength(JSON.stringify({ requests: [...requests, request] })) > MAX_PENDING_BODY_BYTES) {
          throw new SigningServiceError('QUEUE_FULL')
        }
      }
      const bound = this.queue.bind({ ...binding, ownerAppId: SIGNING_PRODUCER_APP_ID })
      if (!existing) this.volatileRequests.set(request.request_id, request)
      this.captureBrokerExpiry(request, bound.record)
      return { created: bound.created, request_id: request.request_id, state: bound.record.state }
    } catch (error) {
      throw translateQueueError(error)
    }
  }

  pending(): KeyVaultSigningRequest[] {
    const result: KeyVaultSigningRequest[] = []
    for (const request of [...this.volatileRequests.values()]) {
      let record: SigningRecord | null
      try {
        record = this.queue.pendingResult(this.binding(request))
      } catch (error) {
        // The queue swept this finished record (deadline + retention passed). Forget the
        // in-memory copy too, so one swept request cannot fail the whole listing.
        if (error instanceof SigningQueueError && error.code === 'CORRELATION_NOT_FOUND') {
          this.volatileRequests.delete(request.request_id)
          this.terminals.delete(request.request_id)
          continue
        }
        throw translateQueueError(error)
      }
      this.captureBrokerExpiry(request, record)
      if (record === null) result.push(request)
    }
    return result.sort((left, right) => left.issued_at_unix_ms - right.issued_at_unix_ms ||
      left.request_id.localeCompare(right.request_id))
  }

  submitTerminal(terminal: KeyVaultSigningTerminalV1): { created: boolean; terminal: KeyVaultSigningTerminalV1 } {
    const request = this.volatileRequests.get(terminal.request_id)
    if (!request) throw new SigningServiceError('NOT_FOUND')
    if (!terminalMatchesRequest(request, terminal)) throw new SigningServiceError('CONFLICT')
    const current = this.terminals.get(terminal.request_id)
    if (current && current.result_sha256 !== terminal.result_sha256) throw new SigningServiceError('CONFLICT')
    if (!current && terminal.kind === 'key_vault.signing.result' &&
        !signatureMatchesSession(request, terminal, this.session)) {
      throw new SigningServiceError('CONFLICT')
    }
    const binding = this.binding(request)
    try {
      const applied = terminal.kind === 'key_vault.signing.result'
        ? this.queue.submitSigned({
            ...binding,
            signatureB64: Buffer.from(terminal.signature_base64url, 'base64url').toString('base64'),
            signedByKeyId: terminal.key_id,
            signedAtEpoch: terminal.unlock_epoch,
          })
        : this.queue.submitRefused({ ...binding, refusal: terminal.reason })
      this.terminals.set(terminal.request_id, terminal)
      return { created: applied.created, terminal }
    } catch (error) {
      throw translateQueueError(error)
    }
  }

  readback(requestId: string): Record<string, unknown> | KeyVaultStoredSigningTerminalV1 {
    const request = this.volatileRequests.get(requestId)
    if (!request) throw new SigningServiceError('NOT_FOUND')
    const terminal = this.terminals.get(requestId)
    if (terminal) return terminal
    const record = this.readQueue(request)
    this.captureBrokerExpiry(request, record)
    const expired = this.terminals.get(requestId)
    if (expired) return expired
    if (record !== null) throw new SigningServiceError('STATE_UNAVAILABLE')
    const correlation = signingCorrelation(request)
    return {
      schema_version: correlation.schema_version,
      kind: 'key_vault.signing.pending',
      signer_session_id: correlation.signer_session_id,
      lease_session_id: correlation.lease_session_id,
      unlock_epoch: correlation.unlock_epoch,
      signer_binding_revision: correlation.signer_binding_revision,
      signer_binding_sha256: correlation.signer_binding_sha256,
      request_id: correlation.request_id,
    }
  }

  acknowledge(ack: KeyVaultSigningAckV1): Record<string, unknown> {
    const request = this.volatileRequests.get(ack.request_id)
    const terminal = this.terminals.get(ack.request_id)
    if (!request || !terminal) throw new SigningServiceError('NOT_FOUND')
    for (const key of ['signer_session_id', 'lease_session_id', 'unlock_epoch',
      'signer_binding_revision', 'signer_binding_sha256'] as const) {
      if (ack[key] !== request[key]) throw new SigningServiceError('CONFLICT')
    }
    if (ack.result_sha256 !== terminal.result_sha256) throw new SigningServiceError('CONFLICT')
    try {
      const applied = this.queue.ack(this.binding(request))
      return { ...ack, kind: 'key_vault.signing.ack.result', applied: true,
        disposition: applied.created ? 'ACKNOWLEDGED' : 'ALREADY_ACKNOWLEDGED' }
    } catch (error) {
      throw translateQueueError(error)
    }
  }

  private binding(request: KeyVaultSigningRequest): Binding {
    return {
      correlationId: request.request_id,
      canonicalSha256: durableSigningRequestSha256(request),
      signingKeyId: request.key_id,
      challengeEpoch: request.unlock_epoch,
      deadlineUnixMs: request.deadline_unix_ms,
    }
  }

  private readQueue(request: KeyVaultSigningRequest): SigningRecord | null {
    try {
      return this.queue.result(this.binding(request))
    } catch (error) {
      throw translateQueueError(error)
    }
  }

  private captureBrokerExpiry(request: KeyVaultSigningRequest, record: SigningRecord | null): void {
    if (record?.state !== 'refused' || record.refusal !== 'EXPIRED') return
    const terminal = createBrokerExpiredRefusal(request)
    const existing = this.terminals.get(request.request_id)
    if (existing && existing.result_sha256 !== terminal.result_sha256) {
      throw new SigningServiceError('STATE_UNAVAILABLE')
    }
    this.terminals.set(request.request_id, terminal)
  }
}

function translateQueueError(error: unknown): Error {
  if (error instanceof SigningServiceError) return error
  if (!(error instanceof SigningQueueError)) return new SigningServiceError('STATE_UNAVAILABLE')
  if (error.code === 'CORRELATION_NOT_FOUND') return new SigningServiceError('NOT_FOUND')
  if (error.code === 'CORRELATION_CONFLICT' || error.code === 'OWNER_MISMATCH' ||
      error.code === 'INVALID_STATE_TRANSITION') return new SigningServiceError('CONFLICT')
  if (error.code === 'INVALID_INPUT') return new SigningServiceError('INVALID_INPUT')
  return new SigningServiceError('STATE_UNAVAILABLE')
}
