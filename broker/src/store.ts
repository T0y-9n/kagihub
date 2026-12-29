import { randomBytes, timingSafeEqual } from 'node:crypto'
import type { SearchCandidate, SearchCandidateResult } from '../../shared/search-contract.js'
import { scoreSearchMetadata } from './search-match.js'
import type {
  ActiveTabBinding,
  AppHandoff,
  AppIdentity,
  BrokerRequest,
  BrokerSession,
  CandidateHandle,
  CardFillExpectation,
  CardFillRequest,
  FillErrorCode,
  FillRequest,
  HandoffErrorCode,
  HandoffMatch,
  HandoffPurpose,
  HandoffState,
  PendingHandoff,
  PendingBrokerRequest,
  PublicRotation,
  PublicCandidate,
  PublicRequestStatus,
  RegisteredApp,
  RotationState,
  SessionEntry,
  UseOnlyCredentialRequest,
} from './types.js'
import { hasAsciiControlCharacter, normalizeBrowserLoginUrl } from './url-policy.js'

const MAX_SESSION_MS = 15 * 60 * 1000
const HANDLE_TTL_MS = 60 * 1000
const REQUEST_TTL_MS = 60 * 1000
const MAX_CANDIDATES = 10
const MAX_PENDING_REQUESTS = 3
const MAX_TOTAL_PENDING_HANDOFFS = 15
const MAX_REQUESTS_PER_MINUTE = 5
const TERMINAL_RETENTION_MS = 5 * 60 * 1000
const CLI_APP_ID = 'key-vault-cli'
/** kv asks for its status several times a second; this long without a question means the run ended. */
const CLI_GONE_AFTER_MS = 3_000
const MAX_APP_REGISTRATION_MS = 24 * 60 * 60 * 1000
const HANDOFF_TTL_MS = 120 * 1000
// Contract §8.2: Mail-Thunder may die between the provider password change and its verification, so the
// rotation stays reportable far longer than the 5 minute terminal retention of the handoff itself.
const ROTATION_REPORT_WINDOW_MS = 24 * 60 * 60 * 1000
const ROTATION_RETENTION_MS = 24 * 60 * 60 * 1000

function copyHandoffMatch(match: HandoffMatch): HandoffMatch {
  return {
    email: match.email,
    hosts: [...match.hosts],
    ...(match.profileHint === undefined ? {} : { profileHint: match.profileHint }),
    ...(match.fieldHints === undefined ? {} : { fieldHints: [...match.fieldHints] }),
  }
}

export class BrokerError extends Error {
  constructor(public readonly code: string) {
    super(code)
    this.name = 'BrokerError'
  }
}

function opaqueId(): string {
  return randomBytes(32).toString('base64url')
}

function safeEqual(left: string, right: string): boolean {
  const leftBuffer = Buffer.from(left)
  const rightBuffer = Buffer.from(right)
  return leftBuffer.length === rightBuffer.length && timingSafeEqual(leftBuffer, rightBuffer)
}

export class BrokerStore {
  private readonly sessions = new Map<string, BrokerSession>()
  private readonly handles = new Map<string, CandidateHandle>()
  private readonly requests = new Map<string, BrokerRequest>()
  private readonly requestTimes: number[] = []
  private readonly handoffRequestTimes: { appId: string; at: number }[] = []
  private readonly apps = new Map<string, RegisteredApp>()
  private readonly handoffs = new Map<string, AppHandoff>()
  private activeSessionId: string | undefined

  constructor(private readonly now: () => number = Date.now) {}

  createSession(activeTab: ActiveTabBinding, entries: SessionEntry[], requestedExpiresAt: number): BrokerSession {
    const now = this.now()
    if (requestedExpiresAt <= now) throw new BrokerError('INVALID_EXPIRY')
    if (this.activeSessionId) this.revokeSession(this.activeSessionId)
    const session: BrokerSession = {
      id: opaqueId(),
      activeTab,
      entries,
      createdAt: now,
      expiresAt: Math.min(requestedExpiresAt, now + MAX_SESSION_MS),
    }
    this.sessions.set(session.id, session)
    this.activeSessionId = session.id
    return session
  }

  revokeSession(sessionId: string): boolean {
    const removed = this.sessions.delete(sessionId)
    if (this.activeSessionId === sessionId) this.activeSessionId = undefined
    for (const [id, handle] of this.handles) {
      if (handle.sessionId === sessionId) this.handles.delete(id)
    }
    for (const request of this.requests.values()) {
      const belongsToSession = 'sessionId' in request
        ? request.sessionId === sessionId
        : request.kind === 'credential_use' && request.executorSessionId === sessionId
      if (belongsToSession && !this.isTerminal(request.state)) {
        request.state = 'ABORTED'
        request.terminalAt = this.now()
      }
    }
    return removed
  }

  candidatesForActiveTab(): PublicCandidate[] {
    this.cleanup()
    const session = this.activeSession()
    const entries = session.entries
      .filter((entry) => entry.origins.includes(session.activeTab.origin))
      .slice(0, MAX_CANDIDATES)
    const now = this.now()
    const existing = new Map(
      [...this.handles.values()]
        .filter((handle) => handle.sessionId === session.id && !handle.consumed && handle.expiresAt > now)
        .map((handle) => [handle.entryId, handle]),
    )
    return entries.map((entry, index) => {
      const handle = existing.get(entry.id) ?? this.createHandle(session, entry.id, now)
      return {
        handle: handle.id,
        siteOrigin: handle.origin,
        candidateLabel: `candidate-${index + 1}`,
        matchReason: 'exact_origin',
        expiresAt: handle.expiresAt,
      }
    })
  }

  searchCandidates(query: string): SearchCandidateResult {
    this.cleanup()
    const session = this.activeSession()
    const term = query.normalize('NFKC').trim()
    if (!term || term.length > 256) throw new BrokerError('INVALID_REQUEST')
    const entries = session.entries.filter(entry => entry.origins.includes(session.activeTab.origin)).slice(0, MAX_CANDIDATES)
    const matched: Array<{ candidate: SearchCandidate; score: number }> = []
    entries.forEach((entry, index) => {
      const metadata = entry.searchMetadata
      if (!metadata) throw new BrokerError('SEARCH_METADATA_UNAVAILABLE')
      const match = scoreSearchMetadata(term, metadata)
      const [first, ...rest] = match?.reasons ?? []
      if (match && first) matched.push({ candidate: { candidateLabel: `candidate-${index + 1}`, reasons: [first, ...rest] }, score: match.score })
    })
    const [first, second, ...rest] = matched.sort((a, b) => b.score - a.score).map(match => match.candidate)
    if (!first) return { state: 'none', candidates: [] }
    if (!second) return { state: 'single', candidates: [first] }
    return { state: 'multiple', candidates: [first, second, ...rest] }
  }

  private createHandle(session: BrokerSession, entryId: string, now: number): CandidateHandle {
    const handle: CandidateHandle = {
      id: opaqueId(),
      sessionId: session.id,
      entryId,
      origin: session.activeTab.origin,
      createdAt: now,
      expiresAt: Math.min(now + HANDLE_TTL_MS, session.expiresAt),
      consumed: false,
    }
    this.handles.set(handle.id, handle)
    return handle
  }

  requestFill(handleId: string): PublicRequestStatus {
    this.cleanup()
    const handle = this.handles.get(handleId)
    if (!handle || handle.consumed || handle.expiresAt <= this.now()) throw new BrokerError('INVALID_HANDLE')
    const session = this.sessions.get(handle.sessionId)
    if (!session || session.id !== this.activeSessionId || session.expiresAt <= this.now()) {
      throw new BrokerError('SESSION_EXPIRED')
    }
    if (!safeEqual(handle.origin, session.activeTab.origin)) throw new BrokerError('ACTIVE_TAB_CHANGED')
    const pending = [...this.requests.values()].filter((request) => !this.isTerminal(request.state))
    const now = this.assertQueueAndRate(pending.length)
    handle.consumed = true
    this.handles.delete(handle.id)

    const request: FillRequest = {
      id: opaqueId(),
      statusHandle: opaqueId(),
      sessionId: session.id,
      entryId: handle.entryId,
      activeTab: { ...session.activeTab },
      createdAt: now,
      expiresAt: Math.min(now + REQUEST_TTL_MS, session.expiresAt),
      state: 'PENDING_LOCAL_APPROVAL',
    }
    this.requests.set(request.id, request)
    return this.publicStatus(request)
  }

  requestLogin(targetUrl: string, entryPath: string | null = null): PublicRequestStatus {
    this.cleanup()
    let normalizedTargetUrl: string
    try {
      normalizedTargetUrl = normalizeBrowserLoginUrl(targetUrl)
    } catch {
      throw new BrokerError('INVALID_LOGIN_TARGET')
    }
    if (entryPath !== null && (entryPath.length < 1 || entryPath.length > 512
        || entryPath !== entryPath.trim() || hasAsciiControlCharacter(entryPath))) {
      throw new BrokerError('INVALID_ENTRY_PATH')
    }
    const pending = [...this.requests.values()].filter((request) => !this.isTerminal(request.state))
    const now = this.assertQueueAndRate(pending.length)
    const request: BrokerRequest = {
      id: opaqueId(),
      statusHandle: opaqueId(),
      kind: 'browser_login',
      targetUrl: normalizedTargetUrl,
      entryPath,
      createdAt: now,
      expiresAt: now + REQUEST_TTL_MS,
      state: 'PENDING_EXECUTION',
    }
    this.requests.set(request.id, request)
    return this.publicStatus(request)
  }

  requestCardFill(expected: CardFillExpectation): PublicRequestStatus {
    this.cleanup()
    const session = this.activeSession()
    const url = new URL(session.activeTab.origin)
    if (url.protocol !== 'https:') throw new BrokerError('PAYMENT_NOT_FOUND')
    if (expected.host !== undefined && expected.host !== url.hostname) throw new BrokerError('PAYMENT_MISMATCH')
    const pending = [...this.requests.values()].filter(request => !this.isTerminal(request.state))
    const now = this.assertQueueAndRate(pending.length)
    const request: CardFillRequest = {
      id: opaqueId(), statusHandle: opaqueId(), kind: 'card_fill', expected: { ...expected },
      sessionId: session.id, activeTab: { ...session.activeTab },
      createdAt: now, expiresAt: Math.min(now + REQUEST_TTL_MS, session.expiresAt), state: 'PENDING_LOCAL_APPROVAL',
    }
    this.requests.set(request.id, request)
    return this.publicStatus(request)
  }

  requestCredentialUse(entryRef: string, operationKey: string): PublicRequestStatus {
    this.cleanup()
    const uuidV4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu
    if (!uuidV4.test(entryRef) || !uuidV4.test(operationKey)) throw new BrokerError('INVALID_REQUEST')
    const existing = [...this.requests.values()].find((request): request is UseOnlyCredentialRequest =>
      'kind' in request && request.kind === 'credential_use' && safeEqual(request.operationKey, operationKey))
    if (existing) {
      if (!safeEqual(existing.entryRef, entryRef)) throw new BrokerError('REQUEST_CONFLICT')
      return this.publicStatus(existing)
    }
    const pending = [...this.requests.values()].filter((request) => !this.isTerminal(request.state))
    const now = this.assertQueueAndRate(pending.length)
    const request: BrokerRequest = {
      id: opaqueId(), statusHandle: opaqueId(), kind: 'credential_use', operationKey, entryRef,
      createdAt: now, expiresAt: now + REQUEST_TTL_MS, state: 'PENDING_EXECUTION',
    }
    this.requests.set(request.id, request)
    return this.publicStatus(request)
  }

  requestStatus(statusHandle: string): PublicRequestStatus {
    this.cleanup()
    const request = [...this.requests.values()].find((item) => safeEqual(item.statusHandle, statusHandle))
    if (!request) throw new BrokerError('REQUEST_NOT_FOUND')
    const result = this.publicStatus(request)
    if (this.isTerminal(request.state)) this.requests.delete(request.id)
    return result
  }

  pendingRequests(sessionId: string): PendingBrokerRequest[] {
    this.cleanup()
    const session = this.sessions.get(sessionId)
    if (!session || session.id !== this.activeSessionId || session.expiresAt <= this.now()) {
      throw new BrokerError('SESSION_NOT_FOUND')
    }
    const pending = [...this.requests.values()]
      .filter((request) => ('sessionId' in request
        ? request.sessionId === sessionId && request.state === 'PENDING_LOCAL_APPROVAL'
        : request.state === 'PENDING_EXECUTION'
          && (request.kind !== 'credential_use' || request.executorSessionId === undefined || request.executorSessionId === sessionId)))
      .sort((left, right) => left.createdAt - right.createdAt)
    for (const request of pending) {
      if ('kind' in request && request.kind === 'credential_use' && request.executorSessionId === undefined) {
        request.executorSessionId = sessionId
      }
    }
    return pending.map((request): PendingBrokerRequest => {
      if ('sessionId' in request) {
        const binding = {
            requestId: request.id,
            sessionId,
            activeTab: request.activeTab,
            createdAt: request.createdAt,
            expiresAt: request.expiresAt,
        }
        return 'kind' in request
          ? { ...binding, kind: 'card_fill', expected: request.expected }
          : { ...binding, credentialId: request.entryId }
      }
      return request.kind === 'browser_login' ? {
            requestId: request.id,
            kind: 'browser_login',
            targetUrl: request.targetUrl,
            entryPath: request.entryPath,
            createdAt: request.createdAt,
            expiresAt: request.expiresAt,
          } : {
            requestId: request.id,
             kind: 'credential_use',
             operationKey: request.operationKey,
             entryRef: request.entryRef,
             sessionId: request.executorSessionId ?? sessionId,
            createdAt: request.createdAt,
            expiresAt: request.expiresAt,
          }
    })
  }

  submitResult(requestId: string, sessionId: string, result:
    | { status: 'executing' }
    | { status: 'filled'; executionToken: string }
    | { status: 'denied' }
    | { status: 'failed'; executionToken: string; errorCode: FillErrorCode }): { executionToken?: string } {
    this.cleanup()
    const request = this.requests.get(requestId)
    if (!request || ('sessionId' in request && !safeEqual(request.sessionId, sessionId))
        || ('kind' in request && request.kind === 'credential_use'
          && (request.executorSessionId === undefined || !safeEqual(request.executorSessionId, sessionId)))) {
      throw new BrokerError('REQUEST_NOT_FOUND')
    }
    if (result.status === 'executing') {
      if (request.state !== 'PENDING_LOCAL_APPROVAL' && request.state !== 'PENDING_EXECUTION') {
        throw new BrokerError('INVALID_STATE_TRANSITION')
      }
      request.state = 'EXECUTING'
      request.executionToken = opaqueId()
      return { executionToken: request.executionToken }
    }
    if (result.status === 'denied') {
      if (request.state !== 'PENDING_LOCAL_APPROVAL' && request.state !== 'PENDING_EXECUTION') {
        throw new BrokerError('INVALID_STATE_TRANSITION')
      }
      request.state = 'DENIED'
      request.terminalAt = this.now()
      return {}
    }
    if (request.state !== 'EXECUTING' || !request.executionToken || !safeEqual(request.executionToken, result.executionToken)) {
      throw new BrokerError('INVALID_STATE_TRANSITION')
    }
    delete request.executionToken
    request.terminalAt = this.now()
    if (result.status === 'filled') request.state = 'FILLED'
    else {
      request.state = 'FAILED'
      request.errorCode = result.errorCode
    }
    return {}
  }

  private assertQueueAndRate(pendingCount: number): number {
    if (pendingCount >= MAX_PENDING_REQUESTS) throw new BrokerError('REQUEST_QUEUE_FULL')
    const now = this.now()
    while (this.requestTimes[0] !== undefined && this.requestTimes[0] <= now - 60_000) this.requestTimes.shift()
    if (this.requestTimes.length >= MAX_REQUESTS_PER_MINUTE) throw new BrokerError('RATE_LIMITED')
    this.requestTimes.push(now)
    return now
  }

  /**
   * §25.10.8: `appIdentity` is observed by the caller (http-bridge, from the loopback peer port), never
   * taken from the request body - an app cannot name its own executable any more than it can name itself.
   * Omitted or `null` means "not identifiable here", which the extension treats as "ask the human".
   */
  registerApp(input: { appId: string; displayName: string; deliverUrl: string; deliverKeyB64: string; deliveryProtocol?: 2 | undefined; expiresAt: number; appIdentity?: AppIdentity | null }): RegisteredApp {
    this.cleanup()
    const now = this.now()
    if (input.expiresAt <= now) throw new BrokerError('INVALID_EXPIRY')
    const app: RegisteredApp = {
      appId: input.appId,
      displayName: input.displayName,
      deliverUrl: input.deliverUrl,
      deliverKeyB64: input.deliverKeyB64,
      deliveryProtocol: input.deliveryProtocol,
      registeredAt: now,
      expiresAt: Math.min(input.expiresAt, now + MAX_APP_REGISTRATION_MS),
      appIdentity: input.appIdentity ?? null,
    }
    for (const handoff of this.handoffs.values()) {
      // Every kv run registers its own receiver, so a second run must not end the first one while that one
      // still asks for its status. Any other app has one receiver, and a new registration means the old one is gone.
      if (app.appId === CLI_APP_ID && handoff.candidateCount !== 0 && (handoff.lastAskedAt ?? handoff.createdAt) > now - CLI_GONE_AFTER_MS) continue
      if (handoff.appId === app.appId && !this.isTerminalHandoff(handoff.state)) {
        handoff.state = 'FAILED'
        handoff.errorCode = 'INTERNAL_ERROR'
        delete handoff.executionToken
        handoff.terminalAt = now
      }
    }
    this.apps.set(app.appId, app)
    return app
  }

  private liveApp(appId: string): RegisteredApp {
    const app = this.apps.get(appId)
    if (!app || app.expiresAt <= this.now()) throw new BrokerError('APP_NOT_REGISTERED')
    return app
  }

  requestHandoff(appId: string, input: { requestId: string; purpose: HandoffPurpose; match: HandoffMatch | { profileHint: string }; target?: { dest: string } | undefined; apiMatch?: HandoffMatch | undefined; message?: string | undefined; expiresAt: number }): { handoffId: string; state: HandoffState; candidateCount: number | null } {
    this.cleanup()
    const app = this.liveApp(appId)
    if (input.expiresAt <= this.now()) throw new BrokerError('INVALID_EXPIRY')
    for (const handoff of this.handoffs.values()) {
      if (handoff.appId === appId && safeEqual(handoff.requestId, input.requestId)) throw new BrokerError('DUPLICATE_REQUEST_ID')
    }
    const pending = [...this.handoffs.values()].filter((handoff) => !this.isTerminalHandoff(handoff.state))
    if (pending.length >= MAX_TOTAL_PENDING_HANDOFFS
      || pending.filter(handoff => handoff.appId === appId).length >= MAX_PENDING_REQUESTS) throw new BrokerError('REQUEST_QUEUE_FULL')
    const now = this.now()
    while (this.handoffRequestTimes[0] && this.handoffRequestTimes[0].at <= now - 60_000) this.handoffRequestTimes.shift()
    if (this.handoffRequestTimes.length >= 5 * MAX_REQUESTS_PER_MINUTE
      || this.handoffRequestTimes.filter(item => item.appId === appId).length >= MAX_REQUESTS_PER_MINUTE) throw new BrokerError('RATE_LIMITED')
    this.handoffRequestTimes.push({ appId, at: now })
    const handoff: AppHandoff = {
      id: opaqueId(),
      appId: app.appId,
      registration: app,
      requestId: input.requestId,
      purpose: input.purpose,
      match: 'hosts' in input.match ? copyHandoffMatch(input.match) : { profileHint: input.match.profileHint },
      ...(input.target ? { target: { dest: input.target.dest } } : {}),
      ...(input.apiMatch ? { apiMatch: copyHandoffMatch(input.apiMatch) } : {}),
      ...(input.message !== undefined ? { message: input.message } : {}),
      createdAt: now,
      expiresAt: Math.min(input.expiresAt, now + HANDOFF_TTL_MS, app.expiresAt),
      state: 'REQUESTED',
      candidateCount: null,
    }
    handoff.state = 'PENDING_LOCAL_APPROVAL'
    this.handoffs.set(handoff.id, handoff)
    return { handoffId: handoff.id, state: handoff.state, candidateCount: handoff.candidateCount }
  }

  /**
   * §4 status. `errorCode` is the fixed extension-reported code and is present only on FAILED: LOCKED,
   * DELIVER_UNREACHABLE and USER_CANCELLED each need a different response from the app and from the human,
   * and a single "it failed" cannot tell them apart. Never a free-form string - that would be a channel out
   * of the vault - and never an entry id, label, path, or value.
   */
  handoffStatus(appId: string, handoffId: string): { state: HandoffState; candidateCount: number | null; errorCode: HandoffErrorCode | null } {
    this.cleanup()
    const handoff = this.handoffs.get(handoffId)
    if (!handoff || !safeEqual(handoff.appId, appId)) throw new BrokerError('REQUEST_NOT_FOUND')
    handoff.lastAskedAt = this.now()
    return { state: handoff.state, candidateCount: handoff.candidateCount, errorCode: handoff.state === 'FAILED' ? handoff.errorCode ?? null : null }
  }

  pendingHandoffs(): PendingHandoff[] {
    this.cleanup()
    return [...this.handoffs.values()]
      .filter((handoff) => handoff.state === 'PENDING_LOCAL_APPROVAL' && handoff.executionToken === undefined)
      .sort((left, right) => left.createdAt - right.createdAt)
      .map((handoff) => {
        const app = handoff.registration
        return {
          handoffId: handoff.id,
          appId: handoff.appId,
          ...(app?.deliveryProtocol === 2 ? { deliveryProtocol: app.deliveryProtocol } : {}),
          displayName: app?.displayName ?? handoff.appId,
          requestId: handoff.requestId,
          purpose: handoff.purpose,
          match: 'hosts' in handoff.match ? copyHandoffMatch(handoff.match) : { profileHint: handoff.match.profileHint },
          ...(handoff.target ? { target: { dest: handoff.target.dest } } : {}),
          apiMatch: handoff.apiMatch ? copyHandoffMatch(handoff.apiMatch) : null,
          ...(handoff.message !== undefined ? { message: handoff.message } : {}),
          // §25.10.8: carried here because the extension has to decide *before* approving whether the
          // registered executable is still the one the grant was given to.
          appIdentity: app?.appIdentity ?? null,
          createdAt: handoff.createdAt,
          expiresAt: handoff.expiresAt,
        }
      })
  }

  submitHandoffResult(appId: string, handoffId: string, result:
    | { status: 'seen'; candidateCount: number }
    | { status: 'approve'; deliveryProtocol?: 2 | undefined }
    | { status: 'delivered'; executionToken: string }
    | { status: 'denied' }
    | { status: 'failed'; executionToken: string; errorCode: HandoffErrorCode }):
    { deliverUrl?: string; deliverKeyB64?: string; deliveryProtocol?: 2 | undefined; executionToken?: string; expiresAt?: number } {
    this.cleanup()
    const handoff = this.handoffs.get(handoffId)
    if (!handoff || !safeEqual(handoff.appId, appId)) throw new BrokerError('REQUEST_NOT_FOUND')
    if (result.status === 'seen') {
      if (handoff.state !== 'PENDING_LOCAL_APPROVAL') throw new BrokerError('INVALID_STATE_TRANSITION')
      handoff.candidateCount = result.candidateCount === 0 ? 0 : 1
      return {}
    }
    if (result.status === 'denied') {
      if (handoff.state !== 'PENDING_LOCAL_APPROVAL') throw new BrokerError('INVALID_STATE_TRANSITION')
      handoff.state = 'DENIED'
      delete handoff.executionToken
      handoff.terminalAt = this.now()
      return {}
    }
    if (result.status === 'approve') {
      if (handoff.state !== 'PENDING_LOCAL_APPROVAL' || handoff.executionToken !== undefined) throw new BrokerError('INVALID_STATE_TRANSITION')
      const app = handoff.registration
      if (!app || app.expiresAt <= this.now()) throw new BrokerError('APP_NOT_REGISTERED')
      if (app.deliveryProtocol !== result.deliveryProtocol) throw new BrokerError('DELIVERY_PROTOCOL_MISMATCH')
      handoff.executionToken = opaqueId()
      return { deliverUrl: app.deliverUrl, deliverKeyB64: app.deliverKeyB64,
        ...(app.deliveryProtocol === 2 ? { deliveryProtocol: app.deliveryProtocol } : {}),
        executionToken: handoff.executionToken, expiresAt: handoff.expiresAt }
    }
    if (handoff.state !== 'PENDING_LOCAL_APPROVAL' || !handoff.executionToken || !safeEqual(handoff.executionToken, result.executionToken)) {
      throw new BrokerError('INVALID_STATE_TRANSITION')
    }
    delete handoff.executionToken
    const terminalAt = this.now()
    handoff.terminalAt = terminalAt
    if (result.status === 'delivered') {
      handoff.state = 'DELIVERED'
      // The second axis opens only here: nothing was generated or stored anywhere until the credential
      // (old value + freshly generated new value) actually reached the app's receiver.
      if (handoff.purpose === 'mail_password_rotation') handoff.rotation = { state: 'ROTATION_PENDING', deliveredAt: terminalAt }
    } else {
      handoff.state = 'FAILED'
      handoff.errorCode = result.errorCode
    }
    return {}
  }

  /**
   * Contract §8.3. One report per rotation handoff, only after it delivered, and only for the rotation
   * purpose - a mail_account handoff has no rotation axis to close.
   */
  reportRotation(appId: string, handoffId: string, report: { outcome: 'promote' | 'rollback'; verified: boolean }): { state: RotationState } {
    this.cleanup()
    const handoff = this.handoffs.get(handoffId)
    if (!handoff || !safeEqual(handoff.appId, appId)) throw new BrokerError('REQUEST_NOT_FOUND')
    if (handoff.purpose !== 'mail_password_rotation') throw new BrokerError('ROTATION_NOT_APPLICABLE')
    if (handoff.state !== 'DELIVERED' || handoff.rotation?.state !== 'ROTATION_PENDING') throw new BrokerError('INVALID_STATE_TRANSITION')
    handoff.rotation = {
      ...handoff.rotation,
      state: report.outcome === 'promote' ? 'ROTATION_PROMOTED' : 'ROTATION_ROLLED_BACK',
      resolvedAt: this.now(),
      verified: report.verified,
    }
    return { state: handoff.rotation.state }
  }

  /** The extension reads this to promote or discard the pending value it staged, and to show unresolved ones. */
  rotations(): PublicRotation[] {
    this.cleanup()
    return [...this.handoffs.values()]
      .filter((handoff) => handoff.rotation !== undefined)
      .sort((left, right) => left.createdAt - right.createdAt)
      .map((handoff) => ({
        handoffId: handoff.id,
        appId: handoff.appId,
        displayName: this.apps.get(handoff.appId)?.displayName ?? handoff.appId,
        state: handoff.rotation?.state ?? 'ROTATION_PENDING',
        deliveredAt: handoff.rotation?.deliveredAt ?? handoff.createdAt,
        resolvedAt: handoff.rotation?.resolvedAt ?? null,
        verified: handoff.rotation?.verified ?? null,
      }))
  }

  private isTerminalHandoff(state: HandoffState): boolean {
    return state === 'DELIVERED' || state === 'DENIED' || state === 'EXPIRED' || state === 'FAILED'
  }

  cleanup(): void {
    const now = this.now()
    for (const [id, app] of this.apps) {
      if (app.expiresAt <= now) this.apps.delete(id)
    }
    for (const [id, handoff] of this.handoffs) {
      // The registration carries the delivery key; a finished handoff has no use for it.
      if (this.isTerminalHandoff(handoff.state)) delete handoff.registration
      if (handoff.expiresAt <= now && !this.isTerminalHandoff(handoff.state)) {
        handoff.state = 'EXPIRED'
        delete handoff.executionToken
        handoff.terminalAt = now
      } else if (handoff.rotation) {
        const rotation = handoff.rotation
        if (rotation.state === 'ROTATION_PENDING') {
          if (rotation.deliveredAt <= now - ROTATION_REPORT_WINDOW_MS) handoff.rotation = { ...rotation, state: 'ROTATION_UNRESOLVED', resolvedAt: now }
        } else if (rotation.resolvedAt !== undefined && rotation.resolvedAt <= now - ROTATION_RETENTION_MS) {
          this.handoffs.delete(id)
        }
      } else if (handoff.terminalAt !== undefined && handoff.terminalAt <= now - TERMINAL_RETENTION_MS) {
        this.handoffs.delete(id)
      }
    }
    for (const session of this.sessions.values()) {
      if (session.expiresAt <= now) this.revokeSession(session.id)
    }
    for (const [id, handle] of this.handles) {
      if (handle.expiresAt <= now || handle.consumed) this.handles.delete(id)
    }
    for (const [id, request] of this.requests) {
      if (request.expiresAt <= now && !this.isTerminal(request.state)) {
        request.state = 'EXPIRED'
        request.terminalAt = now
      } else if (request.terminalAt !== undefined && request.terminalAt <= now - TERMINAL_RETENTION_MS) {
        this.requests.delete(id)
      }
    }
  }

  private activeSession(): BrokerSession {
    if (!this.activeSessionId) throw new BrokerError('NO_ACTIVE_TAB_SESSION')
    const session = this.sessions.get(this.activeSessionId)
    if (!session || session.expiresAt <= this.now()) throw new BrokerError('NO_ACTIVE_TAB_SESSION')
    return session
  }

  private publicStatus(request: BrokerRequest): PublicRequestStatus {
    return { requestHandle: request.statusHandle, status: request.state, expiresAt: request.expiresAt,
      ...('kind' in request && request.kind === 'card_fill' && request.errorCode ? { resultCode: request.errorCode } : {}),
    }
  }

  private isTerminal(state: BrokerRequest['state']): boolean {
    return state === 'FILLED' || state === 'DENIED' || state === 'FAILED'
      || state === 'EXPIRED' || state === 'ABORTED'
  }
}
