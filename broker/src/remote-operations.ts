import type { SearchCandidateResult } from '../../shared/search-contract.js'
import { searchResultSchema } from './schemas.js'
import type { BrokerConfig } from './config.js'
import { BrokerError } from './store.js'
import type { CardFillExpectation, PublicCandidate, PublicRequestStatus, RequestState } from './types.js'
import type { BrokerOperations, LoginTarget } from './mcp-server.js'
import { authenticatedBrokerCall, noAnswerCode, EXTENDED_BROKER_CALL_TIMEOUT_MS } from './challenge-client.js'
import { DesktopBrowserLoginCoordinator } from './desktop-browser-login.js'
import type { InstallStatus } from './server-install.js'

const OPAQUE_ID = /^[A-Za-z0-9_-]{43}$/u
const STATES = new Set<RequestState>(['PENDING_EXECUTION', 'PENDING_LOCAL_APPROVAL', 'EXECUTING', 'FILLED', 'DENIED', 'EXPIRED', 'ABORTED', 'FAILED'])

function validStatus(value: unknown): value is PublicRequestStatus {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const item = value as Record<string, unknown>
  const paymentFailure = item.status === 'FAILED' && typeof item.resultCode === 'string' && [
    'NO_ACTIVE_TAB', 'URL_MISMATCH', 'FORM_NOT_FOUND', 'LOCKED', 'USER_CANCELLED', 'INTERNAL_ERROR',
    'PAYMENT_NOT_FOUND', 'PAYMENT_MISMATCH', 'PAYMENT_CHANGED', 'PAYMENT_EXPIRED',
  ].includes(item.resultCode)
  return (Object.keys(item).length === 3 || (Object.keys(item).length === 4 && paymentFailure)) &&
    typeof item.requestHandle === 'string' && OPAQUE_ID.test(item.requestHandle) &&
    typeof item.status === 'string' && STATES.has(item.status as RequestState) && typeof item.expiresAt === 'number' && Number.isFinite(item.expiresAt)
}

function validInstallStatus(value: unknown): value is InstallStatus {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const item = value as Record<string, unknown>
  return Object.keys(item).length === 3 && typeof item.requestHandle === 'string' && OPAQUE_ID.test(item.requestHandle)
    && typeof item.status === 'string' && ['PENDING_LOCAL_APPROVAL', 'EXECUTING', 'FILLED', 'FAILED', 'EXPIRED'].includes(item.status)
    && (item.resultCode === null || (typeof item.resultCode === 'string' && ['INSTALLED', 'CONFLICT', 'EXPIRED', 'SSH_IDENTITY_NOT_CONFIGURED', 'SSH_FAILED', 'SSH_TIMEOUT', 'SSH_TIMEOUT_RESULT_UNKNOWN', 'REMOTE_DIR_MISSING', 'REMOTE_DEST_IS_DIRECTORY', 'REMOTE_WRITE_FAILED', 'HOST_KEY_REQUIRED', 'HOST_KEY_CHANGED', 'HOST_KEY_UNKNOWN', 'SSH_AUTH_FAILED', 'SSH_UNREACHABLE'].includes(item.resultCode)))
}

function validCandidate(value: unknown): value is PublicCandidate {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false
  const item = value as Record<string, unknown>
  return Object.keys(item).length === 5 && typeof item.handle === 'string' && OPAQUE_ID.test(item.handle) &&
    typeof item.siteOrigin === 'string' && typeof item.candidateLabel === 'string' && item.matchReason === 'exact_origin' &&
    typeof item.expiresAt === 'number' && Number.isFinite(item.expiresAt)
}

/** A stopped broker, a slow one and a refused key each need a different answer from the person. */
function brokerCallError(error: unknown): unknown {
  if (error instanceof BrokerError) return error
  const code = noAnswerCode(error)
  if (code) return new BrokerError(code)
  const message = error instanceof Error ? error.message : ''
  if (['BROKER_CHALLENGE_HTTP_401', 'BROKER_CHALLENGE_HTTP_403', 'BROKER_IDENTITY_MISMATCH'].includes(message)) return new BrokerError('BROKER_UNAUTHORIZED')
  return message === 'BROKER_CHALLENGE_HTTP_429' ? new BrokerError('RATE_LIMITED') : error
}

export class RemoteBrokerOperations implements BrokerOperations {
  private readonly desktopBrowser: DesktopBrowserLoginCoordinator

  constructor(private readonly config: BrokerConfig) {
    this.desktopBrowser = new DesktopBrowserLoginCoordinator(config)
  }

  private async call(path: string, body?: Record<string, unknown>, timeoutMs?: number): Promise<unknown> {
    const response = await authenticatedBrokerCall(this.config, path, body ? 'POST' : 'GET', body ? JSON.stringify(body) : '', undefined, undefined, timeoutMs)
      .catch((error: unknown) => { throw brokerCallError(error) })
    const result = (() => { try { return response.bodyText ? JSON.parse(response.bodyText) as unknown : null } catch { return null } })()
    if (!response.ok) {
      const code = result && typeof result === 'object' && !Array.isArray(result) && typeof (result as {error?: unknown}).error === 'string'
        ? (result as {error: string}).error : 'BROKER_UNAVAILABLE'
      throw new BrokerError(code)
    }
    return result
  }

  async candidatesForActiveTab(): Promise<PublicCandidate[]> {
    const result = await this.call('/v1/local-mcp/candidates')
    if (!result || typeof result !== 'object' || Array.isArray(result) || Object.keys(result).length !== 1 ||
        !Array.isArray((result as {candidates?: unknown}).candidates) || !(result as {candidates: unknown[]}).candidates.every(validCandidate)) {
      throw new BrokerError('INVALID_DAEMON_RESPONSE')
    }
    return (result as {candidates: PublicCandidate[]}).candidates
  }

  async searchCandidates(query: string): Promise<SearchCandidateResult> {
    const parsed = searchResultSchema.safeParse(await this.call('/v1/local-mcp/search', { query }))
    if (!parsed.success) throw new BrokerError('INVALID_DAEMON_RESPONSE')
    return parsed.data
  }

  async requestFill(handle: string): Promise<PublicRequestStatus> {
    const result = await this.call('/v1/local-mcp/request-fill', { handle })
    if (!validStatus(result)) throw new BrokerError('INVALID_DAEMON_RESPONSE')
    return result
  }

  async requestLogin(targetUrl: string, entryPath: string | null = null, target: LoginTarget = 'chrome_extension'): Promise<PublicRequestStatus> {
    if (target === 'desktop_browser') {
      return await this.desktopBrowser.requestLogin(targetUrl, entryPath).catch((error: unknown) => { throw brokerCallError(error) })
    }
    const result = await this.call('/v1/local-mcp/request-login', { targetUrl, entryPath })
    if (!validStatus(result) || result.status !== 'PENDING_EXECUTION') throw new BrokerError('INVALID_DAEMON_RESPONSE')
    return result
  }

  async requestCardFill(expected: CardFillExpectation): Promise<PublicRequestStatus> {
    const result = await this.call('/v1/local-mcp/request-card-fill', { ...expected })
    if (!validStatus(result) || result.status !== 'PENDING_LOCAL_APPROVAL') throw new BrokerError('INVALID_DAEMON_RESPONSE')
    return result
  }

  async requestCredentialUse(entryRef: string, operationKey: string): Promise<PublicRequestStatus> {
    const result = await this.call('/v1/local-mcp/credential-use', { entryRef, operationKey })
    if (!validStatus(result)) throw new BrokerError('INVALID_DAEMON_RESPONSE')
    return result
  }

  async requestInstall(dest: string, entryHint: string | null, operationKey: string): Promise<InstallStatus> {
    const result = await this.call('/v1/local-mcp/request-install', { dest, entryHint, operationKey }, EXTENDED_BROKER_CALL_TIMEOUT_MS)
    if (!validInstallStatus(result)) throw new BrokerError('INVALID_DAEMON_RESPONSE')
    return result
  }

  async requestStatus(requestHandle: string): Promise<PublicRequestStatus | InstallStatus> {
    const desktopStatus = this.desktopBrowser.requestStatus(requestHandle)
    if (desktopStatus) return desktopStatus
    const result = await this.call('/v1/local-mcp/request-status', { requestHandle })
    if (!validStatus(result) && !validInstallStatus(result)) throw new BrokerError('INVALID_DAEMON_RESPONSE')
    return result
  }

  async close(): Promise<void> {
    await this.desktopBrowser.close()
  }
}
