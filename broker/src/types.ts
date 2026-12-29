import type { SearchMetadata } from '../../shared/search-contract.js'

export interface ActiveTabBinding {
  origin: string
  tabId: number
  windowId: number
  documentId: string
}

export interface SessionEntry {
  id: string
  origins: string[]
  searchMetadata?: SearchMetadata | undefined
}

export interface BrokerSession {
  id: string
  activeTab: ActiveTabBinding
  entries: SessionEntry[]
  createdAt: number
  expiresAt: number
}

export interface CandidateHandle {
  id: string
  sessionId: string
  entryId: string
  origin: string
  createdAt: number
  expiresAt: number
  consumed: boolean
}

export type RequestState =
  | 'PENDING_EXECUTION'
  | 'PENDING_LOCAL_APPROVAL'
  | 'EXECUTING'
  | 'FILLED'
  | 'DENIED'
  | 'EXPIRED'
  | 'ABORTED'
  | 'FAILED'

export type FillErrorCode =
  | 'NO_ACTIVE_TAB'
  | 'URL_MISMATCH'
  | 'FORM_NOT_FOUND'
  | 'LOCKED'
  | 'USER_CANCELLED'
  | 'INTERNAL_ERROR'
  | 'PAYMENT_NOT_FOUND'
  | 'PAYMENT_MISMATCH'
  | 'PAYMENT_CHANGED'
  | 'PAYMENT_EXPIRED'

export interface FillRequest {
  id: string
  statusHandle: string
  sessionId: string
  entryId: string
  activeTab: ActiveTabBinding
  createdAt: number
  expiresAt: number
  state: RequestState
  terminalAt?: number
  executionToken?: string
  errorCode?: FillErrorCode
}

export interface BrowserLoginRequest {
  id: string
  statusHandle: string
  kind: 'browser_login'
  targetUrl: string
  entryPath: string | null
  createdAt: number
  expiresAt: number
  state: RequestState
  terminalAt?: number
  executionToken?: string
  errorCode?: FillErrorCode
}

export interface UseOnlyCredentialRequest {
  id: string
  statusHandle: string
  kind: 'credential_use'
  operationKey: string
  entryRef: string
  createdAt: number
  expiresAt: number
  state: RequestState
  terminalAt?: number
  executionToken?: string
  errorCode?: FillErrorCode
  executorSessionId?: string
}

export interface CardFillExpectation {
  host?: string | undefined
  merchant?: string | undefined
  amount?: string | undefined
  currency?: string | undefined
}

export interface CardFillRequest extends Omit<FillRequest, 'entryId'> {
  kind: 'card_fill'
  expected: CardFillExpectation
}

export type BrokerRequest = FillRequest | BrowserLoginRequest | UseOnlyCredentialRequest | CardFillRequest

export interface PublicCandidate {
  handle: string
  siteOrigin: string
  candidateLabel: string
  matchReason: 'exact_origin'
  expiresAt: number
}

export interface PendingRequest {
  requestId: string
  sessionId: string
  credentialId: string
  activeTab: ActiveTabBinding
  createdAt: number
  expiresAt: number
}

export interface PendingBrowserLoginRequest {
  requestId: string
  kind: 'browser_login'
  targetUrl: string
  entryPath: string | null
  createdAt: number
  expiresAt: number
}

export interface PendingUseOnlyCredentialRequest {
  requestId: string
  kind: 'credential_use'
  operationKey: string
  entryRef: string
  sessionId: string
  createdAt: number
  expiresAt: number
}

export interface PendingCardFillRequest extends Omit<PendingRequest, 'credentialId'> {
  kind: 'card_fill'
  expected: CardFillExpectation
}

export type PendingBrokerRequest = PendingRequest | PendingBrowserLoginRequest | PendingUseOnlyCredentialRequest | PendingCardFillRequest

export interface PublicRequestStatus {
  requestHandle: string
  status: RequestState
  expiresAt: number
  resultCode?: FillErrorCode
}

export type HandoffState =
  | 'REQUESTED'
  | 'PENDING_LOCAL_APPROVAL'
  | 'DELIVERED'
  | 'DENIED'
  | 'EXPIRED'
  | 'FAILED'

/**
 * §8 / §9: two of the three flows carry the mailbox credential *and* the provider API key entry in the
 * same approval — a rotation (the key changes the password at the provider) and a provisioning run
 * (the key creates the mailbox). Only `mail_account` is credential-only.
 */
export type HandoffPurpose =
  | 'mail_account'
  | 'mail_password_rotation'
  | 'mail_account_provision'
  | 'site_login'
  | 'app_unlock'
  | 'vault_cli_list'
  | 'vault_cli_get'
  | 'server_secret_install'
  | 'app_signature'

/**
 * Rotation outcome axis (contract §8.3). Independent of `HandoffState`: a rotation handoff still runs
 * PENDING_LOCAL_APPROVAL -> DELIVERED and only then opens this second axis, which the local app closes
 * with one promote/rollback report. Unreported for 24 h -> ROTATION_UNRESOLVED.
 */
export type RotationState = 'ROTATION_PENDING' | 'ROTATION_PROMOTED' | 'ROTATION_ROLLED_BACK' | 'ROTATION_UNRESOLVED'

export interface HandoffRotation {
  state: RotationState
  deliveredAt: number
  resolvedAt?: number
  verified?: boolean
}

/** What the extension may read back about a rotation. Never any secret, entry id, or label. */
export interface PublicRotation {
  handoffId: string
  appId: string
  displayName: string
  state: RotationState
  deliveredAt: number
  resolvedAt: number | null
  verified: boolean | null
}

export type HandoffErrorCode =
  | 'DELIVER_UNREACHABLE'
  | 'DELIVER_REJECTED'
  | 'LOCKED'
  | 'USER_CANCELLED'
  | 'INTERNAL_ERROR'

/**
 * §25.10.8: what the broker observed about the process that registered, not what it claimed.
 * `null` means the platform would not name the peer - the extension then refuses to auto-deliver.
 */
export interface AppIdentity {
  path: string
  sha256: string
}

export interface RegisteredApp {
  appId: string
  displayName: string
  deliverUrl: string
  deliverKeyB64: string
  deliveryProtocol?: 2 | undefined
  registeredAt: number
  expiresAt: number
  appIdentity: AppIdentity | null
}

export interface HandoffMatch {
  email: string
  hosts: string[]
  profileHint?: string | undefined
  fieldHints?: string[] | undefined
}

export interface ServerInstallMatch { profileHint: string }

export interface AppHandoff {
  id: string
  appId: string
  /** The receiver this handoff was asked for. A later registration of the same app never replaces it. */
  registration?: RegisteredApp
  /** When the app last asked for the status of this handoff. */
  lastAskedAt?: number
  requestId: string
  purpose: HandoffPurpose
  match: HandoffMatch | ServerInstallMatch
  target?: { dest: string }
  /** Second matcher of an API-bearing handoff: the provider API key entry (§8.4, §9.1). */
  apiMatch?: HandoffMatch
  /** app_signature only: the text the person reads and the vault signs. */
  message?: string
  createdAt: number
  expiresAt: number
  state: HandoffState
  candidateCount: number | null
  terminalAt?: number
  executionToken?: string
  errorCode?: HandoffErrorCode
  rotation?: HandoffRotation
}

export interface PendingHandoff {
  handoffId: string
  appId: string
  deliveryProtocol?: 2
  displayName: string
  requestId: string
  purpose: HandoffPurpose
  match: HandoffMatch | ServerInstallMatch
  target?: { dest: string }
  apiMatch: HandoffMatch | null
  message?: string
  /** §25.10.8: the registering executable, so the extension can check it against the grant before delivering. */
  appIdentity: AppIdentity | null
  createdAt: number
  expiresAt: number
}
