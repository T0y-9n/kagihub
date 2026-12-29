import type { VaultEnvelope, WrappedSpaceKey } from '../core'
import type { VaultRecipientKeyClaim } from '../core/vaultRecipientKeyProof'
import type { VaultRotationEnvelope } from '../core/vaultRotationEnvelope'
import type { TrustedVaultRotationSigner, VaultRotationRecord } from '../core/vaultRotationRecord'
import type { OwnerRotationApproval } from '../core/ownerRotationApproval'
import type { RevocationRecord } from '../core/revocationHistory'
import { t } from '../i18n/translate.ts'
import { REQUEST_TIMEOUT_MS, requestSignal, VAULT_TRANSFER_TIMEOUT_MS } from './requestTimeout'

export interface VaultRotationDelivery {
  deviceId: string
  recipientGeneration: number
  revision: number
  body: VaultEnvelope
  delivery: VaultRotationEnvelope
  signed: { record: VaultRotationRecord; signature: string }
  trustedSigner: TrustedVaultRotationSigner
  ownerApprovals?: OwnerRotationApproval[]
}

export type SyncState = 'synced' | 'syncing' | 'pending' | 'update-available' | 'offline' | 'conflict' | 'error'

export interface SyncSummary {
  state: SyncState
  label: string
  revision?: number
  lastSyncedAt?: string
}

function envelopeHashHeader(response: Response): { envelopeHash?: string } {
  const envelopeHash = response.headers.get('x-key-vault-envelope-hash')
  return envelopeHash ? { envelopeHash } : {}
}

export interface EncryptedSyncTransport {
  head(spaceId: string, token: string): Promise<number>
  headState(spaceId: string, token: string): Promise<{ revision: number; envelopeHash?: string }>
  pull(spaceId: string, token: string): Promise<RemoteSpace>
  push(spaceId: string, token: string, expectedRevision: number, envelope: unknown): Promise<number>
  create(kind: 'shared' | 'personal', spaceId: string, token: string, envelope: unknown): Promise<number>
  pullManagementWrap(token: string): Promise<WrappedSpaceKey>
  replaceUnlockKeyWraps(token: string, update: UnlockKeyWrapUpdate): Promise<UnlockKeyWrapUpdateResult>
}

export interface UnlockKeySpaceWrapUpdate {
  spaceId: string
  expectedGeneration: number
  wrappedKey: WrappedSpaceKey
  expectedRevision?: number
  syncRevision?: VaultEnvelope['syncRevision']
}

export interface UnlockKeyWrapUpdate {
  shared: UnlockKeySpaceWrapUpdate
  personal: UnlockKeySpaceWrapUpdate
  management?: { expectedGeneration: number; wrappedKey: WrappedSpaceKey }
}

export interface UnlockKeyWrapUpdateResult {
  spaces: Record<'shared' | 'personal', { revision: number; generation: number }>
  managementGeneration?: number
}

export interface RemoteSpace {
  revision: number
  payloadHash: string
  envelope: unknown
  /** The server's hash of the whole stored envelope. Older servers do not send it. */
  envelopeHash?: string
}

export type DevicePairingState = 'pending' | 'joined' | 'approved' | 'completed' | 'cancelled' | 'expired'
export type DevicePairingMode = 'new-device' | 'reconnect-current'

export interface DevicePairingStart {
  pairingId: string
  pairingCode: string
  organizationId: string
  userId: string
  mode: DevicePairingMode
  targetDeviceId?: string
  expiresAt: string
  senderPublicKey?: string
  recovery?: true
}

export interface DevicePairingStatus {
  pairingId: string
  state: DevicePairingState
  organizationId: string
  userId: string
  mode: DevicePairingMode
  targetDeviceId?: string
  expiresAt: string
  senderPublicKey?: string
  recipientConfirmation?: string
  newDevice?: {
    deviceId: string
    deviceName: string
    clientType: 'iphone' | 'ipad' | 'android' | 'desktop' | 'browser'
    publicKey: string
    signingPublicKey?: string
  }
}

export interface PairingApprovalPayload {
  approverPublicKey: string
  encryptedTransfer: unknown
  deviceTokenHash: string
  senderConfirmation?: string
  recipientConfirmation?: string
  deviceCertificate?: { issuerSigningGeneration: number; signature: string }
  recoveryApproval?: { expiresAt: number; signature: string; sharedSpace: { id: string; revision: number } }
}

export interface PairingCompletion {
  pairingId: string
  state: 'approved'
  encryptedTransfer: unknown
  approverPublicKey: string
  newDevicePublicKey: string
  expiresAt: string
  senderConfirmation?: string
  recovery?: true
  recoverySharedSpace?: { id: string; revision: number }
}

export class SyncHttpError extends Error {
  readonly status: number
  readonly code?: string

  constructor(status: number, message: string, code?: string) {
    super(message)
    this.status = status
    this.code = code
    this.name = 'SyncHttpError'
  }
}

export const RECIPIENT_PROOF_UPGRADE_MESSAGE = /* i18n-data */ 'Key Vault: このアプリを新しい版にしてください'

export class HttpEncryptedSyncTransport implements EncryptedSyncTransport {
  private readonly baseUrl: string
  private readonly timeoutMs: number | undefined

  constructor(baseUrl: string, timeoutMs?: number) {
    this.baseUrl = baseUrl
    this.timeoutMs = timeoutMs
  }

  private endpoint(path: string): string {
    const base = this.baseUrl.replace(/\/$/u, '')
    const apiRoot = base.endsWith('/api') ? base : `${base}/api`
    return `${apiRoot}/v1${path}`
  }

  private async send(path: string, token: string, init?: RequestInit, limitMs = VAULT_TRANSFER_TIMEOUT_MS): Promise<Response> {
    const response = await fetch(this.endpoint(path), {
      ...init,
      signal: requestSignal(init?.signal, this.timeoutMs ?? limitMs),
      headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', ...init?.headers },
    })
    if (!response.ok) {
      const body = response.status === 409 || response.status === 426
        ? await response.json().catch(() => undefined) as { error?: { code?: unknown; message?: unknown } } | undefined
        : undefined
      const code = typeof body?.error?.code === 'string' ? body.error.code : undefined
      if (response.status === 426 && body?.error?.message === RECIPIENT_PROOF_UPGRADE_MESSAGE) {
        throw new SyncHttpError(426, RECIPIENT_PROOF_UPGRADE_MESSAGE, code)
      }
      throw new SyncHttpError(response.status, t('同期サーバーが受け付けませんでした ({status})', { status: response.status }), code)
    }
    return response
  }

  async replaceBootstrapCredential(token: string, proof: {
    operationId: string; expiresAt: number; replacementToken: string; signature: string
  }, signal: AbortSignal): Promise<void> {
    await this.send('/devices/bootstrap-credential', token, {
      method: 'PUT', body: JSON.stringify(proof), redirect: 'error', signal,
    })
  }

  async acceptsBootstrapCredential(token: string, deviceId: string, signal: AbortSignal): Promise<boolean> {
    const response = await this.send('/devices', token, { cache: 'no-store', redirect: 'error', signal })
    const body = await response.json() as { devices?: { current: boolean; id: string; revokedAt: string | null }[] }
    const current = body.devices?.filter(device => device.current === true)
    if (current?.length !== 1 || current[0].id !== deviceId || current[0].revokedAt !== null) {
      throw new Error('CURRENT_DEVICE_UNAVAILABLE')
    }
    return true
  }

  async head(spaceId: string, token: string, signal?: AbortSignal): Promise<number> {
    return (await this.headState(spaceId, token, signal)).revision
  }

  async headState(spaceId: string, token: string, signal?: AbortSignal): Promise<{ revision: number; envelopeHash?: string }> {
    const response = await this.send(`/spaces/${encodeURIComponent(spaceId)}`, token, { method: 'HEAD', signal }, REQUEST_TIMEOUT_MS)
    const explicit = response.headers.get('x-key-vault-revision') ?? response.headers.get('x-vault-revision')
    const etag = response.headers.get('etag')?.match(/^(?:W\/)?"(\d+)"$/u)?.[1]
    const revision = Number(explicit ?? etag)
    if (!Number.isSafeInteger(revision) || revision < 1) throw new Error(t('同期サーバーのrevisionヘッダーが正しくありません。'))
    return { revision, ...envelopeHashHeader(response) }
  }

  async pull(spaceId: string, token: string): Promise<RemoteSpace> {
    const response = await this.send(`/spaces/${encodeURIComponent(spaceId)}`, token)
    return { ...await response.json() as RemoteSpace, ...envelopeHashHeader(response) }
  }

  async pullVaultRotationDelivery(spaceId: string, token: string, signal: AbortSignal, sharedOnly = false): Promise<VaultRotationDelivery | null> {
    try {
      const action = sharedOnly ? 'staff-key-rotation' : 'key-rotation'
      const response = await this.send(`/spaces/${encodeURIComponent(spaceId)}/${action}`, token, { signal })
      return await response.json() as VaultRotationDelivery
    } catch (error) {
      if (error instanceof SyncHttpError && error.status === 404) return null
      throw error
    }
  }

  async listPendingStaffRotations<T>(token: string, signal: AbortSignal): Promise<T> {
    return (await this.send('/owner/staff-key-rotation', token, { signal })).json() as Promise<T>
  }

  async commitStaffRotation(token: string, rotation: unknown, signal: AbortSignal): Promise<void> {
    await this.send('/owner/staff-key-rotation', token, { method: 'PUT', body: JSON.stringify(rotation), signal })
  }

  async addRecipientProof(spaceId: string, token: string, expectedRevision: number,
    recipientProof: string, syncRevision: unknown): Promise<void> {
    await this.send(`/spaces/${encodeURIComponent(spaceId)}/recipient-proof`, token, {
      method: 'PUT', body: JSON.stringify({ expectedRevision, recipientProof, syncRevision }),
    })
  }

  async push(spaceId: string, token: string, expectedRevision: number, envelope: unknown): Promise<number> {
    const response = await this.send(`/spaces/${encodeURIComponent(spaceId)}`, token, {
      method: 'PUT', headers: { 'If-Match': `"${expectedRevision}"` }, body: JSON.stringify({ envelope }),
    })
    const body = await response.json() as { revision?: number }
    return body.revision ?? expectedRevision + 1
  }

  async create(kind: 'shared' | 'personal', spaceId: string, token: string, envelope: unknown): Promise<number> {
    const response = await this.send('/spaces', token, {
      method: 'POST', body: JSON.stringify({ id: spaceId, kind, envelope }),
    })
    const body = await response.json() as { revision?: number }
    return body.revision ?? 1
  }

  async pullManagementWrap(token: string, signal?: AbortSignal): Promise<WrappedSpaceKey> {
    const body = await (await this.send('/unlock-key/management-wrap', token, { signal }, REQUEST_TIMEOUT_MS)).json() as { wrappedManagementKey: WrappedSpaceKey }
    return body.wrappedManagementKey
  }

  async replaceUnlockKeyWraps(token: string, update: UnlockKeyWrapUpdate): Promise<UnlockKeyWrapUpdateResult> {
    const response = await this.send('/unlock-key', token, {
      method: 'PUT', body: JSON.stringify(update),
    })
    return response.json() as Promise<UnlockKeyWrapUpdateResult>
  }

  async registerVaultRecipientKey(token: string, claim: VaultRecipientKeyClaim, signature: string, signal: AbortSignal): Promise<void> {
    const response = await this.send(`/devices/${encodeURIComponent(claim.deviceId)}/vault-recipient-key`, token, {
      method: 'PUT', body: JSON.stringify({ claim, signature }), signal,
    })
    const result = await response.json() as { recipientGeneration?: unknown }
    if (result?.recipientGeneration !== claim.recipientGeneration) throw new Error('VAULT_RECIPIENT_KEY_RESPONSE_MISMATCH')
  }
}

function apiEndpoint(baseUrl: string, path: string): string {
  const base = baseUrl.replace(/\/$/u, '')
  const apiRoot = base.endsWith('/api') ? base : `${base}/api`
  return `${apiRoot}/v1${path}`
}

export interface OwnerRecoveryChallenge {
  previousDeviceId: string
  previousSigningKeyId: string
  previousPublicKey: string
  recoveryPublicKey: string
  previousRevision: number
  previousHash: string
}

export interface SignedRevocationOperation {
  previousRevision: number
  previousHash: string
  signature: string
}

export interface OwnerRecoveryAuthorization extends SignedRevocationOperation {
  signingKeyId: string
  publicKey: string
}

export async function revocationCheckpointRequest(
  baseUrl: string,
  deviceToken: string,
  signal: AbortSignal,
  signature?: string,
): Promise<unknown> {
  const response = await fetch(apiEndpoint(baseUrl, '/owner/revocation-history/checkpoint'), {
    headers: { Accept: 'application/json', Authorization: `Bearer ${deviceToken}`,
      ...(signature ? { 'Content-Type': 'application/json' } : {}) },
    method: signature ? 'POST' : 'GET',
    body: signature ? JSON.stringify({ signature }) : undefined,
    signal,
  })
  if (response.status === 404 || response.status === 405 || (signature && response.status === 409)) return undefined
  if (!response.ok) throw new SyncHttpError(response.status, t('失効履歴の初回記録を処理できませんでした ({status})', { status: response.status }))
  return response.json()
}

export async function readStaffRevocationKeys(baseUrl: string, deviceToken: string, signal: AbortSignal):
Promise<Array<NonNullable<RevocationRecord['staffGrant']> & { userId: string }>> {
  const response = await fetch(apiEndpoint(baseUrl, '/owner/revocation-history/staff-keys'), {
    headers: { Accept: 'application/json', Authorization: `Bearer ${deviceToken}` }, signal,
  })
  if (!response.ok) throw new SyncHttpError(response.status, t('スタッフ署名鍵を取得できませんでした ({status})', { status: response.status }))
  const { staff } = await response.json() as { staff?: Array<NonNullable<RevocationRecord['staffGrant']> & { userId: string }> }
  if (!Array.isArray(staff)) throw new Error('REVOCATION_HISTORY_RECORD_INVALID')
  return staff
}

export async function publishStaffRevocationKey(
  baseUrl: string, deviceToken: string, deviceId: string, history: SignedRevocationOperation, signal: AbortSignal,
): Promise<void> {
  const response = await fetch(apiEndpoint(baseUrl, '/owner/revocation-history/staff-keys'), {
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${deviceToken}` },
    method: 'POST', body: JSON.stringify({ deviceId, history }), signal,
  })
  if (!response.ok) throw new SyncHttpError(response.status, t('スタッフ署名鍵を承認できませんでした ({status})', { status: response.status }))
}

export async function registerOwnerRecoveryPublicKey(
  baseUrl: string,
  deviceToken: string,
  publicKey: string | null,
  history: SignedRevocationOperation,
  signal: AbortSignal,
): Promise<void> {
  const response = await fetch(apiEndpoint(baseUrl, '/owner/revocation-history/recovery-key'), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${deviceToken}` },
    body: JSON.stringify({ publicKey, history }),
    signal,
  })
  if (!response.ok) throw new SyncHttpError(response.status, t('回復用の公開鍵を登録できませんでした ({status})', { status: response.status }))
}
export async function readSignedRevocationPage(
  baseUrl: string,
  deviceToken: string,
  after: number,
  signal: AbortSignal,
): Promise<unknown> {
  const response = await fetch(apiEndpoint(baseUrl, `/devices/revocation-history?after=${after}`), {
    headers: { Accept: 'application/json', Authorization: `Bearer ${deviceToken}` },
    signal,
  })
  if (response.status === 404 || response.status === 405) return undefined
  if (!response.ok) throw new SyncHttpError(response.status, t('端末の失効履歴を取得できませんでした ({status})', { status: response.status }))
  return response.json()
}

export async function readOwnerRevocationTargets(
  baseUrl: string,
  deviceToken: string,
  userId: string,
  signal: AbortSignal,
): Promise<string[]> {
  const response = await fetch(apiEndpoint(baseUrl, `/owner/revocation-history/affected-devices/${encodeURIComponent(userId)}`), {
    headers: { Accept: 'application/json', Authorization: `Bearer ${deviceToken}` },
    signal,
  })
  if (!response.ok) throw new SyncHttpError(response.status, t('失効する端末の一覧を取得できませんでした ({status})', { status: response.status }))
  const { deviceIds } = await response.json() as { deviceIds?: string[] }
  if (!Array.isArray(deviceIds)) throw new Error('REVOCATION_HISTORY_RECORD_INVALID')
  // The signed record validator checks identifiers, order and duplicates before sending.
  return deviceIds
}

export async function readOwnerRecoveryChallenge(baseUrl: string, deviceToken: string): Promise<OwnerRecoveryChallenge | null> {
  const response = await fetch(apiEndpoint(baseUrl, '/devices/recover-current'), {
    headers: { Accept: 'application/json', Authorization: `Bearer ${deviceToken}` },
    signal: AbortSignal.timeout(4_000),
  })
  if (response.status === 404 || response.status === 405) return null
  if (!response.ok) throw new SyncHttpError(response.status, t('回復の確認情報を取得できませんでした ({status})', { status: response.status }))
  const { ownerRecovery } = await response.json() as { ownerRecovery: OwnerRecoveryChallenge | null }
  if (ownerRecovery === null) return null
  if (!ownerRecovery || typeof ownerRecovery !== 'object' ||
      typeof ownerRecovery.previousDeviceId !== 'string' || typeof ownerRecovery.previousSigningKeyId !== 'string' ||
      typeof ownerRecovery.previousPublicKey !== 'string' || typeof ownerRecovery.recoveryPublicKey !== 'string' ||
      !Number.isSafeInteger(ownerRecovery.previousRevision) || ownerRecovery.previousRevision < 1 ||
      typeof ownerRecovery.previousHash !== 'string' || !/^[0-9a-f]{64}$/u.test(ownerRecovery.previousHash)) {
    throw new Error('OWNER_RECOVERY_CHALLENGE_INVALID')
  }
  return ownerRecovery
}

/** A retry checks whether the saved replacement credential already took effect. */
export async function recoverCurrentDevice(
  baseUrl: string,
  deviceToken: string,
  replacement: { deviceId: string; deviceToken: string; ownerRecovery?: OwnerRecoveryAuthorization },
): Promise<void> {
  try {
    const response = await fetch(apiEndpoint(baseUrl, '/devices/recover-current'), {
      method: 'POST',
      headers: {
        Accept: 'application/json',
        'Content-Type': 'application/json',
        Authorization: `Bearer ${deviceToken}`,
      },
      body: JSON.stringify({
        deviceId: replacement.deviceId, deviceToken: replacement.deviceToken, ownerRecovery: replacement.ownerRecovery,
      }),
      signal: AbortSignal.timeout(4_000),
    })
    if (!response.ok) throw new SyncHttpError(response.status, t('この端末を復旧できませんでした ({status})', { status: response.status }))
    const restored = await response.json() as { deviceId?: unknown; state?: unknown }
    if (restored.deviceId !== replacement.deviceId || restored.state !== 'active') {
      throw new Error(t('端末の復旧応答が一致しません。'))
    }
  } catch (failure) {
    const active = await fetch(apiEndpoint(baseUrl, '/devices'), {
      headers: { Accept: 'application/json', Authorization: `Bearer ${replacement.deviceToken}` },
      signal: AbortSignal.timeout(3_000),
    }).then(async response => response.ok ? response.json() as Promise<{ devices?: unknown }> : undefined)
      .catch(() => undefined)
    if (!Array.isArray(active?.devices) || !active.devices.some(device =>
      device?.id === replacement.deviceId && device.current === true && device.revokedAt === null)) {
      throw failure
    }
  }
}

export class HttpDevicePairingClient {
  private readonly baseUrl: string
  private readonly timeoutMs: number | undefined

  constructor(baseUrl: string, timeoutMs?: number) {
    this.baseUrl = baseUrl
    this.timeoutMs = timeoutMs
  }

  private async request(path: string, authorization: string | undefined, init: RequestInit): Promise<Response> {
    const headers = new Headers(init.headers)
    if (!headers.has('Accept')) headers.set('Accept', 'application/json')
    if (init.body != null && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
    if (authorization && !headers.has('Authorization')) headers.set('Authorization', authorization)
    const response = await fetch(apiEndpoint(this.baseUrl, path), {
      ...init,
      headers,
      signal: requestSignal(init.signal, this.timeoutMs),
    })
    if (!response.ok) throw new SyncHttpError(response.status, t('端末追加サーバーが受け付けませんでした ({status})', { status: response.status }))
    return response
  }

  async start(deviceToken: string, mode: DevicePairingMode = 'new-device', targetUserId?: string, senderPublicKey?: string): Promise<DevicePairingStart> {
    const body = { mode, ...(targetUserId === undefined ? {} : { targetUserId }), ...(senderPublicKey ? { senderPublicKey } : {}) }
    return (await this.request('/devices/pair', `Bearer ${deviceToken}`, {
      method: 'POST', body: JSON.stringify(body),
    })).json() as Promise<DevicePairingStart>
  }

  async join(input: {
    pairingId: string
    pairingCode: string
    deviceId: string
    deviceName: string
    clientType: 'iphone' | 'ipad' | 'android' | 'desktop' | 'browser'
    newDevicePublicKey: string
    newDeviceSigningPublicKey?: string
    recipientConfirmation?: string
  }): Promise<{ pairingId: string; state: 'joined'; expiresAt: string }> {
    return (await this.request(`/devices/pair/${encodeURIComponent(input.pairingId)}/join`, undefined, {
      method: 'POST', body: JSON.stringify(input),
    })).json() as Promise<{ pairingId: string; state: 'joined'; expiresAt: string }>
  }

  async status(pairingId: string, deviceToken: string): Promise<DevicePairingStatus> {
    return (await this.request(`/devices/pair/${encodeURIComponent(pairingId)}`, `Bearer ${deviceToken}`, {
      method: 'GET',
    })).json() as Promise<DevicePairingStatus>
  }

  async approve(pairingId: string, deviceToken: string, payload: PairingApprovalPayload): Promise<{
    pairingId: string; state: 'approved'; expiresAt: string
  }> {
    return (await this.request(`/devices/pair/${encodeURIComponent(pairingId)}/approve`, `Bearer ${deviceToken}`, {
      method: 'POST', body: JSON.stringify(payload),
    })).json() as Promise<{ pairingId: string; state: 'approved'; expiresAt: string }>
  }

  async complete(pairingId: string, pairingCode: string): Promise<PairingCompletion> {
    return (await this.request(`/devices/pair/${encodeURIComponent(pairingId)}/complete`, undefined, {
      method: 'POST', body: JSON.stringify({ pairingCode }),
    })).json() as Promise<PairingCompletion>
  }

  async acknowledge(pairingId: string, pairingCode: string, deviceToken: string): Promise<{
    pairingId: string; state: 'completed'; deviceId: string
  }> {
    return (await this.request(`/devices/pair/${encodeURIComponent(pairingId)}/ack`, `Pairing ${deviceToken}`, {
      method: 'POST', body: JSON.stringify({ pairingCode }),
    })).json() as Promise<{ pairingId: string; state: 'completed'; deviceId: string }>
  }

  async cancel(pairingId: string, deviceToken: string): Promise<void> {
    await this.request(`/devices/pair/${encodeURIComponent(pairingId)}`, `Bearer ${deviceToken}`, { method: 'DELETE' })
  }
}
