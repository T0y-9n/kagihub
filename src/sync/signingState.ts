import { fromBase64Url, sha256Hex, toBase64Url, utf8 } from '../core/encoding'
import { projectVerifiedEd25519Raw32, type PreparedDeviceSigner } from '../core/deviceSigningKey'
import type { RevocationView } from '../core/deviceIdentity'
import type { VaultSession } from '../storage/vaultPersistence'
import { readVaultSyncConfig, refreshOwnerRevocationTrust, verifyCurrentOwnerRevocationTrust, type SigningRevocationConfig } from './vaultSync'
import { SyncHttpError } from './syncClient'
import { SyncStatusError } from './syncStatusError'
import { t } from '../i18n/translate.ts'
import { requestSignal } from './requestTimeout'

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u
const HASH = /^[0-9a-f]{64}$/u
const KEY_ID = /^[a-z0-9-]{1,64}$/u
const MAX_SAFE_INTEGER = Number.MAX_SAFE_INTEGER

const SNAPSHOT_KEYS = new Set(['revision', 'current_device', 'active_signing_key', 'minimum_unlock_epoch',
  'revoked_device_ids', 'revoked_signing_key_ids', 'snapshot_sha256'])
const DEVICE_KEYS = new Set(['organization_id', 'user_id', 'device_id'])
const ACTIVE_KEY_KEYS = new Set(['organization_id', 'user_id', 'device_id', 'signing_key_id', 'key_generation',
  'algorithm', 'public_key_base64url', 'minimum_unlock_epoch', 'registry_revision', 'row_sha256'])

export interface SigningStateSnapshot {
  revision: number
  currentDevice: { organizationId: string; userId: string; deviceId: string }
  activeSigningKey: {
    organizationId: string
    userId: string
    deviceId: string
    signingKeyId: string
    keyGeneration: number
    publicKeyBase64Url: string
    minimumUnlockEpoch: number
    registryRevision: number
    rowSha256: string
  }
  minimumUnlockEpoch: number
  revokedDeviceIds: string[]
  revokedSigningKeyIds: string[]
  snapshotSha256: string
}

function endpoint(base: string, path: string): string {
  const value = base.replace(/\/$/u, '')
  return `${value.endsWith('/api') ? value : `${value}/api`}/v1${path}`
}

function exactRecord(value: unknown, keys: ReadonlySet<string>, code: string): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(code)
  const record = value as Record<string, unknown>
  if (Object.keys(record).length !== keys.size || Object.keys(record).some((key) => !keys.has(key))) throw new Error(code)
  return record
}

function positiveSafeInteger(value: unknown, code: string): number {
  if (!Number.isSafeInteger(value) || (value as number) < 1 || (value as number) > MAX_SAFE_INTEGER) throw new Error(code)
  return value as number
}

function nonNegativeSafeInteger(value: unknown, code: string): number {
  if (!Number.isSafeInteger(value) || (value as number) < 0 || (value as number) > MAX_SAFE_INTEGER) throw new Error(code)
  return value as number
}

function strictString(value: unknown, pattern: RegExp, code: string): string {
  if (typeof value !== 'string' || !pattern.test(value)) throw new Error(code)
  return value
}

function strictUuidArray(value: unknown, code: string): string[] {
  if (!Array.isArray(value) || value.length > 10_000) throw new Error(code)
  const result = value.map((item) => strictString(item, UUID, code))
  if (new Set(result).size !== result.length || [...result].sort().some((item, index) => item !== result[index])) throw new Error(code)
  return result
}

function strictKeyIdArray(value: unknown, code: string): string[] {
  if (!Array.isArray(value) || value.length > 10_000) throw new Error(code)
  const result = value.map((item) => strictString(item, KEY_ID, code))
  if (new Set(result).size !== result.length || [...result].sort().some((item, index) => item !== result[index])) throw new Error(code)
  return result
}

type SigningSubject = Pick<VaultSession['identity'], 'organizationId' | 'userId' | 'ownerUserId' | 'role'>

export async function validateSigningState(value: unknown, session: { identity: Pick<SigningSubject, 'organizationId' | 'userId'> }): Promise<SigningStateSnapshot> {
  const record = exactRecord(value, SNAPSHOT_KEYS, 'SIGNING_STATE_INVALID')
  const current = exactRecord(record.current_device, DEVICE_KEYS, 'SIGNING_CURRENT_DEVICE_INVALID')
  const active = exactRecord(record.active_signing_key, ACTIVE_KEY_KEYS, 'SIGNING_ACTIVE_KEY_INVALID')
  const organizationId = strictString(current.organization_id, UUID, 'SIGNING_ORGANIZATION_INVALID')
  const userId = strictString(current.user_id, UUID, 'SIGNING_USER_INVALID')
  const deviceId = strictString(current.device_id, UUID, 'SIGNING_DEVICE_INVALID')
  if (organizationId !== session.identity.organizationId || userId !== session.identity.userId) throw new Error('SIGNING_SUBJECT_MISMATCH')
  const activeOrganizationId = strictString(active.organization_id, UUID, 'SIGNING_ACTIVE_KEY_INVALID')
  const activeUserId = strictString(active.user_id, UUID, 'SIGNING_ACTIVE_KEY_INVALID')
  const activeDeviceId = strictString(active.device_id, UUID, 'SIGNING_ACTIVE_KEY_INVALID')
  if (activeOrganizationId !== organizationId || activeUserId !== userId || activeDeviceId !== deviceId) throw new Error('SIGNING_ACTIVE_KEY_MISMATCH')
  const publicKeyBase64Url = strictString(active.public_key_base64url, /^[A-Za-z0-9_-]{43}$/u, 'SIGNING_PUBLIC_KEY_INVALID')
  if (fromBase64Url(publicKeyBase64Url).length !== 32 || toBase64Url(fromBase64Url(publicKeyBase64Url)) !== publicKeyBase64Url) {
    throw new Error('SIGNING_PUBLIC_KEY_INVALID')
  }
  const revision = positiveSafeInteger(record.revision, 'SIGNING_REVISION_INVALID')
  const registryRevision = positiveSafeInteger(active.registry_revision, 'SIGNING_REGISTRY_REVISION_INVALID')
  if (registryRevision > revision) throw new Error('SIGNING_REGISTRY_REVISION_INVALID')
  const minimumUnlockEpoch = nonNegativeSafeInteger(record.minimum_unlock_epoch, 'SIGNING_MINIMUM_EPOCH_INVALID')
  const activeMinimumUnlockEpoch = nonNegativeSafeInteger(active.minimum_unlock_epoch, 'SIGNING_ACTIVE_MINIMUM_EPOCH_INVALID')
  if (activeMinimumUnlockEpoch > minimumUnlockEpoch) throw new Error('SIGNING_ACTIVE_MINIMUM_EPOCH_INVALID')
  const projection = {
    revision,
    current_device: { organization_id: organizationId, user_id: userId, device_id: deviceId },
    active_signing_key: {
      organization_id: activeOrganizationId,
      user_id: activeUserId,
      device_id: activeDeviceId,
      signing_key_id: strictString(active.signing_key_id, KEY_ID, 'SIGNING_KEY_ID_INVALID'),
      key_generation: positiveSafeInteger(active.key_generation, 'SIGNING_KEY_GENERATION_INVALID'),
      algorithm: active.algorithm,
      public_key_base64url: publicKeyBase64Url,
      minimum_unlock_epoch: activeMinimumUnlockEpoch,
      registry_revision: registryRevision,
      row_sha256: strictString(active.row_sha256, HASH, 'SIGNING_ROW_HASH_INVALID'),
    },
    minimum_unlock_epoch: minimumUnlockEpoch,
    revoked_device_ids: strictUuidArray(record.revoked_device_ids, 'SIGNING_REVOKED_DEVICES_INVALID'),
    revoked_signing_key_ids: strictKeyIdArray(record.revoked_signing_key_ids, 'SIGNING_REVOKED_KEYS_INVALID'),
  }
  if (projection.active_signing_key.algorithm !== 'Ed25519') throw new Error('SIGNING_ALGORITHM_INVALID')
  const snapshotSha256 = strictString(record.snapshot_sha256, HASH, 'SIGNING_SNAPSHOT_HASH_INVALID')
  const expectedHash = await sha256Hex(utf8(JSON.stringify(['signing_state', 1, projection])))
  if (snapshotSha256 !== expectedHash) throw new Error('SIGNING_SNAPSHOT_HASH_MISMATCH')
  return {
    revision,
    currentDevice: { organizationId, userId, deviceId },
    activeSigningKey: {
      organizationId: activeOrganizationId,
      userId: activeUserId,
      deviceId: activeDeviceId,
      signingKeyId: projection.active_signing_key.signing_key_id,
      keyGeneration: projection.active_signing_key.key_generation,
      publicKeyBase64Url,
      minimumUnlockEpoch: activeMinimumUnlockEpoch,
      registryRevision,
      rowSha256: projection.active_signing_key.row_sha256,
    },
    minimumUnlockEpoch,
    revokedDeviceIds: projection.revoked_device_ids,
    revokedSigningKeyIds: projection.revoked_signing_key_ids,
    snapshotSha256,
  }
}

export async function readSigningState(session: VaultSession): Promise<SigningStateSnapshot> {
  const config = await readVaultSyncConfig(session)
  if (!config) throw new Error('SIGNING_SYNC_NOT_CONFIGURED')
  return fetchSigningState(config, session.identity)
}

async function fetchSigningState(config: SigningRevocationConfig, identity: SigningSubject, signal?: AbortSignal): Promise<SigningStateSnapshot> {
  const response = await fetch(endpoint(config.baseUrl, '/devices/signing-state'), {
    headers: { Accept: 'application/json', Authorization: `Bearer ${config.deviceToken}` },
    signal: requestSignal(signal),
  })
  if (!response.ok) throw new SyncHttpError(response.status, t('署名状態を取得できませんでした ({status})', { status: response.status }))
  return validateSigningState(await response.json(), { identity })
}

/** The locked reader owns no vault session or decrypted space keys. */
export function createLockedSigningAuthority(config: SigningRevocationConfig, identity: SigningSubject,
  isCurrent: () => boolean, lifetime: AbortSignal): () => Promise<SigningStateSnapshot> {
  return async () => {
    const signal = AbortSignal.any([lifetime, AbortSignal.timeout(4_000)])
    const { trust, pending } = await verifyCurrentOwnerRevocationTrust(config, identity, signal)
    if (pending) throw new SyncStatusError('waiting', t('管理者の鍵の確認を待っています'))
    if (!isCurrent()) throw new Error('DEVICE_SIGNING_KEY_SUPERSEDED')
    if (trust) config.ownerRevocationTrust = trust
    return checkSigningTrust(await fetchSigningState(config, identity, signal), trust ?? config.ownerRevocationTrust, identity)
  }
}

export async function readTrustedSigningState(session: VaultSession): Promise<SigningStateSnapshot> {
  if (await refreshOwnerRevocationTrust(session, AbortSignal.timeout(4_000))) {
    throw new SyncStatusError('waiting', t('管理者の鍵の確認を待っています'))
  }
  const state = await readSigningState(session)
  return checkSigningTrust(state, (await readVaultSyncConfig(session))?.ownerRevocationTrust, session.identity)
}

function checkSigningTrust(state: SigningStateSnapshot, trust: SigningRevocationConfig['ownerRevocationTrust'], identity: SigningSubject): SigningStateSnapshot {
  if (!trust?.head) return state
  const { deviceId } = state.currentDevice
  const key = state.activeSigningKey
  const actor = identity.role === 'owner' ? trust.owner : trust.staff?.[deviceId]
  if (!actor || actor.deviceId !== deviceId || actor.userId !== identity.userId ||
      actor.role !== identity.role || actor.signingKeyId !== key.signingKeyId || actor.publicKey !== key.publicKeyBase64Url ||
      trust.revokedDeviceIds?.includes(deviceId) || trust.revokedSigningKeyIds?.includes(key.signingKeyId) ||
      (trust.minimumEpochByDevice?.[deviceId] ?? 0) > state.minimumUnlockEpoch) {
    throw new Error('SIGNING_REVOCATION_HISTORY_MISMATCH')
  }
  return state
}

/**
 * The registry revision the server reported with a stale-revision 409, or null for any other refusal.
 * A device without a key cannot read the signing state (it fails closed with 503), so this is how its first
 * registration learns the revision of a registry other devices of the same user have already advanced.
 */
export function currentRevisionFromConflict(status: number, body: unknown): number | null {
  if (status !== 409 || !body || typeof body !== 'object') return null
  const error = (body as { error?: unknown }).error
  if (!error || typeof error !== 'object') return null
  const revision = (error as { currentRevision?: unknown }).currentRevision
  return typeof revision === 'number' && Number.isSafeInteger(revision) && revision >= 0 ? revision : null
}

/** A refused signing-key registration; carries the server's current revision when the refusal was a stale one. */
export class SigningKeyRegistrationError extends SyncHttpError {
  readonly currentRevision: number | null

  constructor(status: number, currentRevision: number | null) {
    super(status, t('署名鍵を登録できませんでした ({status})', { status }))
    this.currentRevision = currentRevision
  }
}

export async function registerOrAdvanceSigningKey(
  session: VaultSession,
  prepared: PreparedDeviceSigner,
  expectedRevision: number,
): Promise<void> {
  const config = await readVaultSyncConfig(session)
  if (!config) throw new Error('SIGNING_SYNC_NOT_CONFIGURED')
  const rawPublicKey = projectVerifiedEd25519Raw32(prepared.publicKeyBase64Url)
  const response = await fetch(endpoint(config.baseUrl, `/devices/${encodeURIComponent(prepared.deviceId)}/signing-key`), {
    method: 'PUT',
    signal: requestSignal(),
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/json',
      Authorization: `Bearer ${config.deviceToken}`,
      'If-Match': `"${expectedRevision}"`,
    },
    body: JSON.stringify({
      operation_id: crypto.randomUUID(),
      signing_key_id: prepared.signingKeyId,
      key_generation: prepared.keyGeneration,
      algorithm: 'Ed25519',
      public_key_base64url: rawPublicKey,
      minimum_unlock_epoch: prepared.unlockEpoch,
    }),
  })
  if (!response.ok) {
    const body = response.status === 409 ? await response.json().catch(() => null) : null
    throw new SigningKeyRegistrationError(response.status, currentRevisionFromConflict(response.status, body))
  }
}

export async function ensureSigningState(
  session: VaultSession,
  prepared: PreparedDeviceSigner,
): Promise<SigningStateSnapshot> {
  let snapshot: SigningStateSnapshot
  try {
    snapshot = await readSigningState(session)
  } catch (error) {
    // The initial registry has no active key, so the read endpoint deliberately
    // fails closed. PUT with revision 0 is the only write that can create it;
    // any other server inconsistency remains an error because the CAS rejects it.
    if (!(error instanceof SyncHttpError) || error.status !== 503) throw error
    try {
      await registerOrAdvanceSigningKey(session, prepared, 0)
    } catch (registration) {
      // Another device of the same user has already advanced the shared registry revision. Retry once with the
      // revision the server returned; the server still checks it, so a racing change is refused again.
      if (!(registration instanceof SigningKeyRegistrationError) || registration.currentRevision === null) throw registration
      await registerOrAdvanceSigningKey(session, prepared, registration.currentRevision)
    }
    snapshot = await readSigningState(session)
  }
  const rawPublicKey = projectVerifiedEd25519Raw32(prepared.publicKeyBase64Url)
  if (snapshot.currentDevice.deviceId !== prepared.deviceId ||
      snapshot.activeSigningKey.deviceId !== prepared.deviceId ||
      snapshot.activeSigningKey.signingKeyId !== prepared.signingKeyId ||
      snapshot.activeSigningKey.keyGeneration !== prepared.keyGeneration ||
      snapshot.activeSigningKey.publicKeyBase64Url !== rawPublicKey) {
    throw new Error('SIGNING_REGISTRY_BINDING_MISMATCH')
  }
  if (snapshot.minimumUnlockEpoch < prepared.unlockEpoch) {
    await registerOrAdvanceSigningKey(session, prepared, snapshot.revision)
    snapshot = await readSigningState(session)
    if (snapshot.minimumUnlockEpoch < prepared.unlockEpoch) throw new Error('SIGNING_MINIMUM_EPOCH_STALE')
  }
  return snapshot
}

export function signingBindingDifferences(
  snapshot: SigningStateSnapshot,
  prepared: PreparedDeviceSigner,
): string[] {
  const differences: string[] = []
  if (snapshot.currentDevice.deviceId !== prepared.deviceId || snapshot.activeSigningKey.deviceId !== prepared.deviceId) {
    differences.push('device_id')
  }
  if (snapshot.activeSigningKey.signingKeyId !== prepared.signingKeyId) differences.push('signing_key_id')
  if (snapshot.activeSigningKey.keyGeneration !== prepared.keyGeneration) differences.push('key_generation')
  if (snapshot.activeSigningKey.publicKeyBase64Url !== projectVerifiedEd25519Raw32(prepared.publicKeyBase64Url)) {
    differences.push('public_key')
  }
  return differences
}

/**
 * Completes a user-requested signing-key rotation using the existing XServer PUT/CAS contract.
 * A local-first rotation can be retried after a network failure without generating another key.
 */
export async function repairSigningState(
  session: VaultSession,
  prepared: PreparedDeviceSigner,
  rotate: (nextKeyGeneration: number) => Promise<PreparedDeviceSigner>,
): Promise<{ snapshot: SigningStateSnapshot; prepared: PreparedDeviceSigner; differences: string[] }> {
  const before = await readSigningState(session)
  const differences = signingBindingDifferences(before, prepared)
  if (differences.length === 0) {
    return { snapshot: await ensureSigningState(session, prepared), prepared, differences }
  }
  if (differences.includes('device_id')) throw new Error('SIGNING_ROTATION_DEVICE_MISMATCH')
  if ((await readVaultSyncConfig(session))?.ownerRevocationTrust?.head) {
    throw new Error('SIGNED_KEY_RECOVERY_REQUIRED')
  }

  let active = prepared
  if (prepared.keyGeneration <= before.activeSigningKey.keyGeneration) {
    active = await rotate(before.activeSigningKey.keyGeneration + 1)
  } else if (prepared.keyGeneration !== before.activeSigningKey.keyGeneration + 1) {
    throw new Error('SIGNING_ROTATION_GENERATION_MISMATCH')
  }
  if (active.deviceId !== before.currentDevice.deviceId ||
      active.keyGeneration !== before.activeSigningKey.keyGeneration + 1 ||
      active.signingKeyId === before.activeSigningKey.signingKeyId) {
    throw new Error('SIGNING_ROTATION_RESULT_INVALID')
  }
  await registerOrAdvanceSigningKey(session, active, before.revision)
  const snapshot = await readSigningState(session)
  if (signingBindingDifferences(snapshot, active).length !== 0) throw new Error('SIGNING_ROTATION_NOT_APPLIED')
  return { snapshot, prepared: active, differences }
}

export function revocationView(snapshot: SigningStateSnapshot): RevocationView {
  return {
    revokedDeviceIds: new Set(snapshot.revokedDeviceIds),
    revokedSigningKeyIds: new Set(snapshot.revokedSigningKeyIds),
    minimumEpoch: snapshot.minimumUnlockEpoch,
  }
}
