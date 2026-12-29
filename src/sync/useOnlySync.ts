// XServer use_only share/capsule/fill-key client. No credential plaintext, vault password, or .kvkey.
import { parseUseOnlyCatalogEntryV1, parseUseOnlyShareV2, parseUseOnlyLedger, type UseOnlyCatalogEntryV1, type UseOnlyLedgerRecord, type UseOnlyShareV2 } from '../core/useOnlySharing'
import { decryptVaultEnvelope } from '../core'
import { sha256, toBase64Url } from '../core/encoding'
import { recipientFillKeyProofBytes, selectTrustedRecipientFillKeys, type RecipientFillKey, type TrustedRecipientDevice } from '../core/useOnlyRecipientTrust'
import { isLiveKeyBuffer } from '../core/liveKey'
import { addAuthenticatedUseOnlyRoot, deriveUseOnlyTrustKey, openUseOnlyTrustRegistryWithKey, recordUseOnlyDeviceRevocations, recordUseOnlyFillKeyGenerations,
  sealUseOnlyTrustRegistryWithKey, type SealedUseOnlyTrustRegistry, type UseOnlyTrustCheckpoint,
  type UseOnlyTrustRegistry } from '../core/useOnlyTrustRegistry'
import { resolveUseOnlyDeviceChains, type UseOnlyDeviceIdentity } from '../core/useOnlyDeviceCertificate'
import { useOnlyTrustCheckpoint } from '../storage/encryptedVaultStore'
import type { VaultSession } from '../storage/vaultPersistence'
import { readVaultSyncConfig } from './vaultSync'
import { SyncHttpError } from './syncClient'
import { invoke, isTauri } from '@tauri-apps/api/core'
import { openUseOnlyExtensionCatalog } from '../integrations/browserExtension'
import type { UseOnlyCatalogContext } from '../core/useOnlyCapsule'
import { t } from '../i18n/translate.ts'
import { requestSignal } from './requestTimeout'

export type { RecipientFillKey } from '../core/useOnlyRecipientTrust'

export interface ReceivedUseOnlyRow {
  share: UseOnlyShareV2
  catalog: UseOnlyCatalogEntryV1
}

function apiEndpoint(baseUrl: string, path: string): string {
  const base = baseUrl.replace(/\/$/u, '')
  const apiRoot = base.endsWith('/api') ? base : `${base}/api`
  return `${apiRoot}/v1${path}`
}

async function authed(session: VaultSession, path: string, init: RequestInit = {}): Promise<Response> {
  const config = await readVaultSyncConfig(session)
  if (!config) throw new Error(t('同期設定がありません。'))
  const response = await fetch(apiEndpoint(config.baseUrl, path), {
    ...init,
    signal: requestSignal(init.signal),
    headers: {
      Accept: 'application/json',
      Authorization: `Bearer ${config.deviceToken}`,
      ...(init.body ? { 'Content-Type': 'application/json' } : {}),
      ...(init.headers ?? {}),
    },
  })
  if (!response.ok) throw new SyncHttpError(response.status, t('自動入力専用の共有を処理できませんでした ({status})', { status: response.status }))
  return response
}

export async function readOwnerUseOnlyTrustRegistry(session: VaultSession): Promise<SealedUseOnlyTrustRegistry | null> {
  const response = await authed(session, '/owner/use-only-trust')
  const { registry } = await response.json() as { registry: SealedUseOnlyTrustRegistry | null }
  return registry
}

export async function writeOwnerUseOnlyTrustRegistry(
  session: VaultSession,
  registry: SealedUseOnlyTrustRegistry,
  expectedRevision: number,
): Promise<void> {
  await authed(session, '/owner/use-only-trust', {
    method: 'PUT', headers: { 'If-Match': String(expectedRevision) }, body: JSON.stringify(registry),
  })
}

export async function registerAuthenticatedUseOnlyRoot(
  session: VaultSession,
  omk: Uint8Array,
  root: UseOnlyDeviceIdentity,
): Promise<void> {
  const trustKey = await deriveUseOnlyTrustKey(session.identity.organizationId, omk)
  try {
    await storeAuthenticatedUseOnlyRoot(session, trustKey, root, 'invitation')
  } finally {
    trustKey.fill(0)
  }
}

export async function registerScannedUseOnlyRoot(session: VaultSession, root: UseOnlyDeviceIdentity): Promise<void> {
  const trustKey = session.useOnlyTrustKey
  if (session.identity.role !== 'owner' || !trustKey || !isLiveKeyBuffer(trustKey)) {
    throw new Error(t('管理者の端末を解錠してから、受取端末を照合してください。'))
  }
  await storeAuthenticatedUseOnlyRoot(session, trustKey, root, 'confirmed-qr')
}

export async function readUseOnlyEnrollmentDevice(session: VaultSession, root: UseOnlyDeviceIdentity): Promise<{
  deviceName: string; userName: string
}> {
  const query = new URLSearchParams({ user_id: root.userId, device_id: root.deviceId })
  const response = await authed(session, `/owner/use-only-enrollment-device?${query}`)
  const value = await response.json() as { deviceName?: unknown; userName?: unknown } | null
  if (typeof value?.deviceName !== 'string' || typeof value.userName !== 'string') {
    throw new Error(t('照合するスタッフ端末の情報を確認できません。'))
  }
  return { deviceName: value.deviceName, userName: value.userName }
}

async function storeAuthenticatedUseOnlyRoot(
  session: VaultSession, trustKey: Uint8Array, root: UseOnlyDeviceIdentity, source: 'invitation' | 'confirmed-qr',
): Promise<void> {
  const { organizationId } = session.identity
  const checkpoint = await useOnlyTrustCheckpoint(organizationId)
  let sealed: SealedUseOnlyTrustRegistry | null
  try {
    sealed = await readOwnerUseOnlyTrustRegistry(session)
  } catch (error) {
    // Servers without use-only sharing can still enroll staff.
    if (source === 'invitation' && !checkpoint && error instanceof SyncHttpError && error.status === 404) return
    throw error
  }
  if (!sealed && checkpoint) throw new Error(t('会社の信頼記録が見つかりません。'))
  const opened = sealed ? await openUseOnlyTrustRegistryWithKey(organizationId, trustKey, sealed, checkpoint) : null
  if (opened) await useOnlyTrustCheckpoint(organizationId, opened.checkpoint)
  const current = opened?.registry ?? null
  const next = addAuthenticatedUseOnlyRoot(organizationId, current, root, { allowSigningKeyRotation: source === 'confirmed-qr' })
  if (next === current) return
  await persistUseOnlyTrustRegistry(session, trustKey, next, opened?.checkpoint)
}

async function persistUseOnlyTrustRegistry(
  session: VaultSession, trustKey: Uint8Array, next: UseOnlyTrustRegistry, previous: UseOnlyTrustCheckpoint | undefined,
): Promise<UseOnlyTrustCheckpoint> {
  const { organizationId } = session.identity
  const update = await sealUseOnlyTrustRegistryWithKey(organizationId, trustKey, next)
  if (!isLiveKeyBuffer(trustKey)) throw new Error(t('受取端末の信頼記録の鍵がありません。'))
  await writeOwnerUseOnlyTrustRegistry(session, update, previous?.revision ?? 0)
  const accepted = await openUseOnlyTrustRegistryWithKey(organizationId, trustKey, update, previous)
  await useOnlyTrustCheckpoint(organizationId, accepted.checkpoint)
  return accepted.checkpoint
}

/** Unverified certificates: callers must resolve them from a root they already trust. Servers without the list return none. */
export async function readDeviceCertificates(session: VaultSession, userId: string, signal?: AbortSignal): Promise<{
  certificates: unknown[]
  revokedDeviceIds: string[]
}> {
  try {
    const response = await authed(session, `/owner/use-only-device-certificates?user_id=${encodeURIComponent(userId)}`, { signal })
    const body = await response.json() as { certificates?: unknown; revokedDeviceIds?: unknown } | null
    if (!Array.isArray(body?.certificates)) throw new Error(t('追加端末の証明一覧を読み取れません。'))
    return { certificates: body.certificates,
      revokedDeviceIds: Array.isArray(body.revokedDeviceIds) ? body.revokedDeviceIds.filter((id) => typeof id === 'string') : [] }
  } catch (error) {
    if (error instanceof SyncHttpError && error.status === 404) return { certificates: [], revokedDeviceIds: [] }
    throw error
  }
}

export async function readTrustedRecipientDevices(session: VaultSession, userId: string): Promise<{
  devices: TrustedRecipientDevice[]
  registry: UseOnlyTrustRegistry
  checkpoint: UseOnlyTrustCheckpoint
} | null> {
  const { useOnlyTrustKey, identity } = session
  if (identity.role !== 'owner' || !useOnlyTrustKey || !isLiveKeyBuffer(useOnlyTrustKey)) return null
  const checkpoint = await useOnlyTrustCheckpoint(identity.organizationId)
  let sealed: SealedUseOnlyTrustRegistry | null
  try {
    sealed = await readOwnerUseOnlyTrustRegistry(session)
  } catch (error) {
    if (!checkpoint && error instanceof SyncHttpError && error.status === 404) return null
    throw error
  }
  if (!sealed) {
    if (checkpoint) throw new Error(t('会社の信頼記録が見つかりません。'))
    return null
  }
  const opened = await openUseOnlyTrustRegistryWithKey(identity.organizationId, useOnlyTrustKey, sealed, checkpoint)
  await useOnlyTrustCheckpoint(identity.organizationId, opened.checkpoint)
  let { registry, checkpoint: registryCheckpoint } = opened
  let state = new Map(registry.devices.map((device) => [device.deviceId, device]))
  const roots = registry.roots.filter((root) => root.userId === userId)
  if (!roots.length) return null
  const { certificates, revokedDeviceIds } = await readDeviceCertificates(session, userId)
  const reportedRevocations = new Set(revokedDeviceIds)
  let devices = await resolveUseOnlyDeviceChains(roots, certificates, state)
  const revoked = devices.filter((device) => reportedRevocations.has(device.deviceId)).map((device) => device.deviceId)
  if (revoked.length > 0) {
    registry = recordUseOnlyDeviceRevocations(identity.organizationId, registry, revoked)
    registryCheckpoint = await persistUseOnlyTrustRegistry(session, useOnlyTrustKey, registry, registryCheckpoint)
    state = new Map(registry.devices.map((device) => [device.deviceId, device]))
    devices = await resolveUseOnlyDeviceChains(roots, certificates, state)
  }
  if (!isLiveKeyBuffer(useOnlyTrustKey)) return null
  return {
    devices: devices.map((device) => ({
      ...device, minimumFillKeyGeneration: state.get(device.deviceId)?.minimumFillKeyGeneration ?? 1, revoked: false,
    })),
    registry,
    checkpoint: registryCheckpoint,
  }
}

export async function listRecipientFillKeys(session: VaultSession, userId: string): Promise<RecipientFillKey[]> {
  const trusted = await readTrustedRecipientDevices(session, userId)
  if (!trusted || trusted.devices.length === 0) return []
  const response = await authed(session, `/use-only-fill/recipient-keys?user_id=${encodeURIComponent(userId)}`)
  const body = await response.json() as { fill_keys?: unknown } | null
  if (!Array.isArray(body?.fill_keys)) throw new Error(t('自動入力専用の共有の形式が正しくありません。'))
  const keys = await selectTrustedRecipientFillKeys({ organizationId: session.identity.organizationId, userId,
    candidates: body.fill_keys, trustedDevices: trusted.devices })
  const verified: RecipientFillKey[] = []
  for (const key of keys) {
    const { organizationId } = session.identity
    const checkpointId = `fill:${organizationId}:${userId}:${key.device_id}`
    const current = await useOnlyTrustCheckpoint(checkpointId)
    if (current && key.key_generation < current.revision) continue
    const digest = toBase64Url(await sha256(recipientFillKeyProofBytes(organizationId, userId, key)))
    if (current?.revision === key.key_generation && current.digest !== digest) continue
    if (!session.useOnlyTrustKey || !isLiveKeyBuffer(session.useOnlyTrustKey)) return []
    await useOnlyTrustCheckpoint(checkpointId, { revision: key.key_generation, digest })
    verified.push(key)
  }
  const trustKey = session.useOnlyTrustKey
  if (!trustKey || !isLiveKeyBuffer(trustKey)) return []
  const next = recordUseOnlyFillKeyGenerations(session.identity.organizationId, trusted.registry, verified)
  if (next !== trusted.registry) await persistUseOnlyTrustRegistry(session, trustKey, next, trusted.checkpoint)
  return isLiveKeyBuffer(trustKey) ? verified : []
}

export async function getOwnDeviceFillKey(session: VaultSession): Promise<{
  device_id: string
  device_fill_key_id: string
  key_generation: number
  algorithm: string
  signature?: string
}> {
  const response = await authed(session, '/devices/fill-key')
  return await response.json() as {
    device_id: string
    device_fill_key_id: string
    key_generation: number
    algorithm: string
    signature?: string
  }
}

export async function registerDeviceFillKey(session: VaultSession, deviceId: string, body: {
  operation_id: string
  device_fill_key_id: string
  key_generation: number
  algorithm: 'ECDH-P256'
  public_key_base64url: string
  signature?: string
}): Promise<void> {
  await authed(session, `/devices/${encodeURIComponent(deviceId)}/fill-key`, {
    method: 'PUT',
    body: JSON.stringify(body),
  })
}

export async function publishUseOnlyShare(session: VaultSession, payload: {
  share: UseOnlyShareV2
  catalog: UseOnlyCatalogEntryV1[]
  capsules: unknown[]
  catalog_envelopes: unknown[]
}): Promise<void> {
  if (parseUseOnlyShareV2(payload.share) === null) throw new Error(t('自動入力専用の共有の形式が正しくありません。'))
  if (payload.catalog.some((entry) => parseUseOnlyCatalogEntryV1(entry) === null)) throw new Error(t('自動入力専用の共有の形式が正しくありません。'))
  try {
    await authed(session, '/use-only-shares', { method: 'POST', body: JSON.stringify({ ...payload, catalog: payload.catalog.map(sealedCatalogHeader) }) })
  } catch (error) {
    if (!(error instanceof SyncHttpError) || error.status !== 409 ||
      !(await publishedUseOnlyShareMatches(session, payload.share, payload.catalog))) throw error
  }
}

function sealedCatalogHeader(entry: UseOnlyCatalogEntryV1) {
  const { share_id, entry_ref, access_mode, usable, revision } = entry
  return { schema_version: 2, share_id, entry_ref, access_mode, usable, revision }
}

function publicationShape(share: UseOnlyShareV2, catalog: readonly UseOnlyCatalogEntryV1[]): string {
  const rows = catalog.map((entry) => ({
    ...entry,
    allowed_origins: [...entry.allowed_origins].sort(),
  })).sort((left, right) => left.entry_ref.localeCompare(right.entry_ref))
  return JSON.stringify([share, rows])
}

export function sameUseOnlyPublication(
  expectedShare: UseOnlyShareV2,
  expectedCatalog: readonly UseOnlyCatalogEntryV1[],
  actualShare: unknown,
  actualCatalog: unknown,
): boolean {
  const share = parseUseOnlyShareV2(actualShare)
  if (!share || !Array.isArray(actualCatalog)) return false
  const catalog: UseOnlyCatalogEntryV1[] = []
  for (const value of actualCatalog) {
    const entry = parseUseOnlyCatalogEntryV1(value)
    if (!entry) return false
    catalog.push(entry)
  }
  return publicationShape(expectedShare, expectedCatalog) === publicationShape(share, catalog)
}

async function publishedUseOnlyShareMatches(
  session: VaultSession,
  share: UseOnlyShareV2,
  catalog: readonly UseOnlyCatalogEntryV1[],
): Promise<boolean> {
  try {
    const response = await authed(session, `/use-only-shares/${encodeURIComponent(share.share_id)}`)
    const body = await response.json() as { share?: unknown; catalog?: unknown }
    if (!Array.isArray(body.catalog)) return false
    if (sameUseOnlyPublication(share, catalog, body.share, body.catalog)) return true
    const expected = catalog.map(sealedCatalogHeader).sort((left, right) => left.entry_ref.localeCompare(right.entry_ref))
    const actual = body.catalog.map(parseSealedCatalogHeader)
    if (actual.some((entry) => entry === null)) return false
    return JSON.stringify(parseUseOnlyShareV2(body.share)) === JSON.stringify(share) &&
      JSON.stringify(actual.sort((left, right) => (left?.entry_ref ?? '').localeCompare(right?.entry_ref ?? ''))) === JSON.stringify(expected)
  } catch {
    return false
  }
}

export async function appendUseOnlyCatalog(session: VaultSession, shareId: string, payload: {
  catalog: UseOnlyCatalogEntryV1[]
  capsules: unknown[]
  catalog_envelopes: unknown[]
}): Promise<void> {
  if (payload.catalog.some((entry) => parseUseOnlyCatalogEntryV1(entry) === null)) throw new Error(t('自動入力専用の共有の形式が正しくありません。'))
  await authed(session, `/use-only-shares/${encodeURIComponent(shareId)}/capsules`, {
    method: 'PUT',
    body: JSON.stringify({ ...payload, catalog: payload.catalog.map(sealedCatalogHeader) }),
  })
}

/** What the server holds for a live share the owner can no longer append to; null when it is revoked or unreadable. */
export async function readPublishedUseOnlyState(session: VaultSession, shareId: string): Promise<{ revision: number; entryRefs: string[] } | null> {
  const response = await authed(session, `/use-only-shares/${encodeURIComponent(shareId)}`)
  const body = await response.json() as { share?: unknown; catalog?: unknown }
  const share = parseUseOnlyShareV2(body.share)
  if (!share || share.revoked_at !== null || !Array.isArray(body.catalog)) return null
  const entryRefs = body.catalog.map((row: { entry_ref?: unknown } | null) => row?.entry_ref)
  return entryRefs.every((ref) => typeof ref === 'string') ? { revision: share.revision, entryRefs } : null
}

export async function hasMatchingLegacyUseOnlyCatalog(session: VaultSession, record: UseOnlyLedgerRecord): Promise<boolean> {
  const response = await authed(session, `/use-only-shares/${encodeURIComponent(record.share.share_id)}`)
  const body = await response.json() as { share?: unknown; catalog?: unknown }
  if (!sameUseOnlyPublication(record.share, record.catalog, body.share, body.catalog) || !Array.isArray(body.catalog)) return false
  // Origin order is part of the credential capsule's authenticated data.
  const expected = new Map(record.catalog.map((entry) => [entry.entry_ref, JSON.stringify(entry.allowed_origins)]))
  return body.catalog.every((entry) => expected.get(entry.entry_ref) === JSON.stringify(entry.allowed_origins))
}

export async function migrateUseOnlyCatalog(session: VaultSession, share: UseOnlyShareV2, envelopes: unknown[]): Promise<void> {
  await authed(session, `/use-only-shares/${encodeURIComponent(share.share_id)}/catalog`, {
    method: 'PUT', body: JSON.stringify({ revision: share.revision, catalog_envelopes: envelopes }),
  })
}

function parseSealedCatalogHeader(value: unknown) {
  if (!value || typeof value !== 'object') return null
  const { schema_version, share_id, entry_ref, access_mode, usable, revision } = value as Record<string, unknown>
  if (schema_version !== 2 || typeof share_id !== 'string' || typeof entry_ref !== 'string' ||
    access_mode !== 'use_only' || typeof usable !== 'boolean' || typeof revision !== 'number' ||
    !Number.isSafeInteger(revision) || revision < 1) return null
  return { schema_version, share_id, entry_ref, access_mode, usable, revision }
}

export async function listReceivedUseOnly(session: VaultSession): Promise<ReceivedUseOnlyRow[]> {
  const response = await authed(session, '/use-only-shares')
  const body = await response.json() as { received?: unknown }
  if (!Array.isArray(body.received)) return []
  const rows: ReceivedUseOnlyRow[] = []
  const sealed: Array<{ share: UseOnlyShareV2; header: NonNullable<ReturnType<typeof parseSealedCatalogHeader>>; envelope: unknown }> = []
  for (const item of body.received) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue
    const rec = item as { share?: unknown; catalog?: unknown; catalog_envelope?: unknown }
    const share = parseUseOnlyShareV2(rec.share)
    const catalog = parseUseOnlyCatalogEntryV1(rec.catalog)
    if (!share) continue
    if (catalog?.share_id === share.share_id && catalog.revision === share.revision) rows.push({ share, catalog })
    const header = parseSealedCatalogHeader(rec.catalog)
    if (header?.share_id === share.share_id && share.revoked_at === null && header.usable &&
      header.revision === share.revision && rec.catalog_envelope) sealed.push({ share, header, envelope: rec.catalog_envelope })
  }
  if (sealed.length === 0) return rows
  const key = await getOwnDeviceFillKey(session).catch(() => null)
  if (!key) return rows
  const requests = sealed.map(({ header, envelope }) => {
    const context: UseOnlyCatalogContext = {
      share_id: header.share_id, entry_ref: header.entry_ref, recipient_device_id: key.device_id,
      device_fill_key_id: key.device_fill_key_id, key_generation: key.key_generation, catalog_revision: header.revision,
    }
    return { envelope, context }
  })
  // Bound messages for both the browser and native messaging transport.
  for (let offset = 0; offset < requests.length; offset += 20) {
    const batch = requests.slice(offset, offset + 20)
    const opened = await (isTauri()
      ? invoke<unknown[]>('open_use_only_catalog', { rows: batch })
      : openUseOnlyExtensionCatalog(batch)).catch(() => [])
    for (const [index, metadata] of opened.entries()) {
      const item = sealed[offset + index]
      if (index >= batch.length || !item || !metadata || typeof metadata !== 'object') continue
      const { display_title, category_path, allowed_origins } = metadata as Record<string, unknown>
      const catalog = parseUseOnlyCatalogEntryV1({
        ...item.header, schema_version: 1, display_title, category_path, allowed_origins,
      })
      if (catalog) rows.push({ share: item.share, catalog })
    }
  }
  return rows
}

/** Current state of one received share for this device (the revision the capsule must carry). */
export async function getUseOnlyFillStatus(session: VaultSession, shareId: string, entryRef: string): Promise<{ result_code: string; revision?: number }> {
  const response = await authed(session, `/use-only-fill/status?share_id=${encodeURIComponent(shareId)}&entry_ref=${encodeURIComponent(entryRef)}`)
  const body = await response.json() as { result_code?: unknown; revision?: unknown }
  return {
    result_code: typeof body.result_code === 'string' ? body.result_code : 'INVALID_RESPONSE',
    ...(Number.isSafeInteger(body.revision) ? { revision: body.revision as number } : {}),
  }
}

/** The capsule sealed to this device's fill key. Opaque here: only the extension or the desktop fill host can open it. */
export async function getUseOnlyFillCapsule(session: VaultSession, shareId: string, entryRef: string): Promise<unknown> {
  const response = await authed(session, `/use-only-fill/capsule?share_id=${encodeURIComponent(shareId)}&entry_ref=${encodeURIComponent(entryRef)}`)
  const body = await response.json() as { result_code?: unknown; capsule?: unknown }
  return body.result_code === 'OK' && body.capsule ? body.capsule : null
}

export async function revokePublishedUseOnlyShare(session: VaultSession, shareId: string): Promise<void> {
  await authed(session, `/use-only-shares/${encodeURIComponent(shareId)}/revoke`, {
    method: 'POST',
    body: '{}',
  })
}

export async function readOwnedUseOnlyLedger(session: VaultSession): Promise<UseOnlyLedgerRecord[]> {
  const personal = await decryptVaultEnvelope(session.personal.envelope, session.personal.dek)
  return parseUseOnlyLedger(personal.settings)
}
