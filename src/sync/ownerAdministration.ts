import type { VaultSession } from '../storage/vaultPersistence'
import { readVaultSyncConfig, signHistoryOperation } from './vaultSync'
import { SyncHttpError } from './syncClient'
import { t } from '../i18n/translate'
import { requestSignal } from './requestTimeout'

export interface SuspendedStaffResult { userId: string; status: 'suspended'; revokedDeviceCount: number; removedMembershipCount: number }
export interface ReactivatedStaffResult { userId: string; status: 'active'; restoredMembershipCount: number; pairingRequired: true }
export interface OwnDevice { id: string; name: string; clientType: 'iphone'|'ipad'|'android'|'desktop'|'browser'; createdAt: string; revokedAt: string|null; current: boolean; recovered?: true }
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu
const CLIENT_TYPES = new Set(['iphone','ipad','android','desktop','browser'])

function endpoint(base: string, path: string): string {
  const value = base.replace(/\/$/u, ''); return `${value.endsWith('/api') ? value : `${value}/api`}/v1${path}`
}

export async function suspendStaffUser(session: VaultSession, userId: string): Promise<SuspendedStaffResult> {
  if (session.identity.role !== 'owner' || session.identity.userId !== session.identity.ownerUserId) throw new Error(t('管理者端末でのみ操作できます。'))
  if (userId === session.identity.userId) throw new Error(t('管理者本人は停止できません。'))
  const config = await readVaultSyncConfig(session); if (!config) throw new Error(t('同期設定がありません。'))
  const history = await signHistoryOperation(session, {
    action: 'staff-suspend', targetUserId: userId, revokedDeviceIds: [], revokedSigningKeyIds: [],
  })
  const response = await fetch(endpoint(config.baseUrl, `/owner/users/${encodeURIComponent(userId)}/suspend`), {
    signal: requestSignal(),
    method: 'POST', headers: { Accept: 'application/json', 'Content-Type': 'application/json',
      Authorization: `Bearer ${config.deviceToken}` }, body: JSON.stringify({ history }),
  })
  if (!response.ok) throw new SyncHttpError(response.status, t('スタッフを停止できませんでした ({status})', { status: response.status }))
  const result = await response.json() as SuspendedStaffResult
  if (result.userId !== userId || result.status !== 'suspended' || !Number.isSafeInteger(result.revokedDeviceCount) || result.revokedDeviceCount < 0 ||
      !Number.isSafeInteger(result.removedMembershipCount) || result.removedMembershipCount < 0) {
    throw new Error(t('スタッフ停止応答の形式が正しくありません。'))
  }
  return result
}

/** Pair of suspendStaffUser. Devices stay revoked: the Owner starts a device pairing for the staff member afterwards. */
export async function reactivateStaffUser(session: VaultSession, userId: string): Promise<ReactivatedStaffResult> {
  if (session.identity.role !== 'owner' || session.identity.userId !== session.identity.ownerUserId || userId === session.identity.userId) {
    throw new Error(t('管理者だけが再有効化できます。'))
  }
  const config = await readVaultSyncConfig(session); if (!config) throw new Error(t('同期設定がありません。'))
  const response = await fetch(endpoint(config.baseUrl, `/owner/users/${encodeURIComponent(userId)}/reactivate`), {
    signal: requestSignal(),
    method: 'POST', headers: { Accept: 'application/json', 'Content-Type': 'application/json',
      Authorization: `Bearer ${config.deviceToken}` }, body: '{}',
  })
  if (!response.ok) throw new SyncHttpError(response.status, t('スタッフを再有効化できませんでした ({status})', { status: response.status }))
  const result = await response.json() as ReactivatedStaffResult
  if (result.userId !== userId || result.status !== 'active' || !Number.isSafeInteger(result.restoredMembershipCount) ||
      result.restoredMembershipCount < 0 || result.pairingRequired !== true) {
    throw new Error(t('スタッフ再有効化応答の形式が正しくありません。'))
  }
  return result
}

export async function listOwnDevices(session: VaultSession): Promise<OwnDevice[]> {
  const config = await readVaultSyncConfig(session); if (!config) throw new Error(t('同期設定がありません。'))
  const response = await fetch(endpoint(config.baseUrl, '/devices'), {
    signal: requestSignal(),
    headers: { Accept: 'application/json', Authorization: `Bearer ${config.deviceToken}` },
  })
  if (!response.ok) throw new SyncHttpError(response.status, t('端末一覧を取得できませんでした ({status})', { status: response.status }))
  const body = await response.json() as {devices?: unknown}
  return validateOwnDevices(body.devices)
}

export function validateOwnDevices(value: unknown): OwnDevice[] {
  if (!Array.isArray(value)) throw new Error(t('端末一覧の形式が正しくありません。'))
  return value.map((value) => {
    if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(t('端末一覧の形式が正しくありません。'))
    const item = value as Record<string, unknown>
    const allowed = new Set(['id','name','clientType','createdAt','revokedAt','current','recovered'])
    if (Object.keys(item).some((key) => !allowed.has(key)) || ('recovered' in item && item.recovered !== true) ||
        typeof item.id !== 'string' || !UUID.test(item.id) || typeof item.name !== 'string' || !item.name || item.name.length > 128 ||
        typeof item.clientType !== 'string' || !CLIENT_TYPES.has(item.clientType) || typeof item.createdAt !== 'string' ||
        !Number.isFinite(Date.parse(item.createdAt)) || (item.revokedAt !== null && (typeof item.revokedAt !== 'string' ||
        !Number.isFinite(Date.parse(item.revokedAt)))) || typeof item.current !== 'boolean') throw new Error(t('端末一覧の形式が正しくありません。'))
    return item as unknown as OwnDevice
  })
}

export async function revokeOwnDevice(session: VaultSession, deviceId: string): Promise<void> {
  const config = await readVaultSyncConfig(session); if (!config) throw new Error(t('同期設定がありません。'))
  const history = await signHistoryOperation(session, {
    action: 'device-revoke', targetUserId: session.identity.userId, revokedDeviceIds: [deviceId], revokedSigningKeyIds: [],
  })
  const response = await fetch(endpoint(config.baseUrl, `/devices/${encodeURIComponent(deviceId)}`), {
    signal: requestSignal(),
    method: 'DELETE', headers: { Accept: 'application/json', Authorization: `Bearer ${config.deviceToken}`,
      ...(history ? { 'Content-Type': 'application/json' } : {}) },
    body: history ? JSON.stringify({ history }) : undefined,
  })
  if (!response.ok) throw new SyncHttpError(response.status, t('端末を失効できませんでした ({status})', { status: response.status }))
}
